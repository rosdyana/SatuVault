using System.Security.Cryptography;
using System.Text;
using Dapper;
using SatuVault.Security;
using SatuVault.Services;

namespace SatuVault.Tests;

/// <summary>One-time shares at the service level: single open, expiry, revoke, ownership, limits, storage.</summary>
public class ShareTests : IAsyncLifetime
{
    private Env _env = null!;
    private AppUser _owner = null!;
    private AppUser _eve = null!;

    public async Task InitializeAsync()
    {
        _env = await Env.CreateAsync();
        var (owner, _) = await _env.EnrolledUserAsync("owner@corp.test");
        var (eve, _) = await _env.EnrolledUserAsync("eve@corp.test");
        _owner = await _env.AsAppUserAsync(owner.Id);
        _eve = await _env.AsAppUserAsync(eve.Id);
    }

    public async Task DisposeAsync() => await _env.DisposeAsync();

    /// <summary>Stands in for the browser: any bytes of the right shape (iv || ciphertext) are accepted by the server.</summary>
    private static string Payload(int size = 64) => Convert.ToBase64String(RandomNumberGenerator.GetBytes(size));

    private Task<string> CreateAsync(string expiresIn = "24h", string? label = null, string? payload = null) =>
        _env.ShareService.CreateAsync(_owner, Env.Req, payload ?? Payload(), expiresIn, label);

    private async Task<string> OpenErrorAsync(string id) =>
        (await Assert.ThrowsAsync<NotFoundException>(() => _env.ShareService.OpenAsync(Env.Req, id))).Message;

    [Fact]
    public async Task Create_then_open_returns_the_payload_once_and_the_second_open_fails() // P5
    {
        var payload = Payload();
        var id = await CreateAsync(payload: payload);

        Assert.Equal(payload, await _env.ShareService.OpenAsync(Env.Req, id));
        Assert.Equal(ShareService.GoneMessage, await OpenErrorAsync(id));
    }

    [Fact]
    public async Task An_expired_share_fails_and_a_share_inside_its_window_still_opens()
    {
        var soon = await CreateAsync("1h");
        var later = await CreateAsync("7d");
        _env.Clock.Advance(TimeSpan.FromHours(1));

        Assert.Equal(ShareService.GoneMessage, await OpenErrorAsync(soon));
        Assert.NotNull(await _env.ShareService.OpenAsync(Env.Req, later));
    }

    [Fact]
    public async Task A_revoked_share_fails_and_the_owner_is_audited()
    {
        var id = await CreateAsync();
        await _env.ShareService.RevokeAsync(_owner, Env.Req, id);

        Assert.Equal(ShareService.GoneMessage, await OpenErrorAsync(id));
        Assert.Single(await _env.AuditAsync("share.revoke"));
    }

    [Fact]
    public async Task Another_user_cannot_revoke_and_the_share_still_opens()
    {
        var id = await CreateAsync();
        await Assert.ThrowsAsync<NotFoundException>(() => _env.ShareService.RevokeAsync(_eve, Env.Req, id));

        Assert.NotNull(await _env.ShareService.OpenAsync(Env.Req, id));
        Assert.Empty(await _env.AuditAsync("share.revoke"));
    }

    [Fact]
    public async Task The_payload_is_gone_from_mysql_after_opening()
    {
        var id = await CreateAsync();
        await _env.ShareService.OpenAsync(Env.Req, id);

        await using var root = await _env.Db.RootAsync();
        var row = await root.QuerySingleAsync<(byte[]? Payload, DateTime? OpenedAt)>(
            "SELECT payload_enc AS Payload, opened_at AS OpenedAt FROM shares WHERE id = @id", new { id });
        Assert.Null(row.Payload);
        Assert.NotNull(row.OpenedAt);
    }

    [Fact]
    public async Task The_51st_active_share_is_rejected_until_one_is_revoked()
    {
        var ids = new List<string>();
        for (var i = 0; i < ShareService.MaxActivePerUser; i++) ids.Add(await CreateAsync());

        await Assert.ThrowsAsync<InvalidInputException>(() => CreateAsync());

        await _env.ShareService.RevokeAsync(_owner, Env.Req, ids[0]);
        Assert.NotNull(await CreateAsync());
    }

    [Fact]
    public async Task Opened_and_expired_shares_do_not_count_toward_the_limit()
    {
        for (var i = 0; i < ShareService.MaxActivePerUser; i++) await CreateAsync("1h");
        _env.Clock.Advance(TimeSpan.FromHours(2));
        Assert.NotNull(await CreateAsync());
    }

    [Fact]
    public async Task The_label_is_stored_encrypted_and_shown_only_to_the_owner()
    {
        var id = await CreateAsync(label: "guest-wifi-for-the-contractor");
        Assert.Equal("guest-wifi-for-the-contractor", (await _env.ShareService.ListMineAsync(_owner)).Single().Label);
        Assert.Empty(await _env.ShareService.ListMineAsync(_eve));

        await using var root = await _env.Db.RootAsync();
        var blob = await root.ExecuteScalarAsync<byte[]>("SELECT label_enc FROM shares WHERE id = @id", new { id });
        Assert.DoesNotContain("guest-wifi", Encoding.UTF8.GetString(blob!));
    }

    [Fact]
    public async Task Opening_is_audited_without_an_actor_and_names_the_creator()
    {
        var id = await CreateAsync();
        await _env.ShareService.OpenAsync(Env.Req, id);

        var open = Assert.Single(await _env.AuditAsync("share.open"));
        Assert.Null(open.ActorId);
        Assert.Equal(id, open.TargetId);
        Assert.Equal(_owner.Id, open.Details["createdBy"].GetString());
    }

    [Fact]
    public async Task Malformed_ids_look_like_any_other_missing_share()
    {
        Assert.Equal(ShareService.GoneMessage, await OpenErrorAsync("not-a-guid"));
        Assert.Equal(ShareService.GoneMessage, await OpenErrorAsync(Guid.NewGuid().ToString()));
    }

    [Fact]
    public async Task Payload_size_expiry_and_label_are_checked()
    {
        await Assert.ThrowsAsync<InvalidInputException>(() => CreateAsync(payload: "%%% not base64"));
        await Assert.ThrowsAsync<InvalidInputException>(() => CreateAsync(payload: Payload(ShareService.MinPayloadBytes - 1)));
        await Assert.ThrowsAsync<InvalidInputException>(() => CreateAsync(payload: Payload(ShareService.MaxPayloadBytes + 1)));
        Assert.NotNull(await CreateAsync(payload: Payload(ShareService.MaxPayloadBytes)));
        await Assert.ThrowsAsync<InvalidInputException>(() => CreateAsync(expiresIn: "2d"));
        await Assert.ThrowsAsync<InvalidInputException>(() => CreateAsync(label: new string('x', ShareService.MaxLabelLength + 1)));
    }

    [Fact]
    public async Task Each_status_is_reported_to_the_owner()
    {
        var waiting = await CreateAsync("7d");
        var opened = await CreateAsync("7d");
        var revoked = await CreateAsync("7d");
        var expired = await CreateAsync("1h");
        await _env.ShareService.OpenAsync(Env.Req, opened);
        await _env.ShareService.RevokeAsync(_owner, Env.Req, revoked);
        _env.Clock.Advance(TimeSpan.FromHours(1));

        var byId = (await _env.ShareService.ListMineAsync(_owner)).ToDictionary(s => s.Id, s => s.Status);
        Assert.Equal(ShareStatus.Waiting, byId[waiting]);
        Assert.Equal(ShareStatus.Opened, byId[opened]);
        Assert.Equal(ShareStatus.Revoked, byId[revoked]);
        Assert.Equal(ShareStatus.Expired, byId[expired]);
    }
}
