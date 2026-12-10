using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Dapper;
using SatuVault.Data;
using SatuVault.Security;
using SatuVault.Services;

namespace SatuVault.Tests;

/// <summary>Personal Space at the service level: owner-only access, TOTP-gated reveal, encryption, audit content, concurrency.</summary>
public class PersonalTests : IAsyncLifetime
{
    private const string Title = "Zebra-Bank-Login";
    private const string Username = "zebra.owner@corp.test";
    private const string Password = "hunter-quartz-7731";
    private const string Notes = "unique-note-marker-4482";

    private Env _env = null!;
    private AppUser _owner = null!;
    private byte[] _ownerSecret = null!;
    private AppUser _eve = null!;
    private AppUser _admin = null!;

    public async Task InitializeAsync()
    {
        _env = await Env.CreateAsync();
        var (owner, ownerSecret) = await _env.EnrolledUserAsync("owner@corp.test");
        var (eve, _) = await _env.EnrolledUserAsync("eve@corp.test");
        var (admin, _) = await _env.EnrolledUserAsync("admin@corp.test");
        await _env.Users.SetAdminAsync(admin.Id, true);
        _owner = await _env.AsAppUserAsync(owner.Id);
        _ownerSecret = ownerSecret;
        _eve = await _env.AsAppUserAsync(eve.Id);
        _admin = await _env.AsAppUserAsync(admin.Id);
    }

    public async Task DisposeAsync() => await _env.DisposeAsync();

    private Task<string> CreateCredentialAsync() =>
        _env.Personal.CreateAsync(_owner, Env.Req, PersonalKind.Credential,
            new PersonalMeta(Title, Username, "https://bank.example.test", "bank"), new PersonalSecret(Password, null, Notes));

    [Fact]
    public async Task Owner_can_create_update_delete_restore_and_see_history() // P1
    {
        var id = await CreateCredentialAsync();
        var item = await _env.Personal.GetAsync(_owner, id);
        Assert.Equal(PersonalKind.Credential, item.Kind);
        Assert.Equal(1, item.Version);

        await _env.Personal.UpdateAsync(_owner, Env.Req, id, 1, item.Meta with { Tags = "bank,savings" }, new SecretPatch("new-pass-2", null, null));
        Assert.Equal(2, (await _env.Personal.GetAsync(_owner, id)).Version);

        await _env.Personal.SetDeletedAsync(_owner, Env.Req, id, true);
        Assert.Empty(await _env.Personal.ListAsync(_owner));
        Assert.Single(await _env.Personal.ListAsync(_owner, deleted: true));

        await _env.Personal.SetDeletedAsync(_owner, Env.Req, id, false);
        Assert.Single(await _env.Personal.ListAsync(_owner));

        var versions = await _env.Personal.VersionsAsync(_owner, id);
        Assert.Equal([1], versions.Select(v => v.Version));
        Assert.Equal(Password, (await _env.PersonalItems.GetSecretAsync(_owner.Id, id, 1))!.Password);

        var actions = (await _env.AuditAsync("personal.")).Select(e => e.Action);
        Assert.Equal(["personal.create", "personal.update", "personal.delete", "personal.restore"], actions);
        Assert.All(await _env.AuditAsync("personal."), e => Assert.Equal("personal", e.TargetType));
    }

    [Fact]
    public async Task Other_users_and_admins_get_not_found_and_leave_no_trace() // P2
    {
        var id = await CreateCredentialAsync();
        foreach (var other in new[] { _eve, _admin })
        {
            await Assert.ThrowsAsync<NotFoundException>(() => _env.Personal.GetAsync(other, id));
            await Assert.ThrowsAsync<NotFoundException>(() => _env.Personal.UpdateAsync(other, Env.Req, id, 1, new PersonalMeta("Hacked"), null));
            await Assert.ThrowsAsync<NotFoundException>(() => _env.Personal.SetDeletedAsync(other, Env.Req, id, true));
            await Assert.ThrowsAsync<NotFoundException>(() => _env.Personal.VersionsAsync(other, id));
            // Ownership is checked before the code, so the wrong code here is never counted or logged.
            await Assert.ThrowsAsync<NotFoundException>(() => _env.Personal.RevealAsync(other, Env.Req, id, "000000", "reveal", "password", null));
        }
        Assert.Empty(await _env.Personal.ListAsync(_admin));
        Assert.Empty(await _env.Personal.ListAsync(_eve));

        var current = await _env.Personal.GetAsync(_owner, id);
        Assert.Equal(1, current.Version);
        Assert.Equal(Title, current.Meta.Title);
        Assert.Empty(await _env.AuditAsync("personal.delete"));
        Assert.DoesNotContain(await _env.AuditAsync("totp."), e => e.TargetType == "personal");
    }

    [Fact]
    public async Task Reveal_needs_a_valid_code_and_each_code_works_once() // P3
    {
        var id = await CreateCredentialAsync();
        var right = _env.Code(_ownerSecret);
        var wrong = right == "000000" ? "111111" : "000000";

        var bad = await _env.Personal.RevealAsync(_owner, Env.Req, id, wrong, "reveal", "password", null);
        Assert.Equal(RevealStatus.BadCode, bad.Status);
        Assert.Single(await _env.AuditAsync("totp.failed"), e => e.TargetType == "personal");

        var ok = await _env.Personal.RevealAsync(_owner, Env.Req, id, right, "copy", "password", null);
        Assert.Equal(RevealStatus.Ok, ok.Status);
        Assert.Equal(Password, ok.Values!["password"]);
        Assert.Single(await _env.AuditAsync("personal.copy"));

        var reused = await _env.Personal.RevealAsync(_owner, Env.Req, id, right, "copy", "password", null);
        Assert.Equal(RevealStatus.BadCode, reused.Status);
    }

    [Fact]
    public async Task Ciphertext_in_personal_tables_has_no_plaintext() // P4
    {
        var id = await CreateCredentialAsync();
        await _env.Personal.CreateAsync(_owner, Env.Req, PersonalKind.Note,
            new PersonalMeta("Zebra-Note-Title", null, null, "zebra-tag"), new PersonalSecret(null, "Zebra secret body " + Notes, null));
        await _env.Personal.UpdateAsync(_owner, Env.Req, id, 1, new PersonalMeta(Title), new SecretPatch("rotated-" + Password, null, null));

        await using var root = await _env.Db.RootAsync();
        Assert.Equal(2, await root.ExecuteScalarAsync<int>("SELECT COUNT(*) FROM personal_items"));
        Assert.Equal(1, await root.ExecuteScalarAsync<int>("SELECT COUNT(*) FROM personal_item_versions"));
        foreach (var table in new[] { "personal_items", "personal_item_versions" })
        {
            var rows = await root.QueryAsync($"SELECT * FROM {table}");
            foreach (IDictionary<string, object?> row in rows)
                foreach (var v in row.Values)
                {
                    var text = v is byte[] b ? Encoding.UTF8.GetString(b) : v?.ToString() ?? "";
                    foreach (var needle in new[] { Title, Username, Password, Notes, "Zebra", "zebra" })
                        Assert.False(text.Contains(needle), $"{table} stores '{needle}' in plaintext");
                }
        }
    }

    [Fact]
    public async Task Moving_a_row_to_another_owner_breaks_decryption() // P5
    {
        var id = await CreateCredentialAsync();
        await using (var root = await _env.Db.RootAsync())
            await root.ExecuteAsync("UPDATE personal_items SET owner_id = @owner WHERE id = @id", new { owner = _eve.Id, id });

        await Assert.ThrowsAsync<NotFoundException>(() => _env.Personal.GetAsync(_owner, id));
        await Assert.ThrowsAnyAsync<CryptographicException>(() => _env.Personal.GetAsync(_eve, id));
    }

    [Fact]
    public async Task Audit_details_never_hold_the_title_or_username() // P6
    {
        var id = await CreateCredentialAsync();
        await _env.Personal.UpdateAsync(_owner, Env.Req, id, 1, new PersonalMeta(Title + " renamed", Username, null, "tag-x"),
            new SecretPatch(null, null, "changed notes", false));
        var right = _env.Code(_ownerSecret);
        await _env.Personal.RevealAsync(_owner, Env.Req, id, right, "copy", "password", null);
        await _env.Personal.RevealAsync(_owner, Env.Req, id, right == "000000" ? "111111" : "000000", "reveal", "password", null);
        await _env.Personal.SetDeletedAsync(_owner, Env.Req, id, true);

        var events = (await _env.AuditAsync("personal.")).Concat(await _env.AuditAsync("totp.")).ToList();
        Assert.Contains(events, e => e.Action == "personal.copy");
        Assert.Contains(events, e => e.Action == "totp.failed");
        foreach (var e in events)
        {
            var json = JsonSerializer.Serialize(e.Details);
            Assert.DoesNotContain(Title, json);
            Assert.DoesNotContain("renamed", json);
            Assert.DoesNotContain(Username, json);
            Assert.DoesNotContain("tag-x", json);
            Assert.DoesNotContain("changed notes", json);
            Assert.DoesNotContain(Password, json);
            Assert.DoesNotContain("\"label\"", json);
        }
    }

    [Fact]
    public async Task Stale_version_throws_concurrency_exception() // P7
    {
        var id = await CreateCredentialAsync();
        await _env.Personal.UpdateAsync(_owner, Env.Req, id, 1, new PersonalMeta(Title, "new.user@corp.test"), null);

        await Assert.ThrowsAsync<ConcurrencyException>(() =>
            _env.Personal.UpdateAsync(_owner, Env.Req, id, 1, new PersonalMeta(Title, "stale@corp.test"), null));
        Assert.Equal("new.user@corp.test", (await _env.Personal.GetAsync(_owner, id)).Meta.Username);
    }

    [Fact]
    public async Task Personal_rows_are_not_team_items() // P8
    {
        var teamId = await _env.Vault.CreateTeamAsync(_admin, Env.Req, "Ops", _admin.Id);
        _admin = await _env.AsAppUserAsync(_admin.Id);
        await _env.Vault.CreateItemAsync(_admin, Env.Req, teamId, ItemKind.Credential, null, null, new ItemMeta("Shared"), new ItemSecret("shared-pass"));
        await CreateCredentialAsync();

        Assert.Single(await _env.Items.ListAsync([teamId]));
        Assert.Empty(await _env.Personal.ListAsync(_admin));
    }

    [Fact]
    public async Task Title_is_required_and_notes_are_limited_to_4000_characters()
    {
        await Assert.ThrowsAsync<InvalidInputException>(() =>
            _env.Personal.CreateAsync(_owner, Env.Req, PersonalKind.Note, new PersonalMeta("  "), new PersonalSecret(null, "body", null)));
        var tooLong = new string('x', PersonalService.MaxNotesLength + 1);
        await Assert.ThrowsAsync<InvalidInputException>(() =>
            _env.Personal.CreateAsync(_owner, Env.Req, PersonalKind.Note, new PersonalMeta("Long"), new PersonalSecret(null, tooLong, null)));
        var exact = new string('x', PersonalService.MaxNotesLength);
        await _env.Personal.CreateAsync(_owner, Env.Req, PersonalKind.Note, new PersonalMeta("Exact"), new PersonalSecret(null, exact, null));
        Assert.Single(await _env.Personal.ListAsync(_owner), i => i.Meta.Title == "Exact");
    }
}
