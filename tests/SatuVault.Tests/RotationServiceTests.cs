using SatuVault.Data;
using SatuVault.Security;
using SatuVault.Services;

namespace SatuVault.Tests;

/// <summary>
/// Rotation through the services: the clock moves only when the password or secret text changes, the interval
/// is audited as "rotation", the interval is validated, and the SQL due count matches the 14-day window.
/// </summary>
public class RotationServiceTests : IAsyncLifetime
{
    private Env _env = null!;
    private AppUser _admin = null!;
    private string _teamId = null!;

    public async Task InitializeAsync()
    {
        _env = await Env.CreateAsync();
        var (admin, _) = await _env.EnrolledUserAsync("admin@corp.test");
        await _env.Users.SetAdminAsync(admin.Id, true);
        _admin = await _env.AsAppUserAsync(admin.Id);
        _teamId = await _env.Vault.CreateTeamAsync(_admin, Env.Req, "Ops", admin.Id);
        _admin = await _env.AsAppUserAsync(admin.Id);
    }

    public async Task DisposeAsync() => await _env.DisposeAsync();

    private async Task<string> CredentialAsync(int? rotateDays = 90) => await _env.Vault.CreateItemAsync(_admin, Env.Req, _teamId, ItemKind.Credential, null, null,
        new ItemMeta("Router admin", "admin"), new ItemSecret(Password: "first-pass"), rotateDays);

    [Fact]
    public async Task Secret_changed_at_moves_only_when_the_password_or_secret_text_changes()
    {
        var id = await CredentialAsync();
        var created = _env.Clock.GetUtcNow().UtcDateTime;
        Assert.Equal(created, (await _env.Items.GetAsync(id))!.SecretChangedAt);

        _env.Clock.Advance(TimeSpan.FromDays(1));
        await _env.Vault.UpdateItemAsync(_admin, Env.Req, id, 1, null, null, new ItemMeta("Router admin (lab)", "admin"), null, 90);
        Assert.Equal(created, (await _env.Items.GetAsync(id))!.SecretChangedAt); // title-only edit

        _env.Clock.Advance(TimeSpan.FromDays(1));
        var changed = _env.Clock.GetUtcNow().UtcDateTime;
        await _env.Vault.UpdateItemAsync(_admin, Env.Req, id, 2, null, null, new ItemMeta("Router admin (lab)", "admin"),
            new SecretPatch("second-pass", null, null), 90);
        Assert.Equal(changed, (await _env.Items.GetAsync(id))!.SecretChangedAt); // password changed

        _env.Clock.Advance(TimeSpan.FromDays(1));
        await _env.Vault.UpdateItemAsync(_admin, Env.Req, id, 3, null, null, new ItemMeta("Router admin (lab)", "admin"),
            new SecretPatch(null, null, "new notes only"), 90);
        Assert.Equal(changed, (await _env.Items.GetAsync(id))!.SecretChangedAt); // notes alone don't restart the clock
    }

    [Fact]
    public async Task Secret_text_of_a_secret_item_restarts_the_clock_but_secret_items_never_rotate()
    {
        var id = await _env.Vault.CreateItemAsync(_admin, Env.Req, _teamId, ItemKind.Secret, null, null,
            new ItemMeta("API token"), new ItemSecret(SecretText: "token-1"), rotateDays: 90);
        var item = (await _env.Items.GetAsync(id))!;
        Assert.Null(item.RotateDays);

        _env.Clock.Advance(TimeSpan.FromDays(2));
        var changed = _env.Clock.GetUtcNow().UtcDateTime;
        await _env.Vault.UpdateItemAsync(_admin, Env.Req, id, 1, null, null, new ItemMeta("API token"), new SecretPatch(null, "token-2", null));
        Assert.Equal(changed, (await _env.Items.GetAsync(id))!.SecretChangedAt);
    }

    [Fact]
    public async Task A_rotation_change_is_audited_as_rotation_and_kept_by_edits_that_do_not_set_it()
    {
        var id = await CredentialAsync(rotateDays: null);
        await _env.Vault.UpdateItemAsync(_admin, Env.Req, id, 1, null, null, new ItemMeta("Router admin", "admin"), null, 180);
        Assert.Equal(180, (await _env.Items.GetAsync(id))!.RotateDays);

        var last = (await _env.AuditAsync("item.update")).Last();
        Assert.Equal(["rotation"], last.Details["changed"].EnumerateArray().Select(x => x.GetString()));

        // The editor-free overload keeps the interval and doesn't report a rotation change.
        await _env.Vault.UpdateItemAsync(_admin, Env.Req, id, 2, null, null, new ItemMeta("Router (renamed)", "admin"), null);
        Assert.Equal(180, (await _env.Items.GetAsync(id))!.RotateDays);
        var renamed = (await _env.AuditAsync("item.update")).Last();
        Assert.DoesNotContain("rotation", renamed.Details["changed"].EnumerateArray().Select(x => x.GetString()));
    }

    [Fact]
    public async Task Rotation_interval_outside_1_to_3650_days_is_rejected()
    {
        await Assert.ThrowsAsync<InvalidInputException>(() => CredentialAsync(rotateDays: 0));
        await Assert.ThrowsAsync<InvalidInputException>(() => CredentialAsync(rotateDays: 3651));
        var id = await CredentialAsync(rotateDays: 3650);
        await Assert.ThrowsAsync<InvalidInputException>(() =>
            _env.Vault.UpdateItemAsync(_admin, Env.Req, id, 1, null, null, new ItemMeta("Router admin", "admin"), null, -5));
        Assert.Equal(3650, (await _env.Items.GetAsync(id))!.RotateDays);

        // "Never" is null and always allowed.
        await _env.Vault.UpdateItemAsync(_admin, Env.Req, id, 1, null, null, new ItemMeta("Router admin", "admin"), null, null);
        Assert.Null((await _env.Items.GetAsync(id))!.RotateDays);
    }

    [Fact]
    public async Task Due_count_includes_items_due_within_14_days_and_skips_deleted_ones()
    {
        var id = await CredentialAsync(rotateDays: 30);
        var teams = new[] { _teamId };
        var now = _env.Clock.GetUtcNow().UtcDateTime;
        Assert.Equal(0, await _env.Items.CountRotationDueAsync(teams, now.AddDays(Rotation.DueSoonDays)));

        _env.Clock.Advance(TimeSpan.FromDays(16)); // due in exactly 14 days
        now = _env.Clock.GetUtcNow().UtcDateTime;
        Assert.Equal(1, await _env.Items.CountRotationDueAsync(teams, now.AddDays(Rotation.DueSoonDays)));
        Assert.Equal(0, await _env.Items.CountRotationDueAsync([], now.AddDays(Rotation.DueSoonDays)));

        await _env.Vault.SetItemDeletedAsync(_admin, Env.Req, id, true);
        Assert.Equal(0, await _env.Items.CountRotationDueAsync(teams, now.AddDays(Rotation.DueSoonDays)));
    }

    [Fact]
    public async Task Personal_credential_rotation_follows_the_same_rules()
    {
        var id = await _env.Personal.CreateAsync(_admin, Env.Req, PersonalKind.Credential,
            new PersonalMeta("Bank"), new PersonalSecret("p1", null, null), 90);
        var created = _env.Clock.GetUtcNow().UtcDateTime;
        Assert.Equal(created, (await _env.PersonalItems.GetAsync(_admin.Id, id))!.SecretChangedAt);

        _env.Clock.Advance(TimeSpan.FromDays(1));
        await _env.Personal.UpdateAsync(_admin, Env.Req, id, 1, new PersonalMeta("Bank (new)"), null, 90);
        Assert.Equal(created, (await _env.PersonalItems.GetAsync(_admin.Id, id))!.SecretChangedAt);

        _env.Clock.Advance(TimeSpan.FromDays(1));
        var changed = _env.Clock.GetUtcNow().UtcDateTime;
        await _env.Personal.UpdateAsync(_admin, Env.Req, id, 2, new PersonalMeta("Bank (new)"), new SecretPatch("p2", null, null), 90);
        Assert.Equal(changed, (await _env.PersonalItems.GetAsync(_admin.Id, id))!.SecretChangedAt);

        _env.Clock.Advance(TimeSpan.FromDays(1));
        await _env.Personal.UpdateAsync(_admin, Env.Req, id, 3, new PersonalMeta("Bank (new)"), new SecretPatch(null, null, "notes"), 90);
        Assert.Equal(changed, (await _env.PersonalItems.GetAsync(_admin.Id, id))!.SecretChangedAt);

        var rotationAudit = (await _env.AuditAsync("personal.create")).Single();
        Assert.Equal(90, rotationAudit.Details["rotateDays"].GetInt32());
        var updates = await _env.AuditAsync("personal.update");
        Assert.DoesNotContain("rotation", updates[0].Details["changed"].EnumerateArray().Select(x => x.GetString()));
        Assert.Contains("title", updates[0].Details["changed"].EnumerateArray().Select(x => x.GetString()));
        Assert.Contains("password", updates[1].Details["changed"].EnumerateArray().Select(x => x.GetString()));
        Assert.DoesNotContain("password", updates[2].Details["changed"].EnumerateArray().Select(x => x.GetString()));
    }

    [Fact]
    public async Task Personal_rotation_change_is_audited_and_notes_never_rotate()
    {
        var cred = await _env.Personal.CreateAsync(_admin, Env.Req, PersonalKind.Credential, new PersonalMeta("Mail"), new PersonalSecret("m1", null, null));
        await _env.Personal.UpdateAsync(_admin, Env.Req, cred, 1, new PersonalMeta("Mail"), null, 365);
        var audit = (await _env.AuditAsync("personal.update")).Single();
        Assert.Equal(["rotation"], audit.Details["changed"].EnumerateArray().Select(x => x.GetString()));

        await Assert.ThrowsAsync<InvalidInputException>(() =>
            _env.Personal.UpdateAsync(_admin, Env.Req, cred, 2, new PersonalMeta("Mail"), null, 4000));

        var note = await _env.Personal.CreateAsync(_admin, Env.Req, PersonalKind.Note, new PersonalMeta("Wi-Fi"), new PersonalSecret(null, "key", null), 90);
        Assert.Null((await _env.PersonalItems.GetAsync(_admin.Id, note))!.RotateDays);
    }

    [Fact]
    public async Task Personal_due_count_counts_only_credentials_in_the_window()
    {
        await _env.Personal.CreateAsync(_admin, Env.Req, PersonalKind.Credential, new PersonalMeta("Bank"), new PersonalSecret("b", null, null), 30);
        await _env.Personal.CreateAsync(_admin, Env.Req, PersonalKind.Note, new PersonalMeta("Note"), new PersonalSecret(null, "n", null), 30);
        var now = _env.Clock.GetUtcNow().UtcDateTime;
        Assert.Equal(0, await _env.PersonalItems.CountRotationDueAsync(_admin.Id, now.AddDays(Rotation.DueSoonDays)));

        _env.Clock.Advance(TimeSpan.FromDays(16));
        now = _env.Clock.GetUtcNow().UtcDateTime;
        Assert.Equal(1, await _env.PersonalItems.CountRotationDueAsync(_admin.Id, now.AddDays(Rotation.DueSoonDays)));
    }
}
