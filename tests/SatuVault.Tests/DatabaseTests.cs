using System.Text;
using Dapper;
using SatuVault.Crypto;
using SatuVault.Data;
using SatuVault.Security;
using SatuVault.Services;

namespace SatuVault.Tests;

/// <summary>Pure helper checks: no MySQL needed.</summary>
public class DatabaseHelperTests
{
    [Fact]
    public void Endpoint_uses_the_engine_default_port_when_none_is_set()
    {
        Assert.Equal("db-01.corp.local:3306", DbEngines.Endpoint(new DatabaseInfo("orders", DbEngine.MySql, Host: "db-01.corp.local")));
        Assert.Equal("db-01.corp.local:3307", DbEngines.Endpoint(new DatabaseInfo("orders", DbEngine.MariaDb, Host: "db-01.corp.local", Port: 3307)));
        Assert.Equal("sql-01:1433", DbEngines.Endpoint(new DatabaseInfo("erp", DbEngine.SqlServer, Host: "sql-01")));
        Assert.Null(DbEngines.Endpoint(new DatabaseInfo("nohost", DbEngine.Redis)));
    }

    [Fact]
    public void Other_engine_without_a_port_shows_just_the_host()
    {
        Assert.Equal("legacy-01", DbEngines.Endpoint(new DatabaseInfo("legacy", DbEngine.Other, Host: "legacy-01")));
    }

    [Fact]
    public void Details_round_trip_through_the_cipher_and_are_bound_to_their_row_and_version()
    {
        var cipher = new FieldCipher(KeyRing.CreateNew(KeyProtection.None));
        var info = new DatabaseInfo("erp-prod", DbEngine.PostgreSql, Host: "pg-07", Port: null, Notes: "unique-marker-7731");
        var aad = FieldCipher.Aad("db_instances", "data", "row-1:v1");

        var blob = cipher.EncryptJson(info, aad);
        Assert.DoesNotContain("unique-marker-7731", System.Text.Encoding.UTF8.GetString(blob));
        Assert.Equal(info, cipher.DecryptJson<DatabaseInfo>(blob, aad));
        Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(() =>
            cipher.DecryptJson<DatabaseInfo>(blob, FieldCipher.Aad("db_instances", "data", "row-1:v2")));
    }
}

/// <summary>
/// Database inventory through VaultService over MySQL (least-privilege app user).
/// Needs the MySQL test container (SATU_TEST_MYSQL); see MySqlFixture.
/// </summary>
public class DatabaseTests : IAsyncLifetime
{
    private Env _env = null!;
    private AppUser _admin = null!;
    private AppUser _bob = null!;
    private AppUser _eve = null!;
    private string _teamId = null!;
    private string _otherTeamId = null!;

    public async Task InitializeAsync()
    {
        _env = await Env.CreateAsync();
        var (admin, _) = await _env.EnrolledUserAsync("admin@corp.test");
        await _env.Users.SetAdminAsync(admin.Id, true);
        var (bob, _) = await _env.EnrolledUserAsync("bob@corp.test");
        var (eve, _) = await _env.EnrolledUserAsync("eve@corp.test");
        _admin = await _env.AsAppUserAsync(admin.Id);
        _teamId = await _env.Vault.CreateTeamAsync(_admin, Env.Req, "Infrastructure", admin.Id);
        _otherTeamId = await _env.Vault.CreateTeamAsync(_admin, Env.Req, "Marketing", admin.Id);
        _admin = await _env.AsAppUserAsync(admin.Id);
        await _env.Vault.SetMemberAsync(_admin, Env.Req, _teamId, "bob@corp.test", TeamRole.Member);
        await _env.Vault.SetMemberAsync(_admin, Env.Req, _otherTeamId, "eve@corp.test", TeamRole.Member);
        _bob = await _env.AsAppUserAsync(bob.Id);
        _eve = await _env.AsAppUserAsync(eve.Id);
    }

    public async Task DisposeAsync() => await _env.DisposeAsync();

    private static DatabaseInfo Info(string name, string? serverNote = null) =>
        new(name, DbEngine.MySql, Host: "db-01.corp.local", Port: 3307, Environment: "Production", Notes: serverNote);

    private async Task<string> CreateDbAsync(string name, string? serverId = null) =>
        await _env.Vault.CreateDatabaseAsync(_bob, Env.Req, _teamId, serverId, Info(name));

    [Fact]
    public async Task Create_update_delete_restore_are_audited_and_versioned()
    {
        var id = await CreateDbAsync("orders-prod");
        await _env.Vault.UpdateDatabaseAsync(_bob, Env.Req, id, 1, null, Info("orders-prod", "moved to rack 4"));
        await _env.Vault.SetDatabaseDeletedAsync(_bob, Env.Req, id, true);

        // Restoring is for managers, not members.
        await Assert.ThrowsAsync<ForbiddenException>(() => _env.Vault.SetDatabaseDeletedAsync(_bob, Env.Req, id, false));
        await _env.Vault.SetDatabaseDeletedAsync(_admin, Env.Req, id, false);

        var d = await _env.Databases.GetAsync(id);
        Assert.NotNull(d);
        Assert.Null(d.DeletedAt);
        Assert.Equal(2, d.Version); // create = 1, update = 2; delete and restore don't bump it.
        Assert.Equal("moved to rack 4", d.Info.Notes);

        Assert.Single(await _env.AuditAsync("database.create"));
        var update = Assert.Single(await _env.AuditAsync("database.update"));
        Assert.Equal(id, update.TargetId);
        Assert.Contains("moved to rack 4", update.Details["changes"].GetRawText());
        Assert.Single(await _env.AuditAsync("database.delete"));
        Assert.Single(await _env.AuditAsync("database.restore"));
    }

    [Fact]
    public async Task Other_team_members_get_not_found_and_cannot_create_into_this_team()
    {
        var id = await CreateDbAsync("orders-prod");
        await Assert.ThrowsAsync<NotFoundException>(() => _env.Vault.GetDatabaseAsync(_eve, id));
        await Assert.ThrowsAsync<NotFoundException>(() => _env.Vault.UpdateDatabaseAsync(_eve, Env.Req, id, 1, null, Info("hijacked")));
        await Assert.ThrowsAsync<NotFoundException>(() => _env.Vault.SetDatabaseDeletedAsync(_eve, Env.Req, id, true));
        await Assert.ThrowsAsync<ForbiddenException>(() => _env.Vault.CreateDatabaseAsync(_eve, Env.Req, _teamId, null, Info("intruder")));
    }

    [Fact]
    public async Task Linking_a_database_to_a_server_of_another_team_is_invalid()
    {
        var foreignServer = await _env.Vault.CreateServerAsync(_eve, Env.Req, _otherTeamId, new ServerInfo("app-02.corp.local"));
        await Assert.ThrowsAsync<InvalidInputException>(() => _env.Vault.CreateDatabaseAsync(_bob, Env.Req, _teamId, foreignServer, Info("orders")));
    }

    [Fact]
    public async Task Items_cannot_link_a_database_of_another_team()
    {
        var foreignDb = await _env.Vault.CreateDatabaseAsync(_eve, Env.Req, _otherTeamId, null, Info("marketing-db"));
        await Assert.ThrowsAsync<InvalidInputException>(() => _env.Vault.CreateItemAsync(_bob, Env.Req, _teamId, ItemKind.Credential, null, foreignDb,
            new ItemMeta("orders login", "root"), new ItemSecret(Password: "p")));

        var ownDb = await CreateDbAsync("orders-prod");
        var item = await _env.Vault.CreateItemAsync(_bob, Env.Req, _teamId, ItemKind.Credential, null, ownDb,
            new ItemMeta("orders login", "root"), new ItemSecret(Password: "p"));
        Assert.Equal(ownDb, (await _env.Items.GetAsync(item))!.DatabaseId);
        await Assert.ThrowsAsync<InvalidInputException>(() => _env.Vault.UpdateItemAsync(_bob, Env.Req, item, 1, null, foreignDb,
            new ItemMeta("orders login", "root"), null));
    }

    [Fact]
    public async Task List_by_server_returns_only_that_servers_live_databases()
    {
        var s1 = await _env.Vault.CreateServerAsync(_bob, Env.Req, _teamId, new ServerInfo("app-01.corp.local"));
        var s2 = await _env.Vault.CreateServerAsync(_bob, Env.Req, _teamId, new ServerInfo("app-02.corp.local"));
        var a = await CreateDbAsync("a", s1);
        var b = await CreateDbAsync("b", s1);
        await CreateDbAsync("c", s2);
        var gone = await CreateDbAsync("gone", s1);
        await _env.Vault.SetDatabaseDeletedAsync(_bob, Env.Req, gone, true);

        var onS1 = await _env.Databases.ListByServerAsync(s1);
        Assert.Equal(new HashSet<string> { a, b }, onS1.Select(d => d.Id).ToHashSet());
        Assert.Single(await _env.Databases.ListByServerAsync(s2));
    }

    [Fact]
    public async Task Details_are_encrypted_at_rest_and_round_trip()
    {
        var id = await _env.Vault.CreateDatabaseAsync(_bob, Env.Req, _teamId, null,
            new DatabaseInfo("erp-prod", DbEngine.PostgreSql, Host: "pg-07.corp.local", Notes: "unique-marker-7731"));

        await using var root = await _env.Db.RootAsync();
        var blob = await root.QuerySingleAsync<byte[]>("SELECT data_enc FROM db_instances WHERE id = @id", new { id });
        var text = Encoding.UTF8.GetString(blob);
        Assert.DoesNotContain("unique-marker-7731", text);
        Assert.DoesNotContain("pg-07.corp.local", text);

        var got = await _env.Databases.GetAsync(id);
        Assert.Equal(DbEngine.PostgreSql, got!.Info.Engine);
        Assert.Equal("pg-07.corp.local", got.Info.Host);
        Assert.Equal("unique-marker-7731", got.Info.Notes);
    }

    [Fact]
    public async Task Name_is_required_and_port_must_be_in_range()
    {
        await Assert.ThrowsAsync<InvalidInputException>(() => _env.Vault.CreateDatabaseAsync(_bob, Env.Req, _teamId, null, new DatabaseInfo("  ", DbEngine.MySql)));
        await Assert.ThrowsAsync<InvalidInputException>(() => _env.Vault.CreateDatabaseAsync(_bob, Env.Req, _teamId, null, new DatabaseInfo("x", DbEngine.MySql, Port: 70000)));
    }

    [Fact]
    public async Task Team_with_live_databases_cannot_be_deleted()
    {
        await CreateDbAsync("orders-prod");
        await Assert.ThrowsAsync<InvalidInputException>(() => _env.Vault.DeleteTeamAsync(_admin, Env.Req, _teamId));
    }
}
