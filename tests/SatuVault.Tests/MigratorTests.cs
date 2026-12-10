using Dapper;
using SatuVault.Data;

namespace SatuVault.Tests;

/// <summary>
/// `migrate --app-user` grants: every existing host of the user by default, one host when named,
/// and never creates an account. The lock-wait case is not covered: no blocking statement was
/// verified against MySQL 8.4 (see the report), so no timing-based test is added.
/// </summary>
public sealed class MigratorTests
{
    private const string Host1 = "10.9.0.1";
    private const string Host2 = "10.9.0.2";

    private static string NewUser() => $"mig_{Guid.NewGuid():N}"[..20];

    private static async Task CreateUserAsync(TestDb db, string user, params string[] hosts)
    {
        await using var c = await db.RootAsync();
        foreach (var h in hosts)
            await c.ExecuteAsync($"CREATE USER '{user}'@'{h}' IDENTIFIED BY 'pw-{h}'");
    }

    private static async Task DropUserAsync(TestDb db, string user)
    {
        await using var c = await db.RootAsync();
        await c.ExecuteAsync($"DROP USER IF EXISTS '{user}'@'{Host1}', '{user}'@'{Host2}'");
    }

    private static async Task<List<string>> GrantsAsync(TestDb db, string user, string host)
    {
        await using var c = await db.RootAsync();
        return (await c.QueryAsync<string>($"SHOW GRANTS FOR '{user}'@'{host}'")).ToList();
    }

    private static async Task<int> AccountCountAsync(TestDb db, string user)
    {
        await using var c = await db.RootAsync();
        return await c.ExecuteScalarAsync<int>("SELECT COUNT(*) FROM mysql.user WHERE user = @user", new { user });
    }

    [Fact]
    public async Task Without_host_grants_every_existing_host_on_every_app_table()
    {
        await using var db = await TestDb.CreateAsync();
        var user = NewUser();
        try
        {
            await CreateUserAsync(db, user, Host1, Host2);

            var hosts = await Migrator.GrantAppUserAsync(db.RootConnectionString, user);

            Assert.Equal(new[] { Host1, Host2 }, hosts);
            foreach (var host in new[] { Host1, Host2 })
            {
                var grants = await GrantsAsync(db, user, host);
                Assert.Contains(grants, g => g.Contains("`personal_items`") && g.Contains("UPDATE") && g.Contains("DELETE"));
                Assert.Contains(grants, g => g.Contains("`personal_item_versions`"));
                Assert.Contains(grants, g => g.Contains("`db_instances`"));
                var audit = grants.Where(g => g.Contains("`audit_events`")).ToList();
                Assert.Single(audit);
                Assert.Contains("SELECT", audit[0]);
                Assert.Contains("INSERT", audit[0]);
                Assert.DoesNotContain("UPDATE", audit[0]);
                Assert.DoesNotContain("DELETE", audit[0]);
            }
        }
        finally
        {
            await DropUserAsync(db, user);
        }
    }

    [Fact]
    public async Task Explicit_host_grants_only_that_host()
    {
        await using var db = await TestDb.CreateAsync();
        var user = NewUser();
        try
        {
            await CreateUserAsync(db, user, Host1, Host2);

            var hosts = await Migrator.GrantAppUserAsync(db.RootConnectionString, user, Host1);

            Assert.Equal(new[] { Host1 }, hosts);
            Assert.Contains(await GrantsAsync(db, user, Host1), g => g.Contains("`personal_items`"));
            Assert.DoesNotContain(await GrantsAsync(db, user, Host2), g => g.Contains("`personal_items`"));
        }
        finally
        {
            await DropUserAsync(db, user);
        }
    }

    [Fact]
    public async Task Unknown_user_throws_and_creates_no_account()
    {
        await using var db = await TestDb.CreateAsync();
        var user = NewUser();

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => Migrator.GrantAppUserAsync(db.RootConnectionString, user));

        Assert.Contains("does not exist", ex.Message);
        Assert.Contains("CREATE USER", ex.Message);
        Assert.Equal(0, await AccountCountAsync(db, user));
    }

    [Fact]
    public async Task Unknown_explicit_host_throws_lists_existing_hosts_and_creates_no_account()
    {
        await using var db = await TestDb.CreateAsync();
        var user = NewUser();
        try
        {
            await CreateUserAsync(db, user, Host1);

            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => Migrator.GrantAppUserAsync(db.RootConnectionString, user, Host2));

            Assert.Contains(Host1, ex.Message);
            Assert.DoesNotContain(Host2, ex.Message.Replace($"'{user}'@'{Host2}'", ""));
            Assert.Equal(1, await AccountCountAsync(db, user));
            await using var c = await db.RootAsync();
            Assert.Equal(0, await c.ExecuteScalarAsync<int>(
                "SELECT COUNT(*) FROM mysql.user WHERE user = @user AND host = @host", new { user, host = Host2 }));
        }
        finally
        {
            await DropUserAsync(db, user);
        }
    }
}
