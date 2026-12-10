using System.Reflection;
using Dapper;
using MySqlConnector;

namespace SatuVault.Data;

public sealed class Db(string connectionString)
{
    private readonly string _cs = Normalize(connectionString);

    /// <summary>Ids are CHAR(36) strings in this app; stop the driver turning them into Guid.</summary>
    public static string Normalize(string cs) => new MySqlConnectionStringBuilder(cs) { GuidFormat = MySqlGuidFormat.None }.ConnectionString;

    public async Task<MySqlConnection> OpenAsync()
    {
        var c = new MySqlConnection(_cs);
        await c.OpenAsync();
        return c;
    }
}

/// <summary>Applies the embedded Data/Migrations/*.sql files once each, in name order.</summary>
public static class Migrator
{
    public static async Task<IReadOnlyList<string>> MigrateAsync(string adminConnectionString)
    {
        await using var c = new MySqlConnection(Db.Normalize(adminConnectionString));
        await c.OpenAsync();
        await c.ExecuteAsync("""
            CREATE TABLE IF NOT EXISTS schema_migrations (
                name VARCHAR(128) NOT NULL PRIMARY KEY,
                applied_at DATETIME(6) NOT NULL
            ) ENGINE=InnoDB
            """);
        var applied = (await c.QueryAsync<string>("SELECT name FROM schema_migrations")).ToHashSet();
        var done = new List<string>();
        var asm = Assembly.GetExecutingAssembly();
        foreach (var res in asm.GetManifestResourceNames().Where(n => n.EndsWith(".sql")).Order())
        {
            var name = res[(res.IndexOf("Migrations.", StringComparison.Ordinal) + "Migrations.".Length)..];
            if (applied.Contains(name)) continue;
            await using var stream = asm.GetManifestResourceStream(res)!;
            var sql = await new StreamReader(stream).ReadToEndAsync();
            // MySQL DDL auto-commits, so a failed file must be fixed by hand; keep files small.
            await c.ExecuteAsync(sql);
            await c.ExecuteAsync("INSERT INTO schema_migrations (name, applied_at) VALUES (@name, UTC_TIMESTAMP(6))", new { name });
            done.Add(name);
        }
        return done;
    }

    /// <summary>
    /// Least privilege for the app's own DB user: full DML on its tables, but only
    /// SELECT + INSERT on the audit trail. Grants every existing host of the user unless
    /// <paramref name="appHost"/> names one of them. Never creates an account.
    /// Returns the hosts that were granted.
    /// </summary>
    public static async Task<IReadOnlyList<string>> GrantAppUserAsync(string adminConnectionString, string appUser, string? appHost = null)
    {
        await using var c = new MySqlConnection(Db.Normalize(adminConnectionString));
        await c.OpenAsync();
        await c.ExecuteAsync("SET SESSION lock_wait_timeout = 15");
        var schema = c.Database;
        var user = Escape(appUser);
        var existing = (await c.QueryAsync<string>(
            "SELECT host FROM mysql.user WHERE user = @appUser ORDER BY host", new { appUser })).ToList();

        IReadOnlyList<string> hosts;
        if (appHost is null)
        {
            if (existing.Count == 0)
                throw new InvalidOperationException(
                    $"MySQL account '{user}' does not exist. Create it first: CREATE USER '{user}'@'<app server ip>' IDENTIFIED BY '...'");
            hosts = existing.Select(Escape).ToList(); // hosts go into SQL text: same character check as --app-host
        }
        else
        {
            var host = Escape(appHost);
            if (!existing.Contains(host))
                throw new InvalidOperationException(
                    $"MySQL account '{user}'@'{host}' does not exist. Hosts that exist for '{user}': {(existing.Count == 0 ? "(none)" : string.Join(", ", existing))}");
            hosts = [host];
        }

        var tables = (await c.QueryAsync<string>(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = @schema", new { schema })).ToList();
        foreach (var host in hosts)
        {
            var account = $"'{user}'@'{host}'";
            try
            {
                foreach (var t in tables)
                {
                    var privileges = t switch
                    {
                        "audit_events" => "SELECT, INSERT",
                        "schema_migrations" => "SELECT",
                        _ => "SELECT, INSERT, UPDATE, DELETE",
                    };
                    try
                    {
                        await c.ExecuteAsync($"REVOKE ALL PRIVILEGES ON `{schema}`.`{t}` FROM {account}");
                    }
                    catch (MySqlException e) when (e.ErrorCode == MySqlErrorCode.NonExistingTableGrant)
                    {
                        // nothing granted yet
                    }
                    await c.ExecuteAsync($"GRANT {privileges} ON `{schema}`.`{t}` TO {account}");
                }
            }
            catch (MySqlException e) when (e.ErrorCode is MySqlErrorCode.LockWaitTimeout or MySqlErrorCode.CommandTimeoutExpired)
            {
                throw new InvalidOperationException(
                    $"Timed out waiting for a lock while granting {account}. Another session holds a lock on the grant tables or an app table, often an open transaction in a database GUI. Find it with SHOW PROCESSLIST, commit/close or KILL it, then re-run.",
                    e);
            }
        }
        return hosts;
    }

    private static string Escape(string s) =>
        s.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '_' or '-' or '.' or '%')
            ? s
            : throw new ArgumentException($"Unsupported characters in MySQL account name: {s}");
}
