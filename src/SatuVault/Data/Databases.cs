using Dapper;
using MySqlConnector;
using SatuVault.Crypto;

namespace SatuVault.Data;

public enum DbEngine { SqlServer, MySql, MariaDb, PostgreSql, Oracle, MongoDb, Redis, Other }

/// <summary>Display helpers for engines. The port is only shown when the record has none.</summary>
public static class DbEngines
{
    public static int DefaultPort(DbEngine engine) => engine switch
    {
        DbEngine.SqlServer => 1433,
        DbEngine.MySql or DbEngine.MariaDb => 3306,
        DbEngine.PostgreSql => 5432,
        DbEngine.Oracle => 1521,
        DbEngine.MongoDb => 27017,
        DbEngine.Redis => 6379,
        _ => 0,
    };

    /// <summary>"host:port" for display; the engine's default port fills in when none is set. Null when there is no host.</summary>
    public static string? Endpoint(DatabaseInfo info)
    {
        if (info.Host is null) return null;
        var port = info.Port ?? DefaultPort(info.Engine);
        return port > 0 ? $"{info.Host}:{port}" : info.Host;
    }

    public static string Label(DbEngine engine) => engine switch
    {
        DbEngine.SqlServer => "SQL Server",
        DbEngine.MySql => "MySQL",
        DbEngine.MariaDb => "MariaDB",
        DbEngine.PostgreSql => "PostgreSQL",
        DbEngine.Oracle => "Oracle",
        DbEngine.MongoDb => "MongoDB",
        DbEngine.Redis => "Redis",
        _ => "Other",
    };
}

/// <summary>
/// Database instance inventory. Not a secret, but encrypted at rest like servers.
/// No connection string or password here: credentials are items linked with DatabaseId.
/// </summary>
public sealed record DatabaseInfo(
    string Name,
    DbEngine Engine,
    string? Host = null,
    int? Port = null,
    string? Instance = null,
    string? DatabaseNames = null,
    string? Environment = null,
    string? Version = null,
    string? Location = null,
    string? Notes = null);

public sealed record DatabaseRecord(
    string Id,
    string TeamId,
    string? ServerId,
    DatabaseInfo Info,
    int Version,
    DateTime UpdatedAt,
    string UpdatedBy,
    DateTime? DeletedAt);

public sealed class Databases(Db db, FieldCipher cipher, TimeProvider clock)
{
    private static string Aad(string id, int v) => FieldCipher.Aad("db_instances", "data", $"{id}:v{v}");

    private sealed class Row
    {
        public string Id { get; set; } = "";
        public string TeamId { get; set; } = "";
        public string? ServerId { get; set; }
        public byte[] DataEnc { get; set; } = [];
        public int Version { get; set; }
        public DateTime UpdatedAt { get; set; }
        public string UpdatedBy { get; set; } = "";
        public DateTime? DeletedAt { get; set; }
    }

    private const string Columns = "id AS Id, team_id AS TeamId, server_id AS ServerId, data_enc AS DataEnc, version AS Version, updated_at AS UpdatedAt, updated_by AS UpdatedBy, deleted_at AS DeletedAt";

    private DatabaseRecord Map(Row r) => new(r.Id, r.TeamId, r.ServerId, cipher.DecryptJson<DatabaseInfo>(r.DataEnc, Aad(r.Id, r.Version)), r.Version, r.UpdatedAt, r.UpdatedBy, r.DeletedAt);

    public async Task<List<DatabaseRecord>> ListAsync(IEnumerable<string> teamIds, bool deleted = false)
    {
        var ids = teamIds.ToArray();
        if (ids.Length == 0) return [];
        await using var c = await db.OpenAsync();
        var rows = await c.QueryAsync<Row>(
            $"SELECT {Columns} FROM db_instances WHERE team_id IN @ids AND deleted_at IS {(deleted ? "NOT NULL" : "NULL")}", new { ids });
        return rows.Select(Map).OrderBy(d => d.Info.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Live (not deleted) databases linked to one server.</summary>
    public async Task<List<DatabaseRecord>> ListByServerAsync(string serverId)
    {
        await using var c = await db.OpenAsync();
        var rows = await c.QueryAsync<Row>(
            $"SELECT {Columns} FROM db_instances WHERE server_id = @serverId AND deleted_at IS NULL", new { serverId });
        return rows.Select(Map).OrderBy(d => d.Info.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public async Task<DatabaseRecord?> GetAsync(string id)
    {
        await using var c = await db.OpenAsync();
        var r = await c.QuerySingleOrDefaultAsync<Row>($"SELECT {Columns} FROM db_instances WHERE id = @id", new { id });
        return r is null ? null : Map(r);
    }

    public async Task<string> CreateAsync(MySqlConnection c, MySqlTransaction tx, string teamId, string? serverId, DatabaseInfo info, string by)
    {
        var id = Guid.NewGuid().ToString();
        var now = clock.GetUtcNow().UtcDateTime;
        await c.ExecuteAsync("""
            INSERT INTO db_instances (id, team_id, server_id, data_enc, version, created_at, created_by, updated_at, updated_by)
            VALUES (@id, @teamId, @serverId, @data, 1, @now, @by, @now, @by)
            """, new { id, teamId, serverId, data = cipher.EncryptJson(info, Aad(id, 1)), now, by }, tx);
        return id;
    }

    public async Task<int> UpdateAsync(MySqlConnection c, MySqlTransaction tx, string id, int expectedVersion, string? serverId, DatabaseInfo info, string by)
    {
        var next = expectedVersion + 1;
        var n = await c.ExecuteAsync("""
            UPDATE db_instances SET server_id = @serverId, data_enc = @data, version = @next, updated_at = @now, updated_by = @by
            WHERE id = @id AND version = @expectedVersion AND deleted_at IS NULL
            """, new { id, expectedVersion, next, serverId, by, now = clock.GetUtcNow().UtcDateTime, data = cipher.EncryptJson(info, Aad(id, next)) }, tx);
        if (n != 1) throw new ConcurrencyException();
        return next;
    }

    /// <summary>Soft delete; linked credentials keep working but lose the link.</summary>
    public async Task<bool> SetDeletedAsync(MySqlConnection c, MySqlTransaction tx, string id, bool deleted, string by)
    {
        var n = await c.ExecuteAsync(
            deleted
                ? "UPDATE db_instances SET deleted_at = @now, updated_by = @by WHERE id = @id AND deleted_at IS NULL"
                : "UPDATE db_instances SET deleted_at = NULL, updated_by = @by WHERE id = @id AND deleted_at IS NOT NULL",
            new { id, by, now = clock.GetUtcNow().UtcDateTime }, tx);
        return n == 1;
    }
}
