using Dapper;
using MySqlConnector;

namespace SatuVault.Data;

/// <summary>
/// One-time secure shares. The payload is base64(iv || AES-GCM ciphertext) made in the browser, wrapped again by
/// FieldCipher. The key is never stored: it lives only in the link's #fragment. Plaintext here: ids, timestamps.
/// </summary>
public sealed class Shares(Db db)
{
    public sealed class Row
    {
        public string Id { get; set; } = "";
        public string CreatedBy { get; set; } = "";
        public byte[]? LabelEnc { get; set; }
        public DateTime CreatedAt { get; set; }
        public DateTime ExpiresAt { get; set; }
        public DateTime? OpenedAt { get; set; }
        public DateTime? RevokedAt { get; set; }
        public byte[]? PayloadEnc { get; set; }
    }

    private const string Columns = """
        id AS Id, created_by AS CreatedBy, label_enc AS LabelEnc, created_at AS CreatedAt, expires_at AS ExpiresAt,
        opened_at AS OpenedAt, revoked_at AS RevokedAt, payload_enc AS PayloadEnc
        """;

    /// <summary>Shares the owner has that are still waiting: not opened, not revoked, not expired.</summary>
    public async Task<int> CountActiveAsync(MySqlConnection c, MySqlTransaction tx, string ownerId, DateTime now) =>
        await c.ExecuteScalarAsync<int>("""
            SELECT COUNT(*) FROM shares
            WHERE created_by = @ownerId AND opened_at IS NULL AND revoked_at IS NULL AND expires_at > @now
            """, new { ownerId, now }, tx);

    public async Task InsertAsync(MySqlConnection c, MySqlTransaction tx, string id, string ownerId, byte[]? labelEnc, byte[] payloadEnc, DateTime now, DateTime expiresAt) =>
        await c.ExecuteAsync("""
            INSERT INTO shares (id, created_by, label_enc, payload_enc, created_at, expires_at)
            VALUES (@id, @ownerId, @labelEnc, @payloadEnc, @now, @expiresAt)
            """, new { id, ownerId, labelEnc, payloadEnc, now, expiresAt }, tx);

    /// <summary>Reads one share and locks its row until the transaction ends.</summary>
    public async Task<Row?> LockAsync(MySqlConnection c, MySqlTransaction tx, string id) =>
        await c.QuerySingleOrDefaultAsync<Row>($"SELECT {Columns} FROM shares WHERE id = @id FOR UPDATE", new { id }, tx);

    public async Task MarkOpenedAsync(MySqlConnection c, MySqlTransaction tx, string id, DateTime now) =>
        await c.ExecuteAsync("UPDATE shares SET opened_at = @now, payload_enc = NULL WHERE id = @id", new { id, now }, tx);

    public async Task MarkRevokedAsync(MySqlConnection c, MySqlTransaction tx, string id, DateTime now) =>
        await c.ExecuteAsync("UPDATE shares SET revoked_at = @now, payload_enc = NULL WHERE id = @id", new { id, now }, tx);

    public async Task<List<Row>> ListByOwnerAsync(string ownerId)
    {
        await using var c = await db.OpenAsync();
        var rows = await c.QueryAsync<Row>($"SELECT {Columns} FROM shares WHERE created_by = @ownerId ORDER BY created_at DESC", new { ownerId });
        return rows.ToList();
    }

    /// <summary>Drops the payload of every share past its expiry. Metadata stays so the owner sees "Expired".</summary>
    public async Task PurgeExpiredAsync(DateTime now)
    {
        await using var c = await db.OpenAsync();
        await c.ExecuteAsync("UPDATE shares SET payload_enc = NULL WHERE expires_at < @now AND payload_enc IS NOT NULL", new { now });
    }

    /// <summary>Locks the owner's user row so concurrent creates for one user can't both pass the active-share limit.</summary>
    public static async Task LockOwnerAsync(MySqlConnection c, MySqlTransaction tx, string ownerId) =>
        await c.QueryAsync<string>("SELECT id FROM users WHERE id = @ownerId FOR UPDATE", new { ownerId }, tx);
}
