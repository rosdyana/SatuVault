using Dapper;
using MySqlConnector;
using SatuVault.Crypto;

namespace SatuVault.Data;

public enum PersonalKind { Credential, Note }

/// <summary>Shown in lists and detail pages without a code. Notes use only Title and Tags.</summary>
public sealed record PersonalMeta(string Title, string? Username = null, string? Url = null, string? Tags = null);

/// <summary>Only ever decrypted by the reveal endpoint, after an authenticator code. A note's body is SecretText.</summary>
public sealed record PersonalSecret(string? Password = null, string? SecretText = null, string? Notes = null)
{
    public string? Field(string name) => name switch
    {
        "password" => Password,
        "secret" => SecretText,
        "notes" => Notes,
        _ => null,
    };
}

public sealed record PersonalItem(
    string Id,
    string OwnerId,
    PersonalKind Kind,
    PersonalMeta Meta,
    int Version,
    DateTime CreatedAt,
    DateTime UpdatedAt,
    DateTime? DeletedAt,
    int? RotateDays = null,
    DateTime SecretChangedAt = default);

public sealed record PersonalItemVersion(int Version, PersonalMeta Meta, DateTime ChangedAt);

/// <summary>
/// Personal credentials and notes. Every query filters on owner_id, and the associated data
/// binds the owner id, so a row moved to another owner in SQL no longer decrypts.
/// </summary>
public sealed class PersonalItems(Db db, FieldCipher cipher, TimeProvider clock)
{
    private static string MetaAad(string id, string ownerId, int v) => FieldCipher.Aad("personal_items", "meta", $"{id}:{ownerId}:v{v}");
    private static string SecretAad(string id, string ownerId, int v) => FieldCipher.Aad("personal_items", "secret", $"{id}:{ownerId}:v{v}");

    private sealed class Row
    {
        public string Id { get; set; } = "";
        public string OwnerId { get; set; } = "";
        public string Kind { get; set; } = "";
        public byte[] MetaEnc { get; set; } = [];
        public int Version { get; set; }
        public DateTime CreatedAt { get; set; }
        public DateTime UpdatedAt { get; set; }
        public DateTime? DeletedAt { get; set; }
        public int? RotateDays { get; set; }
        public DateTime SecretChangedAt { get; set; }
    }

    private sealed class VersionRow
    {
        public int Version { get; set; }
        public byte[] MetaEnc { get; set; } = [];
        public DateTime ChangedAt { get; set; }
    }

    private const string Columns = """
        id AS Id, owner_id AS OwnerId, kind AS Kind, meta_enc AS MetaEnc, version AS Version,
        created_at AS CreatedAt, updated_at AS UpdatedAt, deleted_at AS DeletedAt,
        rotate_days AS RotateDays, secret_changed_at AS SecretChangedAt
        """;

    private PersonalItem Map(Row r) => new(r.Id, r.OwnerId, r.Kind == "note" ? PersonalKind.Note : PersonalKind.Credential,
        cipher.DecryptJson<PersonalMeta>(r.MetaEnc, MetaAad(r.Id, r.OwnerId, r.Version)), r.Version,
        r.CreatedAt, r.UpdatedAt, r.DeletedAt, r.RotateDays, r.SecretChangedAt);

    private static string KindText(PersonalKind k) => k == PersonalKind.Note ? "note" : "credential";

    public async Task<List<PersonalItem>> ListAsync(string ownerId, bool deleted = false)
    {
        await using var c = await db.OpenAsync();
        var rows = await c.QueryAsync<Row>($"""
            SELECT {Columns} FROM personal_items
            WHERE owner_id = @ownerId AND deleted_at IS {(deleted ? "NOT NULL" : "NULL")}
            """, new { ownerId });
        return rows.Select(Map).OrderBy(i => i.Meta.Title, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public async Task<PersonalItem?> GetAsync(string ownerId, string id)
    {
        await using var c = await db.OpenAsync();
        var r = await c.QuerySingleOrDefaultAsync<Row>(
            $"SELECT {Columns} FROM personal_items WHERE id = @id AND owner_id = @ownerId", new { id, ownerId });
        return r is null ? null : Map(r);
    }

    /// <summary>Decrypt the secret part of the current item, or of an older version. Only the owner's rows match.</summary>
    public async Task<PersonalSecret?> GetSecretAsync(string ownerId, string id, int? version = null)
    {
        await using var c = await db.OpenAsync();
        var current = await c.QuerySingleOrDefaultAsync<CurrentRow>(
            "SELECT secret_enc AS SecretEnc, version AS Version FROM personal_items WHERE id = @id AND owner_id = @ownerId",
            new { id, ownerId });
        if (current is null) return null;
        if (version is null || version == current.Version)
            return cipher.DecryptJson<PersonalSecret>(current.SecretEnc, SecretAad(id, ownerId, current.Version));
        var old = await c.QuerySingleOrDefaultAsync<byte[]?>("""
            SELECT v.secret_enc FROM personal_item_versions v
            JOIN personal_items p ON p.id = v.item_id
            WHERE v.item_id = @id AND v.version = @version AND p.owner_id = @ownerId
            """, new { id, version, ownerId });
        return old is null ? null : cipher.DecryptJson<PersonalSecret>(old, SecretAad(id, ownerId, version.Value));
    }

    public async Task<string> CreateAsync(MySqlConnection c, MySqlTransaction tx, string ownerId, PersonalKind kind, PersonalMeta meta, PersonalSecret secret, int? rotateDays = null)
    {
        var id = Guid.NewGuid().ToString();
        var now = clock.GetUtcNow().UtcDateTime;
        await c.ExecuteAsync("""
            INSERT INTO personal_items (id, owner_id, kind, meta_enc, secret_enc, version, rotate_days, secret_changed_at, created_at, updated_at)
            VALUES (@id, @ownerId, @kind, @meta, @secret, 1, @rotateDays, @now, @now, @now)
            """, new
        {
            id, ownerId, kind = KindText(kind), rotateDays,
            meta = cipher.EncryptJson(meta, MetaAad(id, ownerId, 1)),
            secret = cipher.EncryptJson(secret, SecretAad(id, ownerId, 1)),
            now,
        }, tx);
        return id;
    }

    /// <summary>
    /// Saves a new version. <paramref name="secret"/> null keeps the current secret.
    /// The previous version is kept in personal_item_versions.
    /// </summary>
    public async Task<int> UpdateAsync(MySqlConnection c, MySqlTransaction tx, string ownerId, string id, int expectedVersion, PersonalMeta meta, PersonalSecret? secret,
        int? rotateDays, bool secretChanged)
    {
        var cur = await c.QuerySingleOrDefaultAsync<CurrentRow?>("""
            SELECT meta_enc AS MetaEnc, secret_enc AS SecretEnc, version AS Version, updated_at AS UpdatedAt
            FROM personal_items WHERE id = @id AND owner_id = @ownerId AND deleted_at IS NULL FOR UPDATE
            """, new { id, ownerId }, tx);
        if (cur is null || cur.Version != expectedVersion) throw new ConcurrencyException();
        var v = cur.Version;
        await c.ExecuteAsync("""
            INSERT INTO personal_item_versions (item_id, version, meta_enc, secret_enc, changed_at, changed_by)
            VALUES (@id, @v, @meta, @secret, @at, @by)
            """, new { id, v, meta = cur.MetaEnc, secret = cur.SecretEnc, at = cur.UpdatedAt, by = ownerId }, tx);

        var next = v + 1;
        secret ??= cipher.DecryptJson<PersonalSecret>(cur.SecretEnc, SecretAad(id, ownerId, v));
        var now = clock.GetUtcNow().UtcDateTime;
        var n = await c.ExecuteAsync("""
            UPDATE personal_items SET meta_enc = @meta, secret_enc = @secret, version = @next, rotate_days = @rotateDays,
                   secret_changed_at = CASE WHEN @secretChanged THEN @now ELSE secret_changed_at END, updated_at = @now
            WHERE id = @id AND owner_id = @ownerId AND version = @expectedVersion AND deleted_at IS NULL
            """, new
        {
            id, ownerId, expectedVersion, next, now, rotateDays, secretChanged,
            meta = cipher.EncryptJson(meta, MetaAad(id, ownerId, next)),
            secret = cipher.EncryptJson(secret, SecretAad(id, ownerId, next)),
        }, tx);
        if (n != 1) throw new ConcurrencyException();
        return next;
    }

    /// <summary>The owner's live credentials whose password is due within the cut-off (overdue included). SQL only.</summary>
    public async Task<int> CountRotationDueAsync(string ownerId, DateTime soonCutoff)
    {
        await using var c = await db.OpenAsync();
        return await c.ExecuteScalarAsync<int>("""
            SELECT COUNT(*) FROM personal_items
            WHERE owner_id = @ownerId AND deleted_at IS NULL AND kind = 'credential' AND rotate_days IS NOT NULL
              AND secret_changed_at + INTERVAL rotate_days DAY <= @soonCutoff
            """, new { ownerId, soonCutoff });
    }

    public async Task<bool> SetDeletedAsync(MySqlConnection c, MySqlTransaction tx, string ownerId, string id, bool deleted) =>
        await c.ExecuteAsync(
            deleted
                ? "UPDATE personal_items SET deleted_at = @now WHERE id = @id AND owner_id = @ownerId AND deleted_at IS NULL"
                : "UPDATE personal_items SET deleted_at = NULL WHERE id = @id AND owner_id = @ownerId AND deleted_at IS NOT NULL",
            new { id, ownerId, now = clock.GetUtcNow().UtcDateTime }, tx) == 1;

    public async Task<List<PersonalItemVersion>> VersionsAsync(string ownerId, string id)
    {
        await using var c = await db.OpenAsync();
        var rows = await c.QueryAsync<VersionRow>("""
            SELECT v.version AS Version, v.meta_enc AS MetaEnc, v.changed_at AS ChangedAt
            FROM personal_item_versions v
            JOIN personal_items p ON p.id = v.item_id
            WHERE v.item_id = @id AND p.owner_id = @ownerId
            ORDER BY v.version DESC
            """, new { id, ownerId });
        return rows.Select(r => new PersonalItemVersion(r.Version,
            cipher.DecryptJson<PersonalMeta>(r.MetaEnc, MetaAad(id, ownerId, r.Version)), r.ChangedAt)).ToList();
    }

    private sealed class CurrentRow
    {
        public byte[] MetaEnc { get; set; } = [];
        public byte[] SecretEnc { get; set; } = [];
        public int Version { get; set; }
        public DateTime UpdatedAt { get; set; }
    }
}
