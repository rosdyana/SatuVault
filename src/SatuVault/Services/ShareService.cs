using SatuVault.Audit;
using SatuVault.Crypto;
using SatuVault.Data;
using SatuVault.Security;

namespace SatuVault.Services;

public enum ShareStatus { Waiting, Opened, Expired, Revoked }

public sealed record ShareSummary(string Id, string? Label, DateTime CreatedAt, DateTime ExpiresAt, DateTime? OpenedAt, DateTime? RevokedAt, ShareStatus Status);

/// <summary>
/// One-time secure shares. The browser encrypts the text and keeps the key in the link's #fragment, so the server
/// only ever stores and returns ciphertext. A share opens once: the first open clears the payload, and missing,
/// opened, revoked and expired shares all give the same answer (404), so a link can't be probed.
/// </summary>
public sealed class ShareService(Db db, Shares shares, FieldCipher cipher, AuditLog audit, TimeProvider clock)
{
    public const int MaxPayloadBytes = 16 * 1024;
    /// <summary>iv (12) plus the GCM tag (16): the smallest payload the browser can produce.</summary>
    public const int MinPayloadBytes = 12 + 16;
    public const int MaxActivePerUser = 50;
    public const int MaxLabelLength = 200;
    public const string GoneMessage = "This link has expired or was already opened.";

    /// <summary>Longest base64 text that can decode to at most <see cref="MaxPayloadBytes"/>; checked before decoding.</summary>
    private const int MaxPayloadBase64Chars = (MaxPayloadBytes + 2) / 3 * 4;

    private static readonly Dictionary<string, TimeSpan> Expiries = new()
    {
        ["1h"] = TimeSpan.FromHours(1),
        ["24h"] = TimeSpan.FromHours(24),
        ["7d"] = TimeSpan.FromDays(7),
    };

    private static string PayloadAad(string id) => FieldCipher.Aad("shares", "payload", id);
    private static string LabelAad(string id) => FieldCipher.Aad("shares", "label", id);

    /// <summary>Stores the browser's ciphertext (base64 of iv || ciphertext) and returns the share id.</summary>
    public async Task<string> CreateAsync(AppUser u, RequestInfo req, string? payloadBase64, string? expiresIn, string? label)
    {
        if (string.IsNullOrEmpty(payloadBase64)) throw new InvalidInputException("The secret is empty");
        if (payloadBase64.Length > MaxPayloadBase64Chars) throw new InvalidInputException("The secret is too long");
        byte[] payload;
        try
        {
            payload = Convert.FromBase64String(payloadBase64);
        }
        catch (FormatException)
        {
            throw new InvalidInputException("The secret could not be read");
        }
        if (payload.Length < MinPayloadBytes) throw new InvalidInputException("The secret could not be read");
        if (payload.Length > MaxPayloadBytes) throw new InvalidInputException("The secret is too long");
        if (expiresIn is null || !Expiries.TryGetValue(expiresIn, out var lifetime))
            throw new InvalidInputException("Choose an expiry of 1 hour, 24 hours or 7 days");
        label = label?.Trim();
        if (string.IsNullOrEmpty(label)) label = null;
        if (label is { Length: > MaxLabelLength }) throw new InvalidInputException($"The label is at most {MaxLabelLength} characters");

        var now = clock.GetUtcNow().UtcDateTime;
        await shares.PurgeExpiredAsync(now);
        var id = Guid.NewGuid().ToString();
        await using var c = await db.OpenAsync();
        await using var tx = await c.BeginTransactionAsync();
        await Shares.LockOwnerAsync(c, tx, u.Id);
        if (await shares.CountActiveAsync(c, tx, u.Id, now) >= MaxActivePerUser)
            throw new InvalidInputException($"You can have at most {MaxActivePerUser} open links. Revoke one first.");
        await shares.InsertAsync(c, tx, id, u.Id,
            label is null ? null : cipher.EncryptString(label, LabelAad(id)),
            cipher.Encrypt(payload, PayloadAad(id)), now, now.Add(lifetime));
        await audit.WriteAsync(c, tx, u.Id, req, "share.create", "share", id, new { expiresIn });
        await tx.CommitAsync();
        return id;
    }

    /// <summary>
    /// Returns the ciphertext once. Runs in one transaction: the row is locked, checked, its payload cleared and
    /// the open audited (with no actor: the recipient is anonymous) before the commit.
    /// </summary>
    public async Task<string> OpenAsync(RequestInfo req, string id)
    {
        if (!Guid.TryParse(id, out _)) throw new NotFoundException(GoneMessage);
        var now = clock.GetUtcNow().UtcDateTime;
        await using var c = await db.OpenAsync();
        await using var tx = await c.BeginTransactionAsync();
        var row = await shares.LockAsync(c, tx, id);
        if (row is null || row.OpenedAt is not null || row.RevokedAt is not null || now >= row.ExpiresAt || row.PayloadEnc is null)
            throw new NotFoundException(GoneMessage);
        var payload = Convert.ToBase64String(cipher.Decrypt(row.PayloadEnc, PayloadAad(id)));
        await shares.MarkOpenedAsync(c, tx, id, now);
        await audit.WriteAsync(c, tx, null, req, "share.open", "share", id, new { createdBy = row.CreatedBy });
        await tx.CommitAsync();
        return payload;
    }

    /// <summary>Only the creator can revoke. Anyone else gets NotFound, as for a missing share.</summary>
    public async Task RevokeAsync(AppUser u, RequestInfo req, string id)
    {
        if (!Guid.TryParse(id, out _)) throw new NotFoundException("Share not found");
        var now = clock.GetUtcNow().UtcDateTime;
        await using var c = await db.OpenAsync();
        await using var tx = await c.BeginTransactionAsync();
        var row = await shares.LockAsync(c, tx, id);
        if (row is null || row.CreatedBy != u.Id) throw new NotFoundException("Share not found");
        if (row.OpenedAt is null && row.RevokedAt is null)
        {
            await shares.MarkRevokedAsync(c, tx, id, now);
            await audit.WriteAsync(c, tx, u.Id, req, "share.revoke", "share", id, new { });
        }
        await tx.CommitAsync();
    }

    /// <summary>The caller's own shares, newest first. Labels are decrypted for the owner only.</summary>
    public async Task<List<ShareSummary>> ListMineAsync(AppUser u)
    {
        var now = clock.GetUtcNow().UtcDateTime;
        await shares.PurgeExpiredAsync(now);
        var rows = await shares.ListByOwnerAsync(u.Id);
        return rows.Select(r => new ShareSummary(r.Id,
            r.LabelEnc is null ? null : cipher.DecryptString(r.LabelEnc, LabelAad(r.Id)),
            r.CreatedAt, r.ExpiresAt, r.OpenedAt, r.RevokedAt, StatusOf(r, now))).ToList();
    }

    private static ShareStatus StatusOf(Shares.Row r, DateTime now) =>
        r.RevokedAt is not null ? ShareStatus.Revoked
        : r.OpenedAt is not null ? ShareStatus.Opened
        : now >= r.ExpiresAt ? ShareStatus.Expired
        : ShareStatus.Waiting;
}
