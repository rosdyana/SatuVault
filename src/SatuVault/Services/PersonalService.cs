using SatuVault.Audit;
using SatuVault.Data;
using SatuVault.Security;

namespace SatuVault.Services;

/// <summary>
/// Personal Space. Owner only: every method looks the item up by id AND owner, so another user
/// (admins included) gets NotFound. Audit details never hold the title, username or other content.
/// </summary>
public sealed class PersonalService(Db db, PersonalItems items, Users users, AuditLog audit)
{
    public const int MaxNotesLength = 4000;
    private const string Target = "personal";

    /// <summary>The item if the caller owns it. Anyone else, admins included, gets NotFound.</summary>
    public async Task<PersonalItem> GetAsync(AppUser u, string id)
    {
        var item = await items.GetAsync(u.Id, id) ?? throw new NotFoundException("Item not found");
        return item;
    }

    public Task<List<PersonalItem>> ListAsync(AppUser u, bool deleted = false) => items.ListAsync(u.Id, deleted);

    private static string? Blank(string? s) => string.IsNullOrEmpty(s) ? null : s;

    private static PersonalMeta CleanMeta(PersonalMeta m)
    {
        if (string.IsNullOrWhiteSpace(m.Title)) throw new InvalidInputException("Title is required");
        static string? N(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
        return new PersonalMeta(m.Title.Trim(), N(m.Username), N(m.Url), N(m.Tags));
    }

    /// <summary>Only the fields the kind uses are kept: a note has a body, a credential has a password and notes.</summary>
    private static PersonalSecret CleanSecret(PersonalKind kind, PersonalSecret s)
    {
        var clean = kind == PersonalKind.Note
            ? new PersonalSecret(null, Blank(s.SecretText), null)
            : new PersonalSecret(Blank(s.Password), null, Blank(s.Notes));
        if ((clean.SecretText?.Length ?? 0) > MaxNotesLength || (clean.Notes?.Length ?? 0) > MaxNotesLength)
            throw new InvalidInputException($"Notes are at most {MaxNotesLength} characters");
        return clean;
    }

    public async Task<string> CreateAsync(AppUser u, RequestInfo req, PersonalKind kind, PersonalMeta meta, PersonalSecret secret, int? rotateDays = null)
    {
        meta = CleanMeta(meta);
        secret = CleanSecret(kind, secret);
        var rotate = kind == PersonalKind.Credential ? VaultService.CheckRotation(rotateDays) : null;
        await using var c = await db.OpenAsync();
        await using var tx = await c.BeginTransactionAsync();
        var id = await items.CreateAsync(c, tx, u.Id, kind, meta, secret, rotate);
        await audit.WriteAsync(c, tx, u.Id, req, "personal.create", Target, id, new { kind = kind.ToString(), rotateDays = rotate });
        await tx.CommitAsync();
        return id;
    }

    /// <summary>Keeps the item's current rotation interval (the rotation is not part of this form).</summary>
    public Task UpdateAsync(AppUser u, RequestInfo req, string id, int expectedVersion, PersonalMeta meta, SecretPatch? patch) =>
        UpdateCoreAsync(u, req, id, expectedVersion, meta, patch, keepRotation: true, rotateDays: null);

    /// <summary>Like the six-argument overload, and also sets the rotation interval (null = never; notes never rotate).</summary>
    public Task UpdateAsync(AppUser u, RequestInfo req, string id, int expectedVersion, PersonalMeta meta, SecretPatch? patch, int? rotateDays) =>
        UpdateCoreAsync(u, req, id, expectedVersion, meta, patch, keepRotation: false, rotateDays);

    /// <summary>
    /// <paramref name="patch"/> null keeps the stored secret. Otherwise, without ReplaceAll only the
    /// non-empty fields replace stored ones; with ReplaceAll the form's values replace everything.
    /// The audit event names the changed fields (never their content).
    /// </summary>
    private async Task UpdateCoreAsync(AppUser u, RequestInfo req, string id, int expectedVersion, PersonalMeta meta, SecretPatch? patch,
        bool keepRotation, int? rotateDays)
    {
        var item = await GetAsync(u, id);
        if (item.DeletedAt is not null) throw new InvalidInputException("Restore the item before editing it");
        meta = CleanMeta(meta);
        var rotate = keepRotation ? item.RotateDays
            : item.Kind == PersonalKind.Credential ? VaultService.CheckRotation(rotateDays) : null;

        PersonalSecret? secret = null;
        var changed = new List<string>();
        if (meta.Title != item.Meta.Title) changed.Add("title");
        if (meta.Username != item.Meta.Username) changed.Add("username");
        if (meta.Url != item.Meta.Url) changed.Add("url");
        if (meta.Tags != item.Meta.Tags) changed.Add("tags");
        if (rotate != item.RotateDays) changed.Add("rotation");
        if (patch is not null && (patch.ReplaceAll || patch.HasAny))
        {
            // Decrypted server-side only to merge; nothing is returned to the caller.
            var cur = await items.GetSecretAsync(u.Id, id) ?? new PersonalSecret();
            var next = patch.ReplaceAll
                ? new PersonalSecret(Blank(patch.Password), Blank(patch.SecretText), Blank(patch.Notes))
                : new PersonalSecret(Blank(patch.Password) ?? cur.Password, Blank(patch.SecretText) ?? cur.SecretText, Blank(patch.Notes) ?? cur.Notes);
            next = CleanSecret(item.Kind, next);
            var curClean = CleanSecret(item.Kind, cur);
            if (next != curClean)
            {
                secret = next;
                if (next.Password != curClean.Password) changed.Add("password");
                if (next.SecretText != curClean.SecretText) changed.Add("secret");
                if (next.Notes != curClean.Notes) changed.Add("notes");
            }
        }
        if (meta == item.Meta && secret is null && rotate == item.RotateDays) return;

        // Only a password or secret text change restarts the rotation clock; notes and titles don't.
        var secretChanged = changed.Contains("password") || changed.Contains("secret");
        await using var c = await db.OpenAsync();
        await using var tx = await c.BeginTransactionAsync();
        var v = await items.UpdateAsync(c, tx, u.Id, id, expectedVersion, meta, secret, rotate, secretChanged);
        await audit.WriteAsync(c, tx, u.Id, req, "personal.update", Target, id, new { kind = item.Kind.ToString(), version = v, changed });
        await tx.CommitAsync();
    }

    public async Task SetDeletedAsync(AppUser u, RequestInfo req, string id, bool deleted)
    {
        var item = await GetAsync(u, id);
        await using var c = await db.OpenAsync();
        await using var tx = await c.BeginTransactionAsync();
        if (!await items.SetDeletedAsync(c, tx, u.Id, id, deleted)) return;
        await audit.WriteAsync(c, tx, u.Id, req, deleted ? "personal.delete" : "personal.restore", Target, id, new { kind = item.Kind.ToString() });
        await tx.CommitAsync();
    }

    public async Task<List<PersonalItemVersion>> VersionsAsync(AppUser u, string id)
    {
        await GetAsync(u, id);
        return await items.VersionsAsync(u.Id, id);
    }

    /// <summary>
    /// Verify the authenticator code, write the audit event, then decrypt. Only the owner gets this far:
    /// the ownership check runs before the code is checked, so a non-owner never uses up a code.
    /// action: reveal | copy (one field) or edit (all secret fields, to prefill the edit form).
    /// </summary>
    public async Task<RevealResult> RevealAsync(AppUser u, RequestInfo req, string id, string code, string action, string? field, int? version)
    {
        if (action is not ("reveal" or "copy" or "edit")) throw new InvalidInputException("Unknown action");
        if (action != "edit" && (field is null || !VaultService.SecretFields.Contains(field))) throw new InvalidInputException("Unknown field");
        var item = await GetAsync(u, id);
        if (action == "edit" && (item.DeletedAt is not null || version is not null)) throw new InvalidInputException("Only the current version can be edited");

        var check = await users.VerifyCodeAsync(u.Id, code);
        if (!check.Ok)
        {
            var locked = check.Outcome == TotpOutcome.Locked;
            await audit.WriteAsync(u.Id, req, locked ? "totp.locked" : "totp.failed", Target, item.Id,
                new { kind = item.Kind.ToString(), action, field });
            return check.Outcome switch
            {
                TotpOutcome.Locked => new RevealResult(RevealStatus.Locked, LockedUntil: check.LockedUntil),
                TotpOutcome.NotEnrolled => new RevealResult(RevealStatus.NotEnrolled),
                _ => new RevealResult(RevealStatus.BadCode, FailuresLeft: check.FailuresLeft),
            };
        }

        var secret = await items.GetSecretAsync(u.Id, item.Id, version) ?? throw new NotFoundException("Version not found");
        await audit.WriteAsync(u.Id, req, action == "edit" ? "personal.reveal_for_edit" : action == "copy" ? "personal.copy" : "personal.reveal",
            Target, item.Id, new { kind = item.Kind.ToString(), field, version = version ?? item.Version });

        var values = action == "edit"
            ? VaultService.SecretFields.ToDictionary(f => f, secret.Field)
            : new Dictionary<string, string?> { [field!] = secret.Field(field!) };
        return new RevealResult(RevealStatus.Ok, values);
    }
}
