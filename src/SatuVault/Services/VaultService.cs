using SatuVault.Audit;
using SatuVault.Data;
using SatuVault.Security;

namespace SatuVault.Services;

public class AppException(int status, string message) : Exception(message)
{
    public int Status { get; } = status;
}

public sealed class NotFoundException(string what = "Not found") : AppException(404, what);
public sealed class ForbiddenException(string why = "You don't have access to this") : AppException(403, why);
public sealed class InvalidInputException(string why) : AppException(400, why);

public enum RevealStatus { Ok, BadCode, Locked, NotEnrolled }

public sealed record SecretPatch(string? Password, string? SecretText, string? Notes, bool ReplaceAll = false)
{
    public bool HasAny => !string.IsNullOrEmpty(Password) || !string.IsNullOrEmpty(SecretText) || !string.IsNullOrEmpty(Notes);
}

public sealed record RevealResult(RevealStatus Status, IReadOnlyDictionary<string, string?>? Values = null, int FailuresLeft = 0, DateTime? LockedUntil = null);

public enum SessionProtocol { Ssh, Rdp }

public sealed record SessionStartResult(RevealStatus Status, string? Ticket = null, int FailuresLeft = 0, DateTime? LockedUntil = null, RdpGrant? Rdp = null);

/// <summary>
/// Every state change and every secret access goes through here: permission check,
/// change, audit event (in the same transaction where there is one).
/// </summary>
public sealed class VaultService(Db db, Items items, Servers servers, Databases databases, Teams teams, Users users, AuditLog audit, SessionTickets tickets, IRdpGateway gateway)
{
    public static readonly string[] SecretFields = ["password", "secret", "notes"];

    // ---- items ----

    public async Task<Item> GetItemAsync(AppUser u, string id)
    {
        var item = await items.GetAsync(id) ?? throw new NotFoundException("Item not found");
        if (!u.CanView(item.TeamId)) throw new NotFoundException("Item not found");
        return item;
    }

    /// <summary>
    /// Verify the authenticator code, write the audit event, then decrypt. If the audit
    /// write fails nothing is returned.
    /// action: reveal | copy (one field) or edit (all secret fields, to prefill the edit form).
    /// </summary>
    public async Task<RevealResult> RevealAsync(AppUser u, RequestInfo req, string itemId, string code, string action, string? field, int? version)
    {
        if (action is not ("reveal" or "copy" or "edit")) throw new InvalidInputException("Unknown action");
        if (action != "edit" && (field is null || !SecretFields.Contains(field))) throw new InvalidInputException("Unknown field");
        var item = await GetItemAsync(u, itemId);
        if (action == "edit" && (item.DeletedAt is not null || version is not null)) throw new InvalidInputException("Only the current version can be edited");

        var check = await users.VerifyCodeAsync(u.Id, code);
        if (!check.Ok)
        {
            var locked = check.Outcome == TotpOutcome.Locked;
            await audit.WriteAsync(u.Id, req, locked ? "totp.locked" : "totp.failed", "item", item.Id,
                new { label = item.Meta.Title, action, field });
            return check.Outcome switch
            {
                TotpOutcome.Locked => new RevealResult(RevealStatus.Locked, LockedUntil: check.LockedUntil),
                TotpOutcome.NotEnrolled => new RevealResult(RevealStatus.NotEnrolled),
                _ => new RevealResult(RevealStatus.BadCode, FailuresLeft: check.FailuresLeft),
            };
        }

        var secret = await items.GetSecretAsync(item.Id, version) ?? throw new NotFoundException("Version not found");
        await audit.WriteAsync(u.Id, req, action == "edit" ? "item.reveal_for_edit" : $"item.{action}", "item", item.Id,
            new { label = item.Meta.Title, teamId = item.TeamId, field, version = version ?? item.Version });

        var values = action == "edit"
            ? SecretFields.ToDictionary(f => f, secret.Field)
            : new Dictionary<string, string?> { [field!] = secret.Field(field!) };
        return new RevealResult(RevealStatus.Ok, values);
    }

    private static string? Blank(string? s) => string.IsNullOrEmpty(s) ? null : s;

    private async Task CheckServerLinkAsync(string teamId, string? serverId)
    {
        if (serverId is null) return;
        var s = await servers.GetAsync(serverId);
        if (s is null || s.DeletedAt is not null || s.TeamId != teamId) throw new InvalidInputException("Linked server must belong to the same team");
    }

    private async Task CheckDatabaseLinkAsync(string teamId, string? databaseId)
    {
        if (databaseId is null) return;
        var d = await databases.GetAsync(databaseId);
        if (d is null || d.DeletedAt is not null || d.TeamId != teamId) throw new InvalidInputException("Linked database must belong to the same team");
    }

    private static ItemMeta Clean(ItemMeta m)
    {
        if (string.IsNullOrWhiteSpace(m.Title)) throw new InvalidInputException("Title is required");
        static string? N(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
        return new ItemMeta(m.Title.Trim(), N(m.Username), N(m.Url), N(m.Tags));
    }

    /// <summary>
    /// Password rotation interval: null (never) or 1..3650 days. Only credentials rotate; secret text never does.
    /// </summary>
    public static int? CheckRotation(int? days)
    {
        if (days is null) return null;
        if (days < 1 || days > 3650) throw new InvalidInputException("Change interval must be between 1 and 3650 days");
        return days;
    }

    public async Task<string> CreateItemAsync(AppUser u, RequestInfo req, string teamId, ItemKind kind, string? serverId, string? databaseId, ItemMeta meta, ItemSecret secret, int? rotateDays = null)
    {
        if (!u.CanEdit(teamId)) throw new ForbiddenException();
        meta = Clean(meta);
        var rotate = kind == ItemKind.Credential ? CheckRotation(rotateDays) : null;
        await CheckServerLinkAsync(teamId, serverId);
        await CheckDatabaseLinkAsync(teamId, databaseId);
        await using var c = await db.OpenAsync();
        await using var tx = await c.BeginTransactionAsync();
        var id = await items.CreateAsync(c, tx, teamId, kind, serverId, databaseId, meta, secret, u.Id, rotate);
        await audit.WriteAsync(c, tx, u.Id, req, "item.create", "item", id, new { label = meta.Title, teamId, kind = kind.ToString(), serverId, databaseId, rotateDays = rotate });
        await tx.CommitAsync();
        return id;
    }

    /// <summary>Keeps the item's current rotation interval (the rotation is not part of this form).</summary>
    public Task UpdateItemAsync(AppUser u, RequestInfo req, string id, int expectedVersion, string? serverId, string? databaseId, ItemMeta meta, SecretPatch? patch) =>
        UpdateItemCoreAsync(u, req, id, expectedVersion, serverId, databaseId, meta, patch, keepRotation: true, rotateDays: null);

    /// <summary>
    /// <paramref name="patch"/> null keeps the stored secret. Otherwise, without
    /// ReplaceAll only the non-empty fields replace stored ones (so typing a new password
    /// doesn't need the old notes); with ReplaceAll (the editor loaded the secrets with a
    /// code) the form's values replace everything, including clearing fields.
    /// <paramref name="rotateDays"/> null means "never rotate".
    /// </summary>
    public Task UpdateItemAsync(AppUser u, RequestInfo req, string id, int expectedVersion, string? serverId, string? databaseId, ItemMeta meta, SecretPatch? patch, int? rotateDays) =>
        UpdateItemCoreAsync(u, req, id, expectedVersion, serverId, databaseId, meta, patch, keepRotation: false, rotateDays);

    private async Task UpdateItemCoreAsync(AppUser u, RequestInfo req, string id, int expectedVersion, string? serverId, string? databaseId, ItemMeta meta, SecretPatch? patch,
        bool keepRotation, int? rotateDays)
    {
        var item = await GetItemAsync(u, id);
        if (item.DeletedAt is not null) throw new InvalidInputException("Restore the item before editing it");
        meta = Clean(meta);
        var rotate = keepRotation ? item.RotateDays
            : item.Kind == ItemKind.Credential ? CheckRotation(rotateDays) : null;
        await CheckServerLinkAsync(item.TeamId, serverId);
        await CheckDatabaseLinkAsync(item.TeamId, databaseId);
        var changed = new List<string>();
        if (meta.Title != item.Meta.Title) changed.Add("title");
        if (meta.Username != item.Meta.Username) changed.Add("username");
        if (meta.Url != item.Meta.Url) changed.Add("url");
        if (meta.Tags != item.Meta.Tags) changed.Add("tags");
        if (serverId != item.ServerId) changed.Add("server");
        if (databaseId != item.DatabaseId) changed.Add("database");
        if (rotate != item.RotateDays) changed.Add("rotation");

        ItemSecret? secret = null;
        if (patch is not null && (patch.ReplaceAll || patch.HasAny))
        {
            // Decrypted server-side only to merge; nothing is returned to the caller.
            var cur = await items.GetSecretAsync(id) ?? new ItemSecret();
            secret = patch.ReplaceAll
                ? new ItemSecret(Blank(patch.Password), Blank(patch.SecretText), Blank(patch.Notes))
                : new ItemSecret(Blank(patch.Password) ?? cur.Password, Blank(patch.SecretText) ?? cur.SecretText, Blank(patch.Notes) ?? cur.Notes);
            if (secret.Password != cur.Password) changed.Add("password");
            if (secret.SecretText != cur.SecretText) changed.Add("secret");
            if (secret.Notes != cur.Notes) changed.Add("notes");
            if (secret == cur) secret = null;
        }
        if (changed.Count == 0) return;

        // Only a password or secret text change restarts the rotation clock; notes and titles don't.
        var secretChanged = changed.Contains("password") || changed.Contains("secret");
        await using var c = await db.OpenAsync();
        await using var tx = await c.BeginTransactionAsync();
        var v = await items.UpdateAsync(c, tx, id, expectedVersion, serverId, databaseId, meta, secret, u.Id, rotate, secretChanged);
        await audit.WriteAsync(c, tx, u.Id, req, "item.update", "item", id,
            new { label = meta.Title, previousLabel = item.Meta.Title == meta.Title ? null : item.Meta.Title, teamId = item.TeamId, version = v, changed });
        await tx.CommitAsync();
    }

    public async Task SetItemDeletedAsync(AppUser u, RequestInfo req, string id, bool deleted)
    {
        var item = await GetItemAsync(u, id);
        // Members can delete; restoring is for managers (they review what was removed).
        if (!deleted && !u.CanManage(item.TeamId)) throw new ForbiddenException("Only team managers can restore items");
        await using var c = await db.OpenAsync();
        await using var tx = await c.BeginTransactionAsync();
        if (!await items.SetDeletedAsync(c, tx, id, deleted, u.Id)) return;
        await audit.WriteAsync(c, tx, u.Id, req, deleted ? "item.delete" : "item.restore", "item", id, new { label = item.Meta.Title, teamId = item.TeamId });
        await tx.CommitAsync();
    }

    // ---- servers ----

    public async Task<Server> GetServerAsync(AppUser u, string id)
    {
        var s = await servers.GetAsync(id) ?? throw new NotFoundException("Server not found");
        if (!u.CanView(s.TeamId)) throw new NotFoundException("Server not found");
        return s;
    }

    private static ServerInfo Clean(ServerInfo s)
    {
        if (string.IsNullOrWhiteSpace(s.Hostname)) throw new InvalidInputException("Hostname is required");
        static string? N(string? v) => string.IsNullOrWhiteSpace(v) ? null : v.Trim();
        if (N(s.IpAddress) is { } ip && !System.Net.IPAddress.TryParse(ip, out _)) throw new InvalidInputException("IP address is not valid");
        if (s.SshPort is { } sshPort && (sshPort < 1 || sshPort > 65535)) throw new InvalidInputException("SSH port must be between 1 and 65535");
        if (s.RdpPort is { } rdpPort && (rdpPort < 1 || rdpPort > 65535)) throw new InvalidInputException("RDP port must be between 1 and 65535");
        return new ServerInfo(s.Hostname.Trim(), N(s.IpAddress), N(s.Os), N(s.Cpu), N(s.Ram), N(s.Disk), N(s.AssetId), N(s.Environment), N(s.Location), N(s.Notes),
            s.SshPort, s.RdpPort, N(s.SshHostKey));
    }

    public async Task<string> CreateServerAsync(AppUser u, RequestInfo req, string teamId, ServerInfo info)
    {
        if (!u.CanEdit(teamId)) throw new ForbiddenException();
        info = Clean(info);
        await using var c = await db.OpenAsync();
        await using var tx = await c.BeginTransactionAsync();
        var id = await servers.CreateAsync(c, tx, teamId, info, u.Id);
        await audit.WriteAsync(c, tx, u.Id, req, "server.create", "server", id, new { label = info.Hostname, teamId, info.IpAddress, info.AssetId });
        await tx.CommitAsync();
        return id;
    }

    public async Task UpdateServerAsync(AppUser u, RequestInfo req, string id, int expectedVersion, ServerInfo info)
    {
        var s = await GetServerAsync(u, id);
        info = Clean(info);
        var changed = typeof(ServerInfo).GetProperties().Where(p => !Equals(p.GetValue(s.Info), p.GetValue(info))).Select(p => p.Name).ToList();
        await using var c = await db.OpenAsync();
        await using var tx = await c.BeginTransactionAsync();
        await servers.UpdateAsync(c, tx, id, expectedVersion, info, u.Id);
        // Inventory isn't secret, so old and new values are kept in the (encrypted) audit details.
        await audit.WriteAsync(c, tx, u.Id, req, "server.update", "server", id, new
        {
            label = info.Hostname,
            teamId = s.TeamId,
            changes = changed.ToDictionary(n => n, n => new
            {
                from = typeof(ServerInfo).GetProperty(n)!.GetValue(s.Info),
                to = typeof(ServerInfo).GetProperty(n)!.GetValue(info),
            }),
        });
        await tx.CommitAsync();
    }

    public async Task SetServerDeletedAsync(AppUser u, RequestInfo req, string id, bool deleted)
    {
        var s = await GetServerAsync(u, id);
        if (!deleted && !u.CanManage(s.TeamId)) throw new ForbiddenException("Only team managers can restore servers");
        await using var c = await db.OpenAsync();
        await using var tx = await c.BeginTransactionAsync();
        if (!await servers.SetDeletedAsync(c, tx, id, deleted, u.Id)) return;
        await audit.WriteAsync(c, tx, u.Id, req, deleted ? "server.delete" : "server.restore", "server", id, new { label = s.Info.Hostname, teamId = s.TeamId });
        await tx.CommitAsync();
    }

    public async Task LogRdpDownloadAsync(AppUser u, RequestInfo req, Server s) =>
        await audit.WriteAsync(u.Id, req, "server.rdp_download", "server", s.Id, new { label = s.Info.Hostname, teamId = s.TeamId });

    /// <summary>
    /// Verify the authenticator code and, if it matches, issue a short-lived ticket that the
    /// SSH bridge exchanges for the connection details. The secret is decrypted here, but it
    /// only ever goes into the server-side ticket, never to the browser.
    /// </summary>
    private const string RdpNotConfigured = "RDP in the browser is not configured";

    public async Task<SessionStartResult> StartSessionAsync(AppUser u, RequestInfo req, string serverId, string itemId, SessionProtocol protocol, string code, CancellationToken ct = default)
    {
        var server = await SessionServerAsync(u, serverId);
        var item = await GetItemAsync(u, itemId);
        if (item.DeletedAt is not null || item.ServerId != serverId) throw new NotFoundException("Credential not found");
        if (protocol == SessionProtocol.Rdp && !gateway.Enabled) throw new InvalidInputException(RdpNotConfigured);
        var protocolName = ProtocolName(protocol);

        var check = await users.VerifyCodeAsync(u.Id, code);
        if (!check.Ok)
        {
            var locked = check.Outcome == TotpOutcome.Locked;
            await audit.WriteAsync(u.Id, req, locked ? "totp.locked" : "totp.failed", "server", server.Id,
                new { label = server.Info.Hostname, action = "session", protocol = protocolName });
            return check.Outcome switch
            {
                TotpOutcome.Locked => new SessionStartResult(RevealStatus.Locked, LockedUntil: check.LockedUntil),
                TotpOutcome.NotEnrolled => new SessionStartResult(RevealStatus.NotEnrolled),
                _ => new SessionStartResult(RevealStatus.BadCode, FailuresLeft: check.FailuresLeft),
            };
        }

        var (host, port) = SessionTarget(server, protocol);
        await audit.WriteAsync(u.Id, req, "server.session_start", "server", server.Id, new
        {
            label = server.Info.Hostname, protocol = protocolName, itemId = item.Id, itemLabel = item.Meta.Title, host, port,
        });

        var secret = await items.GetSecretAsync(item.Id, null) ?? throw new NotFoundException("Credential not found");
        if (protocol == SessionProtocol.Rdp)
        {
            if (string.IsNullOrEmpty(secret.Password)) throw new InvalidInputException("This credential has no password");
            RdpGrant grant;
            try
            {
                grant = await gateway.ProvisionAsync(host, port, item.Meta.Username ?? "", secret.Password, ct);
            }
            catch (AppException)
            {
                await audit.WriteAsync(u.Id, req, "server.gateway_error", "server", server.Id,
                    new { label = server.Info.Hostname, protocol = protocolName, itemId = item.Id, host, port });
                throw;
            }
            // The relay exchanges this ticket for the connection; it carries no credential.
            var rdpTicket = IssueTicket(u.Id, server, item.Id, "rdp", host, port, username: null, password: null, privateKey: null);
            return new SessionStartResult(RevealStatus.Ok, rdpTicket, Rdp: grant);
        }

        var text = secret.SecretText?.Trim();
        var isKey = text is not null && text.StartsWith("-----BEGIN", StringComparison.Ordinal);
        var ticket = IssueTicket(u.Id, server, item.Id, "ssh", host, port, item.Meta.Username,
            password: secret.Password, privateKey: isKey ? secret.SecretText : null);
        return new SessionStartResult(RevealStatus.Ok, ticket);
    }

    /// <summary>
    /// Opens a session with a username and password typed in the browser, without a vault credential.
    /// Nothing is looked up or decrypted and nothing is stored. The password is never audited.
    /// SSH: the password goes into the server-side ticket, like a saved credential.
    /// RDP: the password never reaches SatuVault. The grant is a passthrough (nothing is provisioned at the
    /// gateway) and the browser's RDP client logs in itself.
    /// </summary>
    public async Task<SessionStartResult> StartManualSessionAsync(AppUser u, RequestInfo req, string serverId, SessionProtocol protocol, string username, string? password, CancellationToken ct = default)
    {
        var server = await SessionServerAsync(u, serverId);
        if (protocol == SessionProtocol.Rdp && !gateway.Enabled) throw new InvalidInputException(RdpNotConfigured);
        if (string.IsNullOrWhiteSpace(username)) throw new InvalidInputException("Username is required");
        if (protocol == SessionProtocol.Rdp && !string.IsNullOrEmpty(password))
            throw new InvalidInputException("The RDP password is entered in the browser and is not sent to SatuVault");
        if (protocol == SessionProtocol.Ssh && string.IsNullOrEmpty(password)) throw new InvalidInputException("Password is required");
        username = username.Trim();
        var protocolName = ProtocolName(protocol);

        var (host, port) = SessionTarget(server, protocol);
        await audit.WriteAsync(u.Id, req, "server.session_start", "server", server.Id, new
        {
            label = server.Info.Hostname, protocol = protocolName, mode = "manual", username, host, port,
        });

        if (protocol == SessionProtocol.Rdp)
        {
            var grant = gateway.CreatePassthroughGrant(host, port);
            var rdpTicket = IssueTicket(u.Id, server, itemId: null, "rdp", host, port, username: null, password: null, privateKey: null);
            return new SessionStartResult(RevealStatus.Ok, rdpTicket, Rdp: grant);
        }

        var ticket = IssueTicket(u.Id, server, itemId: null, "ssh", host, port, username, password: password, privateKey: null);
        return new SessionStartResult(RevealStatus.Ok, ticket);
    }

    /// <summary>The server a browser session may open: visible to the caller and not deleted.</summary>
    private async Task<Server> SessionServerAsync(AppUser u, string serverId)
    {
        var server = await GetServerAsync(u, serverId);
        if (server.DeletedAt is not null) throw new NotFoundException("Server not found");
        return server;
    }

    private static string ProtocolName(SessionProtocol protocol) => protocol == SessionProtocol.Rdp ? "rdp" : "ssh";

    /// <summary>Where the session connects: the IP address if set, otherwise the hostname, on the protocol's port.</summary>
    private static (string Host, int Port) SessionTarget(Server server, SessionProtocol protocol)
    {
        var host = server.Info.IpAddress ?? server.Info.Hostname;
        var port = protocol == SessionProtocol.Rdp ? server.Info.RdpPort ?? 3389 : server.Info.SshPort ?? 22;
        return (host, port);
    }

    private string IssueTicket(string userId, Server server, string? itemId, string protocol, string host, int port,
        string? username, string? password, string? privateKey) =>
        tickets.Issue(new SessionTicket(userId, server.Id, itemId, protocol, host, port, username, password, privateKey, ExpiresAt: default));

    /// <summary>Pin the SSH host key on first use. Only sets it if no key is pinned yet.</summary>
    public async Task PinHostKeyAsync(string userId, RequestInfo req, string serverId, string hostKey)
    {
        var s = await servers.GetAsync(serverId);
        if (s is null || s.DeletedAt is not null || s.Info.SshHostKey is not null) return;
        await using var c = await db.OpenAsync();
        await using var tx = await c.BeginTransactionAsync();
        await servers.UpdateAsync(c, tx, serverId, s.Version, s.Info with { SshHostKey = hostKey }, userId);
        await audit.WriteAsync(c, tx, userId, req, "server.hostkey_pinned", "server", serverId,
            new { label = s.Info.Hostname, teamId = s.TeamId, hostKey });
        await tx.CommitAsync();
    }

    public async Task LogHostKeyMismatchAsync(string userId, RequestInfo req, string serverId, string expected, string actual) =>
        await audit.WriteAsync(userId, req, "server.hostkey_mismatch", "server", serverId,
            new { label = (await servers.GetAsync(serverId))?.Info.Hostname, expected, actual });

    public async Task LogSessionEndAsync(string userId, RequestInfo req, string serverId, string protocol, TimeSpan duration, string? reason) =>
        await audit.WriteAsync(userId, req, "server.session_end", "server", serverId,
            new { label = (await servers.GetAsync(serverId))?.Info.Hostname, protocol, seconds = (int)duration.TotalSeconds, reason });

    /// <summary>
    /// The RDP relay could not reach the gateway for a session that was already started.
    /// </summary>
    public async Task LogGatewayErrorAsync(string userId, RequestInfo req, string serverId, string? itemId, string host, int port) =>
        await audit.WriteAsync(userId, req, "server.gateway_error", "server", serverId,
            new { label = (await servers.GetAsync(serverId))?.Info.Hostname, protocol = "rdp", itemId, host, port });

    // ---- databases ----

    public async Task<DatabaseRecord> GetDatabaseAsync(AppUser u, string id)
    {
        var d = await databases.GetAsync(id) ?? throw new NotFoundException("Database not found");
        if (!u.CanView(d.TeamId)) throw new NotFoundException("Database not found");
        return d;
    }

    private static DatabaseInfo Clean(DatabaseInfo d)
    {
        if (string.IsNullOrWhiteSpace(d.Name)) throw new InvalidInputException("Name is required");
        if (!Enum.IsDefined(d.Engine)) throw new InvalidInputException("Unknown engine");
        static string? N(string? v) => string.IsNullOrWhiteSpace(v) ? null : v.Trim();
        if (d.Port is { } port && (port < 1 || port > 65535)) throw new InvalidInputException("Port must be between 1 and 65535");
        return new DatabaseInfo(d.Name.Trim(), d.Engine, N(d.Host), d.Port, N(d.Instance), N(d.DatabaseNames), N(d.Environment), N(d.Version), N(d.Location), N(d.Notes));
    }

    /// <summary>Audit details show engines by name, not by enum number.</summary>
    private static object? ForAudit(object? v) => v is DbEngine e ? e.ToString() : v;

    public async Task<string> CreateDatabaseAsync(AppUser u, RequestInfo req, string teamId, string? serverId, DatabaseInfo info)
    {
        if (!u.CanEdit(teamId)) throw new ForbiddenException();
        info = Clean(info);
        await CheckServerLinkAsync(teamId, serverId);
        await using var c = await db.OpenAsync();
        await using var tx = await c.BeginTransactionAsync();
        var id = await databases.CreateAsync(c, tx, teamId, serverId, info, u.Id);
        await audit.WriteAsync(c, tx, u.Id, req, "database.create", "database", id, new { label = info.Name, teamId, engine = info.Engine.ToString(), serverId });
        await tx.CommitAsync();
        return id;
    }

    public async Task UpdateDatabaseAsync(AppUser u, RequestInfo req, string id, int expectedVersion, string? serverId, DatabaseInfo info)
    {
        var d = await GetDatabaseAsync(u, id);
        if (!u.CanEdit(d.TeamId)) throw new ForbiddenException();
        if (d.DeletedAt is not null) throw new InvalidInputException("Restore the database before editing it");
        info = Clean(info);
        await CheckServerLinkAsync(d.TeamId, serverId);
        var changes = new Dictionary<string, object?>();
        foreach (var p in typeof(DatabaseInfo).GetProperties())
        {
            var from = p.GetValue(d.Info);
            var to = p.GetValue(info);
            if (!Equals(from, to)) changes[p.Name] = new { from = ForAudit(from), to = ForAudit(to) };
        }
        if (serverId != d.ServerId) changes["server"] = new { from = d.ServerId, to = serverId };
        await using var c = await db.OpenAsync();
        await using var tx = await c.BeginTransactionAsync();
        var v = await databases.UpdateAsync(c, tx, id, expectedVersion, serverId, info, u.Id);
        // Inventory isn't secret, so old and new values are kept in the (encrypted) audit details.
        await audit.WriteAsync(c, tx, u.Id, req, "database.update", "database", id, new { label = info.Name, teamId = d.TeamId, version = v, changes });
        await tx.CommitAsync();
    }

    public async Task SetDatabaseDeletedAsync(AppUser u, RequestInfo req, string id, bool deleted)
    {
        var d = await GetDatabaseAsync(u, id);
        if (!u.CanEdit(d.TeamId)) throw new ForbiddenException();
        if (!deleted && !u.CanManage(d.TeamId)) throw new ForbiddenException("Only team managers can restore databases");
        await using var c = await db.OpenAsync();
        await using var tx = await c.BeginTransactionAsync();
        if (!await databases.SetDeletedAsync(c, tx, id, deleted, u.Id)) return;
        await audit.WriteAsync(c, tx, u.Id, req, deleted ? "database.delete" : "database.restore", "database", id, new { label = d.Info.Name, teamId = d.TeamId });
        await tx.CommitAsync();
    }

    // ---- teams ----

    public async Task<string> CreateTeamAsync(AppUser u, RequestInfo req, string name, string managerId)
    {
        if (!u.IsAdmin) throw new ForbiddenException("Only admins can create teams");
        if (string.IsNullOrWhiteSpace(name)) throw new InvalidInputException("Team name is required");
        var manager = await users.GetAsync(managerId) ?? throw new InvalidInputException("Manager not found");
        await using var c = await db.OpenAsync();
        await using var tx = await c.BeginTransactionAsync();
        var id = await teams.CreateAsync(c, tx, name.Trim(), u.Id, manager.Id);
        await audit.WriteAsync(c, tx, u.Id, req, "team.create", "team", id, new { label = name.Trim(), manager = manager.Email });
        await tx.CommitAsync();
        return id;
    }

    public async Task<Team> GetTeamAsync(AppUser u, string id)
    {
        if (!u.CanView(id)) throw new NotFoundException("Team not found");
        return await teams.GetAsync(id) ?? throw new NotFoundException("Team not found");
    }

    public async Task RenameTeamAsync(AppUser u, RequestInfo req, string id, string name)
    {
        var team = await GetTeamAsync(u, id);
        if (!u.CanManage(id)) throw new ForbiddenException();
        if (string.IsNullOrWhiteSpace(name)) throw new InvalidInputException("Team name is required");
        await using var c = await db.OpenAsync();
        await using var tx = await c.BeginTransactionAsync();
        await teams.RenameAsync(c, tx, id, name.Trim());
        await audit.WriteAsync(c, tx, u.Id, req, "team.rename", "team", id, new { label = name.Trim(), previousLabel = team.Name });
        await tx.CommitAsync();
    }

    public async Task DeleteTeamAsync(AppUser u, RequestInfo req, string id)
    {
        if (!u.IsAdmin) throw new ForbiddenException("Only admins can delete teams");
        var team = await GetTeamAsync(u, id);
        await using var c = await db.OpenAsync();
        await using var tx = await c.BeginTransactionAsync();
        if (!await teams.DeleteAsync(c, tx, id)) throw new InvalidInputException("Delete or move the team's items and servers first");
        await audit.WriteAsync(c, tx, u.Id, req, "team.delete", "team", id, new { label = team.Name });
        await tx.CommitAsync();
    }

    /// <summary>Add (or change the role of) a member, by the email they sign in with.</summary>
    public async Task SetMemberAsync(AppUser u, RequestInfo req, string teamId, string email, TeamRole role)
    {
        var team = await GetTeamAsync(u, teamId);
        if (!u.CanManage(teamId)) throw new ForbiddenException("Only team managers can change members");
        var member = await users.FindByEmailAsync(email) ?? throw new InvalidInputException("No user with that email has signed in yet. Ask them to sign in once first.");
        if (member.Disabled) throw new InvalidInputException("That user is disabled");
        await using var c = await db.OpenAsync();
        await using var tx = await c.BeginTransactionAsync();
        await teams.SetMemberAsync(c, tx, teamId, member.Id, role, u.Id);
        await audit.WriteAsync(c, tx, u.Id, req, "team.member_set", "team", teamId, new { label = team.Name, member = member.Email, memberId = member.Id, role = role.ToString() });
        await tx.CommitAsync();
    }

    public async Task RemoveMemberAsync(AppUser u, RequestInfo req, string teamId, string userId)
    {
        var team = await GetTeamAsync(u, teamId);
        if (!u.CanManage(teamId)) throw new ForbiddenException("Only team managers can change members");
        var member = await users.GetAsync(userId);
        await using var c = await db.OpenAsync();
        await using var tx = await c.BeginTransactionAsync();
        if (!await teams.RemoveMemberAsync(c, tx, teamId, userId)) return;
        await audit.WriteAsync(c, tx, u.Id, req, "team.member_remove", "team", teamId, new { label = team.Name, member = member?.Email, memberId = userId });
        await tx.CommitAsync();
    }

    // ---- admin ----

    private async Task RequireAdminCodeAsync(AppUser u, RequestInfo req, string code, string action, string targetId)
    {
        if (!u.IsAdmin) throw new ForbiddenException("Admins only");
        var check = await users.VerifyCodeAsync(u.Id, code);
        if (check.Ok) return;
        await audit.WriteAsync(u.Id, req, check.Outcome == TotpOutcome.Locked ? "totp.locked" : "totp.failed", "user", targetId, new { action });
        throw new InvalidInputException(check.Outcome == TotpOutcome.Locked ? "Too many wrong codes. Try again later." : "Wrong authenticator code");
    }

    public async Task SetAdminAsync(AppUser u, RequestInfo req, string userId, bool isAdmin, string code)
    {
        await RequireAdminCodeAsync(u, req, code, "admin.set", userId);
        if (!isAdmin && userId == u.Id) throw new InvalidInputException("You can't remove your own admin role");
        var target = await users.GetAsync(userId) ?? throw new NotFoundException("User not found");
        await users.SetAdminAsync(userId, isAdmin);
        await audit.WriteAsync(u.Id, req, isAdmin ? "admin.grant" : "admin.revoke", "user", userId, new { label = target.Email });
    }

    public async Task SetDisabledAsync(AppUser u, RequestInfo req, string userId, bool disabled, string code)
    {
        await RequireAdminCodeAsync(u, req, code, "user.disable", userId);
        if (userId == u.Id) throw new InvalidInputException("You can't disable yourself");
        var target = await users.GetAsync(userId) ?? throw new NotFoundException("User not found");
        await users.SetDisabledAsync(userId, disabled);
        await audit.WriteAsync(u.Id, req, disabled ? "user.disable" : "user.enable", "user", userId, new { label = target.Email });
    }

    public async Task ResetTotpAsync(AppUser u, RequestInfo req, string userId, string code)
    {
        await RequireAdminCodeAsync(u, req, code, "totp.reset", userId);
        var target = await users.GetAsync(userId) ?? throw new NotFoundException("User not found");
        await users.ResetTotpAsync(userId);
        await audit.WriteAsync(u.Id, req, "totp.reset", "user", userId, new { label = target.Email });
    }
}
