using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Renci.SshNet;
using Renci.SshNet.Common;
using SatuVault.Audit;
using SatuVault.Security;

namespace SatuVault.Services;

/// <summary>
/// Browser terminal: a WebSocket to an SSH shell. The browser never sees the credential. The
/// ticket (from the start request) carries the connection details; this relays bytes both ways.
/// </summary>
public sealed class SshBridge(SessionTickets tickets, VaultService vault, IOptions<SatuOptions> options, ILogger<SshBridge> log)
{
    private const int MaxMessageBytes = 64 * 1024;
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan PumpTimeout = TimeSpan.FromSeconds(5);

    public async Task RunAsync(HttpContext ctx)
    {
        if (!ctx.WebSockets.IsWebSocketRequest)
        {
            ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }
        // Same origin only: another site can't open this socket with the user's cookie.
        if (ctx.Request.Headers.Origin.ToString() != $"{ctx.Request.Scheme}://{ctx.Request.Host}")
        {
            ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }
        var user = ctx.RequireAppUser();
        var session = tickets.Consume(ctx.Request.Query["ticket"].ToString(), user.Id);
        // An RDP relay ticket carries no credentials; it must never open an SSH session.
        if (session is null || session.Protocol != "ssh")
        {
            ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }

        string? pinned;
        try
        {
            var server = await vault.GetServerAsync(user, session.ServerId);
            if (server.DeletedAt is not null) throw new NotFoundException("Server not found");
            pinned = server.Info.SshHostKey;
        }
        catch (AppException)
        {
            ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }

        using var socket = await ctx.WebSockets.AcceptWebSocketAsync();
        await RunSessionAsync(socket, user, ctx.RequestInfo(), session, pinned);
    }

    private async Task RunSessionAsync(WebSocket socket, AppUser user, RequestInfo req, SessionTicket session, string? pinned)
    {
        var started = DateTime.UtcNow;
        var st = new BridgeState();
        var send = new FrameWriter(socket);
        using var cts = new CancellationTokenSource();
        SshClient? client = null;
        ShellStream? shell = null;
        Task? outputPump = null, inputPump = null, watchdog = null;
        try
        {
            client = new SshClient(BuildConnection(session));
            client.HostKeyReceived += (_, e) =>
            {
                // Runs on the SSH thread: record only. Pinning, auditing and messages happen after Connect returns.
                st.ActualKey = $"{e.HostKeyName} SHA256:{e.FingerPrintSHA256}";
                e.CanTrust = pinned is null || st.ActualKey == pinned;
                st.HostKeyMismatch = !e.CanTrust;
            };

            try
            {
                await client.ConnectAsync(CancellationToken.None);
            }
            catch (Exception e)
            {
                if (st.HostKeyMismatch)
                {
                    await vault.LogHostKeyMismatchAsync(user.Id, req, session.ServerId, pinned ?? "", st.ActualKey ?? "");
                    await send.JsonAsync(new { type = "error", message = $"Host key changed (expected {pinned}, got {st.ActualKey}). Ask an editor to clear the pinned key if this is expected." });
                    Interlocked.CompareExchange(ref st.Reason, "hostkey mismatch", null);
                    return;
                }
                log.LogInformation("SSH connect failed for server {ServerId}: {Type}", session.ServerId, e.GetType().Name);
                await send.JsonAsync(new
                {
                    type = "error",
                    message = e is SshAuthenticationException
                        ? "Login failed. Check the username and the password or key saved on this credential."
                        : "Could not connect to the server. Check its address, port and network access.",
                });
                Interlocked.CompareExchange(ref st.Reason, "connect failed", null);
                return;
            }

            if (pinned is null && st.ActualKey is { } key)
            {
                try
                {
                    await vault.PinHostKeyAsync(user.Id, req, session.ServerId, key);
                    await send.JsonAsync(new { type = "info", message = $"Host key pinned: {key}" });
                }
                catch (Exception e)
                {
                    log.LogWarning("Could not pin the SSH host key for server {ServerId}: {Type}", session.ServerId, e.GetType().Name);
                }
            }

            shell = client.CreateShellStream("xterm-256color", 80, 24, 0, 0, 65536);
            outputPump = PumpOutputAsync(shell, send, st, cts);
            inputPump = PumpInputAsync(socket, shell, st, cts);
            watchdog = WatchAsync(st, cts, started, TimeSpan.FromMinutes(options.Value.IdleMinutes), TimeSpan.FromHours(options.Value.SessionHours));

            try
            {
                await Task.Delay(Timeout.Infinite, cts.Token);
            }
            catch (OperationCanceledException)
            {
                // A pump or the watchdog ended the session; st.Reason says why.
            }
        }
        catch (Exception e)
        {
            log.LogWarning("SSH session for server {ServerId} failed: {Type}", session.ServerId, e.GetType().Name);
            Interlocked.CompareExchange(ref st.Reason, "error", null);
        }
        finally
        {
            var reason = Interlocked.CompareExchange(ref st.Reason, "closed", null) ?? "closed";
            try { cts.Cancel(); } catch (ObjectDisposedException) { }
            shell?.Dispose();
            client?.Dispose();
            if (outputPump is not null) await WaitQuietlyAsync(outputPump);

            if (Explain(reason, options.Value) is { } message)
                await send.JsonAsync(new { type = "error", message });
            await CloseQuietlyAsync(socket, reason);
            if (inputPump is not null) await WaitQuietlyAsync(inputPump);
            if (watchdog is not null) await WaitQuietlyAsync(watchdog);

            try
            {
                await vault.LogSessionEndAsync(user.Id, req, session.ServerId, "ssh", DateTime.UtcNow - started, reason);
            }
            catch (Exception e)
            {
                log.LogError("Could not record the end of an SSH session for server {ServerId}: {Type}", session.ServerId, e.GetType().Name);
            }
        }
    }

    private static Renci.SshNet.ConnectionInfo BuildConnection(SessionTicket s)
    {
        var user = s.Username ?? "";
        AuthenticationMethod auth = s.PrivateKey is null
            ? new PasswordAuthenticationMethod(user, s.Password ?? "")
            : new PrivateKeyAuthenticationMethod(user, new PrivateKeyFile(new MemoryStream(Encoding.UTF8.GetBytes(s.PrivateKey)), s.Password ?? ""));
        return new Renci.SshNet.ConnectionInfo(s.Host, s.Port, user, auth) { Timeout = ConnectTimeout };
    }

    /// <summary>Shell output to the browser as binary frames.</summary>
    private static async Task PumpOutputAsync(ShellStream shell, FrameWriter send, BridgeState st, CancellationTokenSource cts)
    {
        var buffer = new byte[8192];
        try
        {
            while (true)
            {
                var n = await shell.ReadAsync(buffer, cts.Token);
                if (n == 0) break;
                await send.SendAsync(buffer.AsMemory(0, n), WebSocketMessageType.Binary);
            }
            Stop(st, cts, "shell closed");
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
            Stop(st, cts, "shell error");
        }
    }

    /// <summary>Browser input: binary frames are keystrokes; text frames are control messages (resize).</summary>
    private static async Task PumpInputAsync(WebSocket socket, ShellStream shell, BridgeState st, CancellationTokenSource cts)
    {
        var buffer = new byte[4096];
        using var message = new MemoryStream();
        try
        {
            while (true)
            {
                // Not tied to cts: a cancelled receive would abort the socket and no error frame could follow.
                var r = await socket.ReceiveAsync(buffer, CancellationToken.None);
                if (r.MessageType == WebSocketMessageType.Close)
                {
                    Stop(st, cts, "browser closed");
                    return;
                }
                if (message.Length + r.Count > MaxMessageBytes)
                {
                    Stop(st, cts, "message too large");
                    return;
                }
                message.Write(buffer, 0, r.Count);
                if (!r.EndOfMessage) continue;

                var data = message.ToArray();
                message.SetLength(0);
                if (r.MessageType == WebSocketMessageType.Binary)
                {
                    Interlocked.Exchange(ref st.LastInputTicks, DateTime.UtcNow.Ticks);
                    await shell.WriteAsync(data, CancellationToken.None);
                }
                else
                {
                    HandleControl(shell, data);
                }
            }
        }
        catch (Exception)
        {
            Stop(st, cts, "browser error");
        }
    }

    private static void HandleControl(ShellStream shell, byte[] data)
    {
        try
        {
            using var doc = JsonDocument.Parse(data);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return;
            if (!root.TryGetProperty("type", out var type) || type.ValueKind != JsonValueKind.String || type.GetString() != "resize") return;
            if (!root.TryGetProperty("cols", out var c) || !c.TryGetInt32(out var cols)) return;
            if (!root.TryGetProperty("rows", out var r) || !r.TryGetInt32(out var rows)) return;
            shell.ChangeWindowSize((uint)Math.Clamp(cols, 1, 1000), (uint)Math.Clamp(rows, 1, 500), 0, 0);
        }
        catch (JsonException)
        {
        }
    }

    /// <summary>Idle timeout (no keystrokes) and the absolute session cap.</summary>
    private static async Task WatchAsync(BridgeState st, CancellationTokenSource cts, DateTime started, TimeSpan idle, TimeSpan hardCap)
    {
        try
        {
            while (true)
            {
                await Task.Delay(TimeSpan.FromSeconds(5), cts.Token);
                if (DateTime.UtcNow - started > hardCap)
                {
                    Stop(st, cts, "time limit");
                    return;
                }
                if (TimeSpan.FromTicks(DateTime.UtcNow.Ticks - Interlocked.Read(ref st.LastInputTicks)) > idle)
                {
                    Stop(st, cts, "idle");
                    return;
                }
            }
        }
        catch (Exception)
        {
        }
    }

    private static void Stop(BridgeState st, CancellationTokenSource cts, string why)
    {
        Interlocked.CompareExchange(ref st.Reason, why, null);
        try { cts.Cancel(); } catch (ObjectDisposedException) { }
    }

    /// <summary>Message for the browser when the session ends for a reason it should see; null when nothing needs saying.</summary>
    private static string? Explain(string reason, SatuOptions o) => reason switch
    {
        "idle" => $"Disconnected after {o.IdleMinutes} minutes without input.",
        "time limit" => $"The session reached its {o.SessionHours}-hour limit.",
        "shell closed" => "The server closed the session.",
        "shell error" or "error" => "The session ended unexpectedly.",
        "message too large" => "Input was too large and the session was closed.",
        _ => null,
    };

    private static async Task WaitQuietlyAsync(Task t)
    {
        try { await t.WaitAsync(PumpTimeout); } catch (Exception) { }
    }

    private static async Task CloseQuietlyAsync(WebSocket socket, string reason)
    {
        if (socket.State is not (WebSocketState.Open or WebSocketState.CloseReceived)) return;
        try
        {
            using var timeout = new CancellationTokenSource(PumpTimeout);
            await socket.CloseAsync(WebSocketCloseStatus.NormalClosure, reason, timeout.Token);
        }
        catch (Exception)
        {
        }
    }

    /// <summary>Mutable session state shared by the SSH callback and the pumps.</summary>
    private sealed class BridgeState
    {
        public string? Reason;
        public long LastInputTicks = DateTime.UtcNow.Ticks;
        public string? ActualKey;
        public bool HostKeyMismatch;
    }

    /// <summary>Only one send may be in flight on a WebSocket; also drops frames once the socket is gone.</summary>
    private sealed class FrameWriter(WebSocket socket)
    {
        private readonly SemaphoreSlim _gate = new(1, 1);

        public async Task SendAsync(ReadOnlyMemory<byte> data, WebSocketMessageType type)
        {
            await _gate.WaitAsync();
            try
            {
                if (socket.State != WebSocketState.Open) return;
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                await socket.SendAsync(data, type, true, timeout.Token);
            }
            catch (Exception e) when (e is WebSocketException or OperationCanceledException)
            {
            }
            finally
            {
                _gate.Release();
            }
        }

        public Task JsonAsync(object payload) => SendAsync(JsonSerializer.SerializeToUtf8Bytes(payload), WebSocketMessageType.Text);
    }
}
