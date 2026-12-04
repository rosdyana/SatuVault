using System.Net.WebSockets;
using Microsoft.Extensions.Options;
using SatuVault.Audit;
using SatuVault.Security;

namespace SatuVault.Services;

/// <summary>
/// Browser RDP: the browser's WebSocket is relayed to the gateway's loopback WebSocket. The gateway listens only on
/// 127.0.0.1, so browsers reach it through IIS on 443 and this endpoint. The bytes are not inspected or logged.
/// The ticket (from the start request) binds the socket to one session.
/// </summary>
public sealed class RdpRelay(SessionTickets tickets, VaultService vault, IRdpGateway gateway, IOptions<SatuOptions> options, ILogger<RdpRelay> log)
{
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan SendTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan CloseTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan WatchInterval = TimeSpan.FromSeconds(5);
    private const int BufferBytes = 64 * 1024;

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
        if (session is null || session.Protocol != "rdp")
        {
            ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }

        try
        {
            var server = await vault.GetServerAsync(user, session.ServerId);
            if (server.DeletedAt is not null) throw new NotFoundException("Server not found");
        }
        catch (AppException)
        {
            ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }

        if (!gateway.Enabled || gateway.UpstreamRdpUrl is not { } upstream)
        {
            ctx.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return;
        }

        var req = ctx.RequestInfo();
        var gw = new ClientWebSocket();
        gw.Options.Proxy = null; // the gateway is on loopback; never route through a configured proxy
        try
        {
            using var connectTimeout = new CancellationTokenSource(ConnectTimeout);
            await gw.ConnectAsync(upstream, connectTimeout.Token);
        }
        catch (Exception e)
        {
            gw.Dispose();
            log.LogWarning("RDP gateway connection failed for server {ServerId}: {Type}", session.ServerId, e.GetType().Name);
            try
            {
                await vault.LogGatewayErrorAsync(user.Id, req, session.ServerId, session.ItemId, session.Host, session.Port);
                await vault.LogSessionEndAsync(user.Id, req, session.ServerId, "rdp", TimeSpan.Zero, "gateway unavailable");
            }
            catch (Exception audit)
            {
                log.LogError("Could not record a gateway failure for server {ServerId}: {Type}", session.ServerId, audit.GetType().Name);
            }
            using var refused = await ctx.WebSockets.AcceptWebSocketAsync();
            await CloseQuietlyAsync(refused, WebSocketCloseStatus.EndpointUnavailable, "gateway unavailable");
            return;
        }

        using (gw)
        using (var browser = await ctx.WebSockets.AcceptWebSocketAsync())
        {
            var started = DateTime.UtcNow;
            string reason;
            try
            {
                reason = await RelayAsync(browser, gw, TimeSpan.FromMinutes(options.Value.IdleMinutes), TimeSpan.FromHours(options.Value.SessionHours), WatchInterval);
            }
            catch (Exception e)
            {
                log.LogWarning("RDP relay for server {ServerId} failed: {Type}", session.ServerId, e.GetType().Name);
                reason = "error";
            }

            try
            {
                await vault.LogSessionEndAsync(user.Id, req, session.ServerId, "rdp", DateTime.UtcNow - started, reason);
            }
            catch (Exception e)
            {
                log.LogError("Could not record the end of an RDP session for server {ServerId}: {Type}", session.ServerId, e.GetType().Name);
            }
        }
    }

    /// <summary>
    /// Pumps messages both ways until a side closes, a send or receive fails, or the idle / hard-cap limit is reached.
    /// Message type and fragmentation are forwarded as received. Returns the reason for the audit record.
    /// Idle time counts browser-to-gateway messages only.
    /// </summary>
    internal static async Task<string> RelayAsync(WebSocket browser, WebSocket gateway, TimeSpan idle, TimeSpan hardCap, TimeSpan watchInterval)
    {
        var started = DateTime.UtcNow;
        var st = new RelayState();
        var toBrowser = new SocketGate(browser);
        var toGateway = new SocketGate(gateway);
        using var cts = new CancellationTokenSource();

        var up = PumpAsync(browser, toGateway, st, cts, fromBrowser: true);
        var down = PumpAsync(gateway, toBrowser, st, cts, fromBrowser: false);
        var watchdog = WatchAsync(st, cts, started, idle, hardCap, watchInterval);
        try
        {
            await Task.Delay(Timeout.Infinite, cts.Token);
        }
        catch (OperationCanceledException)
        {
            // A pump or the watchdog ended the relay; st.Reason says why.
        }

        var reason = Interlocked.CompareExchange(ref st.Reason, "closed", null) ?? "closed";
        var status = ForwardableStatus(st.CloseStatus);
        // Closing through each socket's gate means no close can overlap a send on the same socket.
        // CloseOutputAsync (not CloseAsync) so it does not compete with the pending receive of the other pump.
        await Task.WhenAll(toBrowser.CloseAsync(status, reason), toGateway.CloseAsync(status, reason));

        var all = Task.WhenAll(up, down, watchdog);
        if (await Task.WhenAny(all, Task.Delay(CloseTimeout)) != all)
        {
            // A peer did not answer the close in time: abort so the pending receives end.
            Abort(browser);
            Abort(gateway);
        }
        try
        {
            await all;
        }
        catch (Exception)
        {
            // Pumps and the watchdog do not throw; this only guards against an unexpected fault.
        }
        return reason;
    }

    /// <summary>Forwards one direction. Any Close or failure ends the relay with a reason.</summary>
    private static async Task PumpAsync(WebSocket from, SocketGate to, RelayState st, CancellationTokenSource cts, bool fromBrowser)
    {
        var buffer = new byte[BufferBytes];
        try
        {
            while (true)
            {
                // No cancellation token: cancelling a receive aborts the socket, which would cut off the close handshake.
                var r = await from.ReceiveAsync(buffer, CancellationToken.None);
                if (r.MessageType == WebSocketMessageType.Close)
                {
                    Stop(st, cts, fromBrowser ? "browser closed" : "gateway closed", r.CloseStatus);
                    return;
                }
                if (fromBrowser) Interlocked.Exchange(ref st.LastInputTicks, DateTime.UtcNow.Ticks);
                await to.SendAsync(buffer.AsMemory(0, r.Count), r.MessageType, r.EndOfMessage);
            }
        }
        catch (Exception)
        {
            Stop(st, cts, "error", null);
        }
    }

    /// <summary>Hard cap on the whole session, and idle timeout on browser input.</summary>
    private static async Task WatchAsync(RelayState st, CancellationTokenSource cts, DateTime started, TimeSpan idle, TimeSpan hardCap, TimeSpan interval)
    {
        try
        {
            while (true)
            {
                await Task.Delay(interval, cts.Token);
                if (DateTime.UtcNow - started > hardCap)
                {
                    Stop(st, cts, "time limit", null);
                    return;
                }
                if (TimeSpan.FromTicks(DateTime.UtcNow.Ticks - Interlocked.Read(ref st.LastInputTicks)) > idle)
                {
                    Stop(st, cts, "idle", null);
                    return;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    /// <summary>The first reason wins; its close status is the one forwarded to the other side.</summary>
    private static void Stop(RelayState st, CancellationTokenSource cts, string why, WebSocketCloseStatus? status)
    {
        if (Interlocked.CompareExchange(ref st.Reason, why, null) is null) st.CloseStatus = status;
        try { cts.Cancel(); } catch (ObjectDisposedException) { }
    }

    /// <summary>Only codes that may be sent in a Close frame; anything else (no status, abnormal) becomes NormalClosure.</summary>
    private static WebSocketCloseStatus ForwardableStatus(WebSocketCloseStatus? s)
    {
        if (s is not { } v) return WebSocketCloseStatus.NormalClosure;
        var code = (int)v;
        var sendable = code is (>= 1000 and <= 1003) or (>= 1007 and <= 1011) or (>= 3000 and <= 4999);
        return sendable ? v : WebSocketCloseStatus.NormalClosure;
    }

    private static void Abort(WebSocket socket)
    {
        try { socket.Abort(); } catch (Exception) { }
    }

    private static async Task CloseQuietlyAsync(WebSocket socket, WebSocketCloseStatus status, string reason)
    {
        if (socket.State is not (WebSocketState.Open or WebSocketState.CloseReceived)) return;
        try
        {
            using var timeout = new CancellationTokenSource(CloseTimeout);
            await socket.CloseOutputAsync(status, reason, timeout.Token);
        }
        catch (Exception)
        {
        }
    }

    /// <summary>Mutable relay state shared by both pumps and the watchdog.</summary>
    private sealed class RelayState
    {
        public string? Reason;
        public WebSocketCloseStatus? CloseStatus;
        public long LastInputTicks = DateTime.UtcNow.Ticks;
    }

    /// <summary>
    /// One gate per socket: a data frame and a close frame never overlap on the same WebSocket.
    /// </summary>
    private sealed class SocketGate(WebSocket socket)
    {
        private readonly SemaphoreSlim _gate = new(1, 1);

        /// <summary>Forwards one frame (or fragment) with its message type and EndOfMessage flag unchanged.</summary>
        public async Task SendAsync(ReadOnlyMemory<byte> data, WebSocketMessageType type, bool endOfMessage)
        {
            await _gate.WaitAsync();
            try
            {
                using var timeout = new CancellationTokenSource(SendTimeout);
                await socket.SendAsync(data, type, endOfMessage, timeout.Token);
            }
            finally
            {
                _gate.Release();
            }
        }

        public async Task CloseAsync(WebSocketCloseStatus status, string reason)
        {
            if (!await _gate.WaitAsync(CloseTimeout)) return;
            try
            {
                if (socket.State is not (WebSocketState.Open or WebSocketState.CloseReceived)) return;
                using var timeout = new CancellationTokenSource(CloseTimeout);
                await socket.CloseOutputAsync(status, reason, timeout.Token);
            }
            catch (Exception e) when (e is WebSocketException or OperationCanceledException or ObjectDisposedException or InvalidOperationException)
            {
            }
            finally
            {
                _gate.Release();
            }
        }
    }
}
