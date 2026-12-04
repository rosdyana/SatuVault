using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Text;
using SatuVault.Services;

namespace SatuVault.Tests;

/// <summary>
/// Exercises RdpRelay.RelayAsync with real WebSocket framing over loopback TCP pairs (no HTTP server, no database).
/// Each test has a browser end and a gateway end on each side of the relay. Every await is bounded.
/// </summary>
public sealed class RdpRelayTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan Long = TimeSpan.FromMinutes(10);

    /// <summary>Two connected WebSocket ends over a loopback TCP connection. The HTTP handshake is skipped.</summary>
    private static async Task<(WebSocket Server, WebSocket Client)> PairAsync()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var clientTcp = new TcpClient();
        var connect = clientTcp.ConnectAsync(IPAddress.Loopback, port);
        using var accept = new CancellationTokenSource(Limit);
        var serverTcp = await listener.AcceptTcpClientAsync(accept.Token);
        await connect.WaitAsync(Limit);
        var server = WebSocket.CreateFromStream(serverTcp.GetStream(), new WebSocketCreationOptions { IsServer = true });
        var client = WebSocket.CreateFromStream(clientTcp.GetStream(), new WebSocketCreationOptions { IsServer = false });
        return (server, client);
    }

    private static async Task<(WebSocketMessageType Type, string Text)> ReceiveMessageAsync(WebSocket ws)
    {
        var buffer = new byte[64 * 1024];
        using var message = new MemoryStream();
        while (true)
        {
            using var timeout = new CancellationTokenSource(Limit);
            var r = await ws.ReceiveAsync(buffer, timeout.Token);
            Assert.NotEqual(WebSocketMessageType.Close, r.MessageType);
            message.Write(buffer, 0, r.Count);
            if (r.EndOfMessage) return (r.MessageType, Encoding.ASCII.GetString(message.ToArray()));
        }
    }

    /// <summary>Reads until a Close frame arrives, ignoring data, then answers it. Keeps the peer's side of the handshake going.</summary>
    private static async Task<WebSocketReceiveResult> ReceiveCloseAndReplyAsync(WebSocket ws)
    {
        var buffer = new byte[1024];
        while (true)
        {
            using var timeout = new CancellationTokenSource(Limit);
            var r = await ws.ReceiveAsync(buffer, timeout.Token);
            if (r.MessageType != WebSocketMessageType.Close) continue;
            if (ws.State == WebSocketState.CloseReceived)
                await ws.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", CancellationToken.None);
            return r;
        }
    }

    [Fact]
    public async Task Messages_keep_their_type_and_fragmentation_in_both_directions()
    {
        var (browserRelay, browserTest) = await PairAsync();
        var (gatewayRelay, gatewayTest) = await PairAsync();
        var relay = RdpRelay.RelayAsync(browserRelay, gatewayRelay, Long, Long, TimeSpan.FromMilliseconds(50));

        // Browser to gateway: one binary message sent as two fragments.
        await browserTest.SendAsync("abc"u8.ToArray(), WebSocketMessageType.Binary, endOfMessage: false, CancellationToken.None);
        await browserTest.SendAsync("def"u8.ToArray(), WebSocketMessageType.Binary, endOfMessage: true, CancellationToken.None);
        var (type1, text1) = await ReceiveMessageAsync(gatewayTest);
        Assert.Equal(WebSocketMessageType.Binary, type1);
        Assert.Equal("abcdef", text1);

        // Gateway to browser: a text message.
        await gatewayTest.SendAsync("hello"u8.ToArray(), WebSocketMessageType.Text, endOfMessage: true, CancellationToken.None);
        var (type2, text2) = await ReceiveMessageAsync(browserTest);
        Assert.Equal(WebSocketMessageType.Text, type2);
        Assert.Equal("hello", text2);

        // Browser closes: the gateway sees a close, and the relay reports who closed.
        var gatewayClose = ReceiveCloseAndReplyAsync(gatewayTest);
        var browserClose = ReceiveCloseAndReplyAsync(browserTest);
        await browserTest.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "bye", CancellationToken.None);
        Assert.Equal("browser closed", await relay.WaitAsync(Limit));
        await gatewayClose.WaitAsync(Limit);
        await browserClose.WaitAsync(Limit);
    }

    [Fact]
    public async Task A_gateway_close_status_is_passed_to_the_browser_and_reported_as_gateway_closed()
    {
        var (browserRelay, browserTest) = await PairAsync();
        var (gatewayRelay, gatewayTest) = await PairAsync();
        var relay = RdpRelay.RelayAsync(browserRelay, gatewayRelay, Long, Long, TimeSpan.FromMilliseconds(50));

        var browserClose = ReceiveCloseAndReplyAsync(browserTest);
        var gatewayClose = ReceiveCloseAndReplyAsync(gatewayTest);
        await gatewayTest.CloseOutputAsync((WebSocketCloseStatus)4001, "gateway says bye", CancellationToken.None);

        Assert.Equal("gateway closed", await relay.WaitAsync(Limit));
        var received = await browserClose.WaitAsync(Limit);
        Assert.Equal((WebSocketCloseStatus)4001, received.CloseStatus);
        await gatewayClose.WaitAsync(Limit);
    }

    [Fact]
    public async Task Idle_timeout_ends_the_relay_when_the_browser_is_silent()
    {
        var (browserRelay, browserTest) = await PairAsync();
        var (gatewayRelay, gatewayTest) = await PairAsync();
        var relay = RdpRelay.RelayAsync(browserRelay, gatewayRelay, TimeSpan.FromMilliseconds(300), Long, TimeSpan.FromMilliseconds(20));

        var peers = Task.WhenAll(ReceiveCloseAndReplyAsync(browserTest), ReceiveCloseAndReplyAsync(gatewayTest));
        Assert.Equal("idle", await relay.WaitAsync(Limit));
        await peers.WaitAsync(Limit);
    }

    [Fact]
    public async Task Browser_traffic_resets_the_idle_timer()
    {
        var (browserRelay, browserTest) = await PairAsync();
        var (gatewayRelay, gatewayTest) = await PairAsync();
        var relay = RdpRelay.RelayAsync(browserRelay, gatewayRelay, TimeSpan.FromMilliseconds(400), Long, TimeSpan.FromMilliseconds(20));
        var gatewayPeer = ReceiveCloseAndReplyAsync(gatewayTest);

        // About 720 ms in total, longer than the 400 ms idle limit, but never 400 ms without browser input.
        for (var i = 0; i < 12; i++)
        {
            await browserTest.SendAsync("x"u8.ToArray(), WebSocketMessageType.Binary, endOfMessage: true, CancellationToken.None);
            await Task.Delay(60);
        }
        Assert.False(relay.IsCompleted);

        var browserPeer = ReceiveCloseAndReplyAsync(browserTest);
        await browserTest.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", CancellationToken.None);
        Assert.Equal("browser closed", await relay.WaitAsync(Limit));
        await Task.WhenAll(gatewayPeer, browserPeer).WaitAsync(Limit);
    }

    [Fact]
    public async Task Hard_cap_ends_the_relay_even_with_traffic()
    {
        var (browserRelay, browserTest) = await PairAsync();
        var (gatewayRelay, gatewayTest) = await PairAsync();
        var relay = RdpRelay.RelayAsync(browserRelay, gatewayRelay, Long, TimeSpan.FromMilliseconds(200), TimeSpan.FromMilliseconds(20));

        var peers = Task.WhenAll(ReceiveCloseAndReplyAsync(browserTest), ReceiveCloseAndReplyAsync(gatewayTest));
        Assert.Equal("time limit", await relay.WaitAsync(Limit));
        await peers.WaitAsync(Limit);
    }
}
