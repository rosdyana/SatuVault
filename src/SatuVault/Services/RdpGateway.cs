using System.Buffers.Text;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Options;

namespace SatuVault.Services;

public interface IRdpGateway
{
    bool Enabled { get; }

    /// <summary>The gateway's loopback WebSocket (ws://127.0.0.1:7171/jet/rdp, or wss:// for https), or null when disabled.
    /// Only the RDP relay connects here; the browser never sees it.</summary>
    Uri? UpstreamRdpUrl { get; }

    /// <summary>
    /// Registers a one-off RDP connection with the gateway: a random proxy login for the browser and the real
    /// target credentials, which the gateway injects so the password never reaches the browser.
    /// </summary>
    Task<RdpGrant> ProvisionAsync(string host, int port, string targetUser, string targetPassword, CancellationToken ct);

    /// <summary>
    /// A grant for a connection where nothing is provisioned: the gateway forwards the bytes unchanged and the
    /// browser's RDP client does the login itself (NLA). No HTTP call is made and no credential is involved.
    /// </summary>
    RdpGrant CreatePassthroughGrant(string host, int port);
}

/// <summary>
/// What the browser needs to start the RDP connection. For a provisioned grant the proxy login is fake and single-use.
/// For a passthrough grant (manual credentials) the proxy fields are empty.
/// </summary>
public sealed record RdpGrant(string Token, string Destination, string ProxyUser, string ProxyPassword);

/// <summary>Used when the gateway is not configured: RDP sessions are refused before any credential is touched.</summary>
public sealed class DisabledRdpGateway : IRdpGateway
{
    public bool Enabled => false;
    public Uri? UpstreamRdpUrl => null;

    public Task<RdpGrant> ProvisionAsync(string host, int port, string targetUser, string targetPassword, CancellationToken ct) =>
        throw new InvalidOperationException("RDP gateway is not configured");

    public RdpGrant CreatePassthroughGrant(string host, int port) =>
        throw new InvalidOperationException("RDP gateway is not configured");
}

/// <summary>
/// Talks to Devolutions Gateway's preflight endpoint. Only the HTTP status is checked; response bodies are never logged.
/// </summary>
public sealed class RdpGateway : IRdpGateway
{
    private readonly HttpClient _http;
    private readonly GatewayTokens _tokens;
    private readonly GatewayOptions _opts;
    private readonly ILogger<RdpGateway> _log;
    private readonly string? _internalBase;
    private readonly Uri? _upstream;

    public RdpGateway(HttpClient http, GatewayTokens tokens, IOptions<SatuOptions> options, ILogger<RdpGateway> log)
    {
        _http = http;
        _tokens = tokens;
        _opts = options.Value.Gateway;
        _log = log;

        var inner = _opts.InternalUrl?.Trim().TrimEnd('/');
        if (!string.IsNullOrEmpty(inner)
            && Uri.TryCreate(inner, UriKind.Absolute, out var iu)
            && iu.Scheme is "http" or "https")
        {
            _internalBase = inner;
            // Same authority and path as the preflight base, with a WebSocket scheme.
            var scheme = iu.Scheme == "https" ? "wss://" : "ws://";
            _upstream = new Uri(scheme + inner[(iu.Scheme.Length + "://".Length)..] + "/jet/rdp");
        }
    }

    public bool Enabled => _opts.Enabled && _internalBase is not null;

    public Uri? UpstreamRdpUrl => Enabled ? _upstream : null;

    public async Task<RdpGrant> ProvisionAsync(string host, int port, string targetUser, string targetPassword, CancellationToken ct)
    {
        if (!Enabled || _internalBase is null)
            throw new InvalidOperationException("RDP gateway is not configured");

        var lifetime = TimeSpan.FromSeconds(_opts.TokenLifetimeSeconds);
        var proxyUser = "satu-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant();
        var proxyPassword = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var association = _tokens.CreateAssociation(host, port, lifetime, out _);
        var scope = _tokens.CreateScope("gateway.preflight", lifetime);

        var body = new[]
        {
            new PreflightOperation(
                Guid.NewGuid().ToString(),
                "provision-credentials",
                association,
                new Credential("username-password", proxyUser, proxyPassword),
                new Credential("username-password", targetUser, targetPassword)),
        };

        HttpResponseMessage res;
        try
        {
            res = await _http.PostAsJsonAsync($"{_internalBase}/jet/preflight?token={Uri.EscapeDataString(scope)}", body, ct);
        }
        catch (HttpRequestException)
        {
            throw Unavailable();
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested)
        {
            // The HttpClient timeout fired (the caller did not cancel).
            throw Unavailable();
        }

        using (res)
        {
            if (!res.IsSuccessStatusCode)
            {
                _log.LogWarning("RDP gateway preflight failed with HTTP {Status}", (int)res.StatusCode);
                throw Unavailable();
            }
        }

        return new RdpGrant(association, GatewayTokens.HostPort(host, port), proxyUser, proxyPassword);
    }

    public RdpGrant CreatePassthroughGrant(string host, int port)
    {
        if (!Enabled)
            throw new InvalidOperationException("RDP gateway is not configured");

        var association = _tokens.CreateAssociation(host, port, TimeSpan.FromSeconds(_opts.TokenLifetimeSeconds), out _);
        return new RdpGrant(association, GatewayTokens.HostPort(host, port), "", "");
    }

    private static AppException Unavailable() => new(502, "The RDP gateway is unavailable.");

    private sealed record PreflightOperation(
        [property: JsonPropertyName("id")] string Id,
        [property: JsonPropertyName("kind")] string Kind,
        [property: JsonPropertyName("token")] string Token,
        [property: JsonPropertyName("proxy_credential")] Credential ProxyCredential,
        [property: JsonPropertyName("target_credential")] Credential TargetCredential);

    private sealed record Credential(
        [property: JsonPropertyName("kind")] string Kind,
        [property: JsonPropertyName("username")] string Username,
        [property: JsonPropertyName("password")] string Password);
}
