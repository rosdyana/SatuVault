using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using SatuVault.Crypto;
using SatuVault.Pages.Servers;
using SatuVault.Services;

namespace SatuVault.Tests;

public sealed class GatewayTests : IDisposable
{
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);

    private readonly string _dir = Directory.CreateTempSubdirectory().FullName;
    private readonly RSA _rsa = RSA.Create(2048);
    private readonly FakeTimeProvider _clock = new(Now);

    public void Dispose()
    {
        _rsa.Dispose();
        Directory.Delete(_dir, recursive: true);
    }

    private GatewayTokens Tokens()
    {
        var path = Path.Combine(_dir, "gateway-provisioner.key");
        GatewayTokens.SaveProvisionerKey(path, _rsa, KeyProtection.None);
        return new GatewayTokens(path, _clock);
    }

    private static SatuOptions Options(bool enabled = true) => new()
    {
        Gateway = new GatewayOptions
        {
            Enabled = enabled,
            InternalUrl = "http://127.0.0.1:7171",
            TokenLifetimeSeconds = 60,
        },
    };

    private RdpGateway Gateway(HttpMessageHandler handler, bool enabled = true) =>
        new(new HttpClient(handler), Tokens(), Microsoft.Extensions.Options.Options.Create(Options(enabled)), NullLogger<RdpGateway>.Instance);

    private static byte[] Base64UrlDecode(string s)
    {
        var padded = s.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(padded.PadRight(padded.Length + (4 - padded.Length % 4) % 4, '='));
    }

    /// <summary>Returns header, payload, the signed bytes (header.payload) and the signature of a compact JWT.</summary>
    private static (JsonElement Header, JsonElement Payload, byte[] Signed, byte[] Signature) Split(string jwt)
    {
        var parts = jwt.Split('.');
        Assert.Equal(3, parts.Length);
        Assert.DoesNotContain('=', jwt);
        var header = JsonSerializer.Deserialize<JsonElement>(Base64UrlDecode(parts[0]));
        var payload = JsonSerializer.Deserialize<JsonElement>(Base64UrlDecode(parts[1]));
        return (header, payload, Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}"), Base64UrlDecode(parts[2]));
    }

    private bool VerifyWithPublicKey(byte[] signed, byte[] signature, RSA signer)
    {
        using var pub = RSA.Create();
        pub.ImportSubjectPublicKeyInfo(signer.ExportSubjectPublicKeyInfo(), out _);
        return pub.VerifyData(signed, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }

    [Fact]
    public void Association_token_has_the_gateway_header_claims_and_a_valid_signature()
    {
        var jwt = Tokens().CreateAssociation("10.0.0.11", 3389, TimeSpan.FromSeconds(60), out var jti);
        var (header, payload, signed, sig) = Split(jwt);

        Assert.Equal("RS256", header.GetProperty("alg").GetString());
        Assert.Equal("JWT", header.GetProperty("typ").GetString());
        Assert.Equal("ASSOCIATION", header.GetProperty("cty").GetString());

        Assert.Equal(jti, payload.GetProperty("jti").GetString());
        Assert.True(Guid.TryParse(payload.GetProperty("jet_aid").GetString(), out _));
        Assert.Equal("rdp", payload.GetProperty("jet_ap").GetString());
        Assert.Equal("fwd", payload.GetProperty("jet_cm").GetString());
        Assert.Equal("tcp://10.0.0.11:3389", payload.GetProperty("dst_hst").GetString());

        var iat = payload.GetProperty("iat");
        var nbf = payload.GetProperty("nbf");
        var exp = payload.GetProperty("exp");
        Assert.Equal(JsonValueKind.Number, iat.ValueKind);
        Assert.Equal(JsonValueKind.Number, nbf.ValueKind);
        Assert.Equal(JsonValueKind.Number, exp.ValueKind);
        Assert.Equal(Now.ToUnixTimeSeconds(), nbf.GetInt64());
        Assert.True(nbf.GetInt64() <= iat.GetInt64());
        Assert.True(iat.GetInt64() < exp.GetInt64());
        Assert.Equal(60, exp.GetInt64() - nbf.GetInt64());

        Assert.True(VerifyWithPublicKey(signed, sig, _rsa));
    }

    [Fact]
    public void Scope_token_has_the_preflight_scope_and_a_valid_signature()
    {
        var jwt = Tokens().CreateScope("gateway.preflight", TimeSpan.FromSeconds(60));
        var (header, payload, signed, sig) = Split(jwt);

        Assert.Equal("RS256", header.GetProperty("alg").GetString());
        Assert.Equal("SCOPE", header.GetProperty("cty").GetString());
        Assert.Equal("gateway.preflight", payload.GetProperty("scope").GetString());
        Assert.True(Guid.TryParse(payload.GetProperty("jti").GetString(), out _));
        Assert.Equal(60, payload.GetProperty("exp").GetInt64() - payload.GetProperty("nbf").GetInt64());
        Assert.True(VerifyWithPublicKey(signed, sig, _rsa));
    }

    [Fact]
    public void Tokens_do_not_verify_under_a_different_key()
    {
        var jwt = Tokens().CreateScope("gateway.preflight", TimeSpan.FromSeconds(60));
        var (_, _, signed, sig) = Split(jwt);
        using var other = RSA.Create(2048);
        Assert.False(VerifyWithPublicKey(signed, sig, other));
    }

    [Fact]
    public void Provisioner_key_round_trips_through_dpapi_on_windows()
    {
        if (!OperatingSystem.IsWindows()) return;
        var path = Path.Combine(_dir, "dpapi-provisioner.key");
        GatewayTokens.SaveProvisionerKey(path, _rsa, KeyProtection.DpapiUser);
        var jwt = new GatewayTokens(path, _clock).CreateScope("gateway.preflight", TimeSpan.FromSeconds(60));
        var (_, _, signed, sig) = Split(jwt);
        Assert.True(VerifyWithPublicKey(signed, sig, _rsa));
    }

    [Fact]
    public void Signing_without_a_provisioner_key_fails_with_a_clear_message()
    {
        var tokens = new GatewayTokens(Path.Combine(_dir, "missing.key"), _clock);
        var ex = Assert.Throws<InvalidOperationException>(() => tokens.CreateScope("gateway.preflight", TimeSpan.FromSeconds(60)));
        Assert.Contains("gateway-keygen", ex.Message);
    }

    [Fact]
    public async Task Preflight_sends_the_scope_token_and_both_credentials_and_returns_a_grant()
    {
        var handler = new FakeHandler(HttpStatusCode.OK);
        var grant = await Gateway(handler).ProvisionAsync("10.0.0.11", 3389, "svc-admin", "T4rget!", CancellationToken.None);

        var request = handler.Request!;
        Assert.Equal(HttpMethod.Post, request.Method);
        Assert.Equal("http", request.RequestUri!.Scheme);
        Assert.Equal("127.0.0.1:7171", request.RequestUri.Authority);
        Assert.Equal("/jet/preflight", request.RequestUri.AbsolutePath);

        var scope = Split(QueryValue(request.RequestUri, "token")).Payload;
        Assert.Equal("gateway.preflight", scope.GetProperty("scope").GetString());

        using var body = JsonDocument.Parse(handler.Body!);
        var op = Assert.Single(body.RootElement.EnumerateArray());
        Assert.True(Guid.TryParse(op.GetProperty("id").GetString(), out _));
        Assert.Equal("provision-credentials", op.GetProperty("kind").GetString());

        var association = op.GetProperty("token").GetString()!;
        var (assocHeader, assocPayload, assocSigned, assocSig) = Split(association);
        Assert.Equal("ASSOCIATION", assocHeader.GetProperty("cty").GetString());
        Assert.Equal("tcp://10.0.0.11:3389", assocPayload.GetProperty("dst_hst").GetString());
        Assert.True(VerifyWithPublicKey(assocSigned, assocSig, _rsa));

        var proxy = op.GetProperty("proxy_credential");
        Assert.Equal("username-password", proxy.GetProperty("kind").GetString());
        Assert.Matches("^satu-[0-9a-f]{8}$", proxy.GetProperty("username").GetString()!);
        Assert.False(string.IsNullOrEmpty(proxy.GetProperty("password").GetString()));

        var target = op.GetProperty("target_credential");
        Assert.Equal("username-password", target.GetProperty("kind").GetString());
        Assert.Equal("svc-admin", target.GetProperty("username").GetString());
        Assert.Equal("T4rget!", target.GetProperty("password").GetString());

        Assert.Equal(association, grant.Token);
        Assert.Equal("10.0.0.11:3389", grant.Destination);
        Assert.Equal(proxy.GetProperty("username").GetString(), grant.ProxyUser);
        Assert.Equal(proxy.GetProperty("password").GetString(), grant.ProxyPassword);
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.InternalServerError)]
    public async Task Non_success_from_the_gateway_is_a_502_without_leaking_the_response(HttpStatusCode status)
    {
        var handler = new FakeHandler(status);
        var ex = await Assert.ThrowsAsync<AppException>(() => Gateway(handler).ProvisionAsync("10.0.0.11", 3389, "u", "p", CancellationToken.None));
        Assert.Equal(502, ex.Status);
        Assert.Equal("The RDP gateway is unavailable.", ex.Message);
        Assert.DoesNotContain("do-not-log", ex.Message);
    }

    [Fact]
    public async Task A_transport_failure_is_also_a_502()
    {
        var ex = await Assert.ThrowsAsync<AppException>(() =>
            Gateway(new ThrowingHandler()).ProvisionAsync("10.0.0.11", 3389, "u", "p", CancellationToken.None));
        Assert.Equal(502, ex.Status);
    }

    private RdpGateway GatewayAt(string? internalUrl, bool enabled = true) =>
        new(new HttpClient(new FakeHandler(HttpStatusCode.OK)), Tokens(),
            Microsoft.Extensions.Options.Options.Create(new SatuOptions { Gateway = new GatewayOptions { Enabled = enabled, InternalUrl = internalUrl } }),
            NullLogger<RdpGateway>.Instance);

    [Fact]
    public void Gateway_is_disabled_unless_enabled_and_internal_url_is_http_or_https()
    {
        Assert.False(Gateway(new FakeHandler(HttpStatusCode.OK), enabled: false).Enabled);
        Assert.True(Gateway(new FakeHandler(HttpStatusCode.OK)).Enabled);

        Assert.False(GatewayAt(null).Enabled);
        Assert.False(GatewayAt("").Enabled);
        Assert.False(GatewayAt("not a url").Enabled);
        Assert.False(GatewayAt("ws://127.0.0.1:7171").Enabled);
        Assert.False(GatewayAt("http://127.0.0.1:7171", enabled: false).Enabled);
    }

    [Fact]
    public void Disabled_gateway_has_no_upstream_url()
    {
        Assert.Null(GatewayAt("http://127.0.0.1:7171", enabled: false).UpstreamRdpUrl);
        Assert.Null(new DisabledRdpGateway().UpstreamRdpUrl);
        Assert.False(new DisabledRdpGateway().Enabled);
    }

    [Theory]
    [InlineData("http://127.0.0.1:7171", "ws://127.0.0.1:7171/jet/rdp")]
    [InlineData("https://gw.internal:7171/", "wss://gw.internal:7171/jet/rdp")]
    [InlineData("http://localhost", "ws://localhost/jet/rdp")]
    public void Upstream_rdp_url_is_the_internal_base_with_a_websocket_scheme(string internalUrl, string expected)
    {
        Assert.Equal(expected, GatewayAt(internalUrl).UpstreamRdpUrl!.ToString());
    }

    [Fact]
    public void Rdp_grant_carries_no_gateway_url()
    {
        var names = typeof(RdpGrant).GetProperties().Select(p => p.Name).ToArray();
        Assert.Equal(4, names.Length);
        Assert.Contains("Token", names);
        Assert.Contains("Destination", names);
        Assert.Contains("ProxyUser", names);
        Assert.Contains("ProxyPassword", names);
    }

    [Fact]
    public void Passthrough_grant_is_an_rdp_association_to_the_destination_and_makes_no_gateway_call()
    {
        var handler = new FakeHandler(HttpStatusCode.OK);
        var grant = Gateway(handler).CreatePassthroughGrant("10.0.0.11", 3389);

        Assert.Null(handler.Request);

        var (header, payload, signed, sig) = Split(grant.Token);
        Assert.Equal("ASSOCIATION", header.GetProperty("cty").GetString());
        Assert.Equal("rdp", payload.GetProperty("jet_ap").GetString());
        Assert.Equal("fwd", payload.GetProperty("jet_cm").GetString());
        Assert.Equal("tcp://10.0.0.11:3389", payload.GetProperty("dst_hst").GetString());
        Assert.True(VerifyWithPublicKey(signed, sig, _rsa));

        Assert.Equal("10.0.0.11:3389", grant.Destination);
        Assert.Equal("", grant.ProxyUser);
        Assert.Equal("", grant.ProxyPassword);
    }

    [Fact]
    public void Passthrough_grant_needs_an_enabled_gateway()
    {
        var handler = new FakeHandler(HttpStatusCode.OK);
        Assert.Throws<InvalidOperationException>(() => Gateway(handler, enabled: false).CreatePassthroughGrant("10.0.0.11", 3389));
        Assert.Throws<InvalidOperationException>(() => new DisabledRdpGateway().CreatePassthroughGrant("10.0.0.11", 3389));
        Assert.Null(handler.Request);
    }

    [Fact]
    public void Rdp_session_page_policy_allows_only_what_the_wasm_client_needs()
    {
        var csp = SessionModel.RdpCsp();
        Assert.Contains("script-src 'self' 'wasm-unsafe-eval';", csp);
        Assert.Contains("style-src 'self' 'unsafe-inline';", csp);
        Assert.Contains("connect-src 'self' data:;", csp);
        Assert.DoesNotContain("gw.example.com", csp);
        Assert.DoesNotContain("wss:", csp);
        Assert.DoesNotContain("'unsafe-eval'", csp);
        Assert.Contains("frame-ancestors 'none'", csp);
        Assert.Contains("object-src 'none'", csp);
    }

    private static string QueryValue(Uri uri, string name)
    {
        var pair = uri.Query.TrimStart('?').Split('&').Select(p => p.Split('=', 2)).Single(kv => kv[0] == name);
        return Uri.UnescapeDataString(pair[1]);
    }

    private sealed class FakeHandler(HttpStatusCode status) : HttpMessageHandler
    {
        public HttpRequestMessage? Request { get; private set; }
        public string? Body { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Request = request;
            Body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            return new HttpResponseMessage(status) { Content = new StringContent("{\"detail\":\"do-not-log\"}") };
        }
    }

    private sealed class ThrowingHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new HttpRequestException("connection refused");
    }
}
