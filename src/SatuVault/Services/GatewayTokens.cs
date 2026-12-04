using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SatuVault.Crypto;

namespace SatuVault.Services;

/// <summary>
/// Signs the RS256 JWTs that Devolutions Gateway verifies. The private "provisioner" key stays
/// here (protected like the master key); the gateway only gets the public half.
/// </summary>
public sealed class GatewayTokens
{
    private readonly string _keyPath;
    private readonly TimeProvider _clock;
    private readonly object _lock = new();
    private RSA? _key;

    public GatewayTokens(string keyPath, TimeProvider clock)
    {
        _keyPath = keyPath;
        _clock = clock;
    }

    /// <summary>Association token: lets one RDP connection go to <paramref name="host"/>:<paramref name="port"/>.</summary>
    public string CreateAssociation(string host, int port, TimeSpan lifetime, out string jti)
    {
        ValidateLifetime(lifetime);
        jti = Guid.NewGuid().ToString();
        var now = _clock.GetUtcNow().ToUnixTimeSeconds();
        var header = new { alg = "RS256", typ = "JWT", cty = "ASSOCIATION" };
        var payload = new Dictionary<string, object>
        {
            ["jti"] = jti,
            ["iat"] = now,
            ["nbf"] = now,
            ["exp"] = now + (long)lifetime.TotalSeconds,
            ["jet_aid"] = Guid.NewGuid().ToString(),
            ["jet_ap"] = "rdp",
            ["jet_cm"] = "fwd",
            ["dst_hst"] = $"tcp://{HostPort(host, port)}",
        };
        return Sign(header, payload);
    }

    /// <summary>Scope token: authorizes the preflight call with the given scope (e.g. "gateway.preflight").</summary>
    public string CreateScope(string scope, TimeSpan lifetime)
    {
        ValidateLifetime(lifetime);
        var now = _clock.GetUtcNow().ToUnixTimeSeconds();
        var header = new { alg = "RS256", typ = "JWT", cty = "SCOPE" };
        var payload = new Dictionary<string, object>
        {
            ["scope"] = scope,
            ["jti"] = Guid.NewGuid().ToString(),
            ["iat"] = now,
            ["nbf"] = now,
            ["exp"] = now + (long)lifetime.TotalSeconds,
        };
        return Sign(header, payload);
    }

    /// <summary>Writes a new provisioner private key (PKCS#8, protected like the master key) to <paramref name="path"/>.</summary>
    public static void SaveProvisionerKey(string path, RSA key, KeyProtection protection)
    {
        var der = key.ExportPkcs8PrivateKey();
        try
        {
            var file = new KeyFile(1, protection.ToString(), Convert.ToBase64String(KeyRing.Protect(der, protection)));
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
            var tmp = path + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(file, Json));
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            File.Move(tmp, path, overwrite: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(der);
        }
    }

    /// <summary>host:port, with brackets around an IPv6 literal.</summary>
    public static string HostPort(string host, int port) =>
        host.Contains(':') && !host.StartsWith('[') ? $"[{host}]:{port}" : $"{host}:{port}";

    private string Sign(object header, Dictionary<string, object> payload)
    {
        var h = Base64Url(JsonSerializer.SerializeToUtf8Bytes(header));
        var p = Base64Url(JsonSerializer.SerializeToUtf8Bytes(payload));
        var signed = Encoding.ASCII.GetBytes($"{h}.{p}");
        var sig = Key().SignData(signed, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return $"{h}.{p}.{Base64Url(sig)}";
    }

    private RSA Key()
    {
        lock (_lock)
        {
            if (_key is not null) return _key;
            if (!File.Exists(_keyPath))
                throw new InvalidOperationException($"No gateway provisioner key at {_keyPath}. Run `SatuVault gateway-keygen` first.");
            var file = JsonSerializer.Deserialize<KeyFile>(File.ReadAllText(_keyPath), Json)
                       ?? throw new System.Security.Cryptography.CryptographicException("Empty gateway key file");
            if (file.Version != 1) throw new System.Security.Cryptography.CryptographicException($"Unsupported gateway key file version {file.Version}");
            var der = KeyRing.Unprotect(Convert.FromBase64String(file.Material), Enum.Parse<KeyProtection>(file.Protection));
            var rsa = RSA.Create();
            rsa.ImportPkcs8PrivateKey(der, out _);
            CryptographicOperations.ZeroMemory(der);
            _key = rsa;
            return rsa;
        }
    }

    private static void ValidateLifetime(TimeSpan lifetime)
    {
        if (lifetime < TimeSpan.FromSeconds(1) || lifetime > TimeSpan.FromMinutes(10))
            throw new ArgumentOutOfRangeException(nameof(lifetime), "Token lifetime must be between 1 second and 10 minutes");
    }

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private sealed record KeyFile(int Version, string Protection, string Material);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };
}
