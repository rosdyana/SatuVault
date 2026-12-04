namespace SatuVault;

public sealed class SatuOptions
{
    public const string Section = "SatuVault";

    /// <summary>Folder for master.key and the ASP.NET Data Protection keys. Must not be inside the web root.</summary>
    public string KeyDirectory { get; set; } = "keys";

    /// <summary>Shown in authenticator apps.</summary>
    public string TotpIssuer { get; set; } = "SatuVault";

    public int TotpMaxFailures { get; set; } = 5;
    public int TotpLockoutMinutes { get; set; } = 15;

    /// <summary>Time zone for showing times (stored in UTC), e.g. "Asia/Jakarta" or "SE Asia Standard Time".</summary>
    public string? DisplayTimeZone { get; set; }

    /// <summary>Only for running under Kestrel at a sub-path; IIS provides the path base itself.</summary>
    public string? PathBase { get; set; }

    public int SessionHours { get; set; } = 8;
    public int IdleMinutes { get; set; } = 30;

    /// <summary>Browser RDP through Devolutions Gateway. Off unless configured.</summary>
    public GatewayOptions Gateway { get; set; } = new();

    /// <summary>Browser SSH/RDP session options.</summary>
    public SessionsOptions Sessions { get; set; } = new();

    public string MasterKeyPath => Path.Combine(KeyDirectory, "master.key");
    public string SetupTokenPath => Path.Combine(KeyDirectory, "setup-token.json");
    public string GatewayProvisionerKeyPath => Path.Combine(KeyDirectory, "gateway-provisioner.key");
    public string GatewayProvisionerPublicKeyPath => Path.Combine(KeyDirectory, "gateway-provisioner.pub.pem");
}

public sealed class GatewayOptions
{
    public bool Enabled { get; set; }

    /// <summary>Loopback base of the gateway, e.g. "http://127.0.0.1:7171". Preflight calls go to it, and the RDP relay
    /// opens its WebSocket at the same address with a ws/wss scheme (path /jet/rdp).</summary>
    public string? InternalUrl { get; set; }

    /// <summary>Lifetime of the association and scope tokens.</summary>
    public int TokenLifetimeSeconds { get; set; } = 60;
}

public sealed class SessionsOptions
{
    /// <summary>
    /// Lets the user type a username and password on the session page instead of using a linked credential.
    /// Typed passwords are never stored or logged.
    /// </summary>
    public bool AllowManualCredentials { get; set; } = true;
}

public sealed class EntraOptions
{
    public const string Section = "Entra";

    public string TenantId { get; set; } = "";
    public string ClientId { get; set; } = "";
    public string ClientSecret { get; set; } = "";

    /// <summary>Use TLS 1.2 only for the server's calls to Microsoft sign-in (metadata, keys, token).
    /// For networks whose firewall resets .NET's TLS 1.3 handshake (IDX20803 with error 10054).</summary>
    public bool ForceTls12 { get; set; }
}
