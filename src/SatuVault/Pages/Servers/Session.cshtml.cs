using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using SatuVault.Data;
using SatuVault.Security;
using SatuVault.Services;

namespace SatuVault.Pages.Servers;

public sealed class SessionModel(VaultService vault, Data.Items items, IRdpGateway gateway, IOptions<SatuOptions> options) : AppPageModel
{
    /// <summary>The default policy, with style-src allowing inline styles: xterm.js injects <style> elements.</summary>
    private static readonly string TerminalCsp = SecurityHeadersMiddleware.DefaultCsp.Replace("style-src 'self';", "style-src 'self' 'unsafe-inline';");

    /// <summary>
    /// The RDP client needs: 'wasm-unsafe-eval' to run its WebAssembly, 'unsafe-inline' styles for the component,
    /// and connect-src with data: (the wasm is inlined as a data: URL and fetched) plus 'self' for the same-origin
    /// /ws/rdp relay. The browser never connects to the gateway directly.
    /// </summary>
    public static string RdpCsp() =>
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'wasm-unsafe-eval'; " +
        "connect-src 'self' data:; " +
        "form-action 'self' https://login.microsoftonline.com; frame-ancestors 'none'; base-uri 'self'; object-src 'none'";

    public Server Server { get; private set; } = null!;
    public List<Item> Credentials { get; private set; } = [];
    public string Protocol { get; private set; } = "ssh";

    /// <summary>"Enter credentials" mode is offered (configuration SatuVault:Sessions:AllowManualCredentials).</summary>
    public bool AllowManual => options.Value.Sessions.AllowManualCredentials;

    /// <summary>SSH always; RDP only when the gateway is configured.</summary>
    public bool Available => Protocol == "ssh" || (Protocol == "rdp" && gateway.Enabled);

    public string Target => Protocol == "rdp"
        ? $"{Server.Info.IpAddress ?? Server.Info.Hostname}:{Server.Info.RdpPort ?? 3389}"
        : $"{Server.Info.IpAddress ?? Server.Info.Hostname}:{Server.Info.SshPort ?? 22}";

    public async Task<IActionResult> OnGetAsync(string? id, string? protocol) => await Act(async () =>
    {
        if (string.IsNullOrEmpty(id)) throw new NotFoundException("Server not found");
        Server = await vault.GetServerAsync(Me, id);
        if (Server.DeletedAt is not null) throw new NotFoundException("Server not found");
        Protocol = protocol?.ToLowerInvariant() ?? "ssh";
        Credentials = await items.ListAsync([Server.TeamId], serverId: id);
        HttpContext.Items[SecurityHeadersMiddleware.CspItemKey] = Protocol == "rdp" && gateway.Enabled
            ? RdpCsp()
            : TerminalCsp;
        return Page();
    }, () => Redirect("~/Servers"));
}
