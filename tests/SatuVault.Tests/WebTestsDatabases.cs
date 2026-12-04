using System.Net;
using System.Text.RegularExpressions;

namespace SatuVault.Tests;

// Web-level checks for the Databases pages; uses the WebTests helpers (needs MySQL).
public sealed partial class WebTests
{
    [Fact]
    public async Task Databases_pages_render_and_show_on_the_linked_server()
    {
        var (admin, teamId) = await AdminWithTeamAsync();
        var serverId = await CreateServerAsync(admin, teamId);

        var res = await admin.PostFormAsync($"/Databases/Edit?team={teamId}", "/Databases/Edit", new()
        {
            ["Input.TeamId"] = teamId, ["Input.Name"] = "orders-prod", ["Input.Engine"] = "MySql",
            ["Input.Host"] = "db-01.corp.local", ["Input.Port"] = "3306", ["Input.ServerId"] = serverId,
        });
        Assert.Equal(HttpStatusCode.Redirect, res.StatusCode);
        var id = Regex.Match(res.Headers.Location!.OriginalString, "id=([0-9a-f-]{36})").Groups[1].Value;

        var list = await admin.GetHtmlAsync("/Databases?q=orders");
        Assert.Contains("orders-prod", list);

        var details = await admin.GetHtmlAsync($"/Databases/Details?id={id}");
        Assert.Contains("db-01.corp.local:3306", details);

        var server = await admin.GetHtmlAsync($"/Servers/Details?id={serverId}");
        Assert.Contains("orders-prod", server);
    }
}
