using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Dapper;
using SatuVault.Security;

namespace SatuVault.Tests;

/// <summary>The password generator page, the Tools pages, and one-time shares over HTTP (anonymous recipient included).</summary>
public sealed partial class WebTests
{
    private static async Task<JsonElement> JsonOfAsync(HttpResponseMessage res) =>
        JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement.Clone();

    private static async Task<string> CreateShareAsync(Browser b, string csrf, string payload, string expiresIn, string? label = null)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/shares") { Content = JsonContent.Create(new { payload, expiresIn, label }) };
        req.Headers.Add("X-CSRF-TOKEN", csrf);
        var res = await b.Http.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        return (await JsonOfAsync(res)).GetProperty("id").GetString()!;
    }

    private static async Task<HttpResponseMessage> OpenShareAsync(Browser b, string id, string csrf)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, $"/api/s/{id}/open") { Content = JsonContent.Create(new { }) };
        req.Headers.Add("X-CSRF-TOKEN", csrf);
        return await b.Http.SendAsync(req);
    }

    private async Task<DateTime?> OpenedAtAsync(string id)
    {
        await using var root = await _db.RootAsync();
        return await root.ExecuteScalarAsync<DateTime?>("SELECT opened_at FROM shares WHERE id = @id", new { id });
    }

    [Fact]
    public async Task The_generator_page_loads_under_the_default_policy_with_no_inline_script_or_style()
    {
        var b = await SignInAsync("gen@corp.test");
        var res = await b.Http.GetAsync("/Tools/Generator");
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        Assert.Equal(SecurityHeadersMiddleware.DefaultCsp, res.Headers.GetValues("Content-Security-Policy").Single());

        var html = await res.Content.ReadAsStringAsync();
        Assert.Contains("src=\"/js/generator.js", html);
        Assert.False(Regex.IsMatch(html, @"<script(?![^>]*\bsrc=)"), "inline <script> found");
        Assert.DoesNotContain("style=\"", html);
        Assert.DoesNotContain("onclick=", html);
        Assert.Contains("href=\"/Tools\"", html); // the nav entry
    }

    [Fact]
    public async Task The_tools_index_links_to_the_generator_and_the_shares()
    {
        var b = await SignInAsync("tools@corp.test");
        var html = await b.GetHtmlAsync("/Tools");
        Assert.Contains("href=\"/Tools/Generator\"", html);
        Assert.Contains("href=\"/Shares\"", html);
        Assert.Contains("href=\"/Shares/New\"", html);
    }

    [Fact]
    public async Task Share_creation_needs_csrf_and_a_valid_expiry()
    {
        var owner = await SignInAsync("sharer@corp.test");
        var noCsrf = await owner.Http.PostAsJsonAsync("/api/shares", new { payload = Convert.ToBase64String(new byte[40]), expiresIn = "1h" });
        Assert.Equal(HttpStatusCode.BadRequest, noCsrf.StatusCode);

        var csrf = Browser.MetaCsrf(await owner.GetHtmlAsync("/Tools/Generator"));
        using var badExpiry = new HttpRequestMessage(HttpMethod.Post, "/api/shares")
        {
            Content = JsonContent.Create(new { payload = Convert.ToBase64String(new byte[40]), expiresIn = "30d" }),
        };
        badExpiry.Headers.Add("X-CSRF-TOKEN", csrf);
        var bad = await owner.Http.SendAsync(badExpiry);
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        Assert.Contains("1 hour, 24 hours or 7 days", await bad.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task A_share_opens_once_for_an_anonymous_recipient_and_only_the_page_load_does_not_use_it()
    {
        var owner = await SignInAsync("owner.share@corp.test");
        var csrf = Browser.MetaCsrf(await owner.GetHtmlAsync("/Tools/Generator"));
        var payload = Convert.ToBase64String(RandomNumberGenerator.GetBytes(60));
        var id = await CreateShareAsync(owner, csrf, payload, "24h", "for the contractor");

        // The recipient has no account and no cookies. GET renders the page and must not consume the share.
        var anon = NewBrowser();
        var page = await anon.Http.GetAsync($"/s/{id}");
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Equal("no-referrer", page.Headers.GetValues("Referrer-Policy").Single());
        Assert.True(page.Headers.CacheControl?.NoStore);
        var html = await page.Content.ReadAsStringAsync();
        Assert.Contains($"data-share-id=\"{id}\"", html);
        Assert.Contains("id=\"share-reveal\"", html);
        Assert.Null(await OpenedAtAsync(id));

        var anonCsrf = Browser.MetaCsrf(html);
        var opened = await OpenShareAsync(anon, id, anonCsrf);
        Assert.Equal(HttpStatusCode.OK, opened.StatusCode);
        Assert.Equal(payload, (await JsonOfAsync(opened)).GetProperty("payload").GetString());
        Assert.NotNull(await OpenedAtAsync(id));

        var again = await OpenShareAsync(anon, id, anonCsrf);
        Assert.Equal(HttpStatusCode.NotFound, again.StatusCode);
        Assert.Equal("This link has expired or was already opened.", (await JsonOfAsync(again)).GetProperty("error").GetString());

        var list = await owner.GetHtmlAsync("/Shares");
        Assert.Contains("Opened at", list);
    }

    [Fact]
    public async Task Open_without_csrf_is_refused_and_does_not_use_the_share()
    {
        var owner = await SignInAsync("csrf.share@corp.test");
        var csrf = Browser.MetaCsrf(await owner.GetHtmlAsync("/Tools/Generator"));
        var id = await CreateShareAsync(owner, csrf, Convert.ToBase64String(new byte[40]), "1h");

        var anon = NewBrowser();
        await anon.GetHtmlAsync($"/s/{id}");
        var noCsrf = await anon.Http.PostAsJsonAsync($"/api/s/{id}/open", new { });
        Assert.Equal(HttpStatusCode.BadRequest, noCsrf.StatusCode);
        Assert.Null(await OpenedAtAsync(id));
    }

    [Fact]
    public async Task Rotation_due_and_overdue_show_on_the_list_details_dashboard_and_nav_badge()
    {
        var (admin, teamId) = await AdminWithTeamAsync();
        var dueSoon = await CreateRotatingItemAsync(admin, teamId, "Due soon router", "30");
        var overdue = await CreateRotatingItemAsync(admin, teamId, "Overdue switch", "30");
        var plain = await CreateItemAsync(admin, teamId, "Plain item", "p");

        // Backdate the password change in the database (the app reads the same clock): 20 days ago with a 30-day
        // interval is due in 10 days; 40 days ago is 10 days overdue.
        await using (var root = await _db.RootAsync())
        {
            await root.ExecuteAsync("UPDATE items SET secret_changed_at = @at WHERE id = @id", new { at = DateTime.UtcNow.AddDays(-20), id = dueSoon });
            await root.ExecuteAsync("UPDATE items SET secret_changed_at = @at WHERE id = @id", new { at = DateTime.UtcNow.AddDays(-40), id = overdue });
        }

        var due = await admin.GetHtmlAsync("/Items?rotation=due");
        Assert.Contains("Due soon router", due);
        Assert.Contains("Overdue switch", due);
        Assert.DoesNotContain("Plain item", due);

        Assert.Contains("Due for change in", await admin.GetHtmlAsync($"/Items/Details?id={dueSoon}"));
        Assert.Contains("Overdue by", await admin.GetHtmlAsync($"/Items/Details?id={overdue}"));
        Assert.Contains("No rotation schedule", await admin.GetHtmlAsync($"/Items/Details?id={plain}"));

        var home = await admin.GetHtmlAsync("/");
        Assert.Contains("Due for password change", home);
        Assert.Contains("Overdue switch", home);
        Assert.Contains("title=\"Passwords due for change\">2<", home); // nav badge: two credentials due

        Assert.Equal(HttpStatusCode.OK, (await admin.Http.GetAsync("/Personal?rotation=due")).StatusCode);
    }

    /// <summary>A credential created through the editor form with a rotation interval (the form's select value).</summary>
    private static async Task<string> CreateRotatingItemAsync(Browser b, string teamId, string title, string rotateDays)
    {
        var res = await b.PostFormAsync($"/Items/Edit?team={teamId}", "/Items/Edit", new()
        {
            ["Input.TeamId"] = teamId, ["Input.Kind"] = "Credential", ["Input.Title"] = title,
            ["Input.Password"] = "pw-" + title, ["Input.RotateDays"] = rotateDays,
        });
        Assert.Equal(HttpStatusCode.Redirect, res.StatusCode);
        return Regex.Match(res.Headers.Location!.OriginalString, "id=([0-9a-f-]{36})").Groups[1].Value;
    }

    [Fact]
    public async Task A_signed_in_user_who_has_not_enrolled_can_still_open_a_share_page()
    {
        var owner = await SignInAsync("owner.enroll@corp.test");
        var csrf = Browser.MetaCsrf(await owner.GetHtmlAsync("/Tools/Generator"));
        var id = await CreateShareAsync(owner, csrf, Convert.ToBase64String(new byte[40]), "1h");

        var newcomer = await SignInAsync("newcomer.share@corp.test", enroll: false);
        var res = await newcomer.Http.GetAsync($"/s/{id}");
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
    }
}
