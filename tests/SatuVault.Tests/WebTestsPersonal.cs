using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SatuVault.Tests;

// Web-level checks for Personal Space; uses the WebTests helpers (needs MySQL).
public sealed partial class WebTests
{
    private const string PersonalTitle = "Zebra-Web-Login";
    private const string PersonalPassword = "web-pass-9913";
    private const string PersonalNotes = "web-notes-5521";

    private static async Task<string> CreatePersonalCredentialAsync(Browser b, string title, string password)
    {
        var res = await b.PostFormAsync("/Personal/Edit", "/Personal/Edit", new()
        {
            ["Input.Kind"] = "Credential", ["Input.Title"] = title, ["Input.Username"] = "owner@corp.test",
            ["Input.Password"] = password, ["Input.Notes"] = PersonalNotes,
        });
        Assert.Equal(HttpStatusCode.Redirect, res.StatusCode);
        return Regex.Match(res.Headers.Location!.OriginalString, "id=([0-9a-f-]{36})").Groups[1].Value;
    }

    /// <summary>POST /api/personal/{id}/reveal with the header token from the caller's own Personal list page.</summary>
    private static async Task<(HttpStatusCode Status, JsonElement Body)> RevealPersonalAsync(Browser b, string itemId, object body)
    {
        var csrf = Browser.MetaCsrf(await b.GetHtmlAsync("/Personal"));
        using var req = new HttpRequestMessage(HttpMethod.Post, $"/api/personal/{itemId}/reveal") { Content = JsonContent.Create(body) };
        req.Headers.Add("X-CSRF-TOKEN", csrf);
        var res = await b.Http.SendAsync(req);
        var text = await res.Content.ReadAsStringAsync();
        return (res.StatusCode, text.Length > 0 ? JsonDocument.Parse(text).RootElement.Clone() : default);
    }

    [Fact]
    public async Task Personal_items_are_owner_only_over_http()
    {
        var (admin, _) = await AdminWithTeamAsync();
        var owner = await SignInAsync("owner@corp.test");
        var id = await CreatePersonalCredentialAsync(owner, PersonalTitle, PersonalPassword);

        // The owner sees the item; the details and edit pages never contain the secrets.
        var list = await owner.GetHtmlAsync("/Personal");
        Assert.Contains(PersonalTitle, list);
        var details = await owner.GetHtmlAsync($"/Personal/Details?id={id}");
        Assert.Contains(PersonalTitle, details);
        Assert.Contains("data-scope=\"personal\"", details);
        Assert.DoesNotContain(PersonalPassword, details);
        var edit = await owner.GetHtmlAsync($"/Personal/Edit?id={id}");
        Assert.DoesNotContain(PersonalPassword, edit);
        Assert.DoesNotContain(PersonalNotes, edit);

        // The owner's reveal: a wrong code is refused, the right one returns the value.
        var bad = await RevealPersonalAsync(owner, id, new { code = "000000", action = "reveal", field = "password" });
        Assert.Equal(HttpStatusCode.BadRequest, bad.Status);
        Assert.Contains("attempt", bad.Body.GetProperty("error").GetString());
        var ok = await RevealPersonalAsync(owner, id, new { code = owner.NextCode(), action = "reveal", field = "password" });
        Assert.Equal(HttpStatusCode.OK, ok.Status);
        Assert.Equal(PersonalPassword, ok.Body.GetProperty("values").GetProperty("password").GetString());

        // An admin gets 404 for the item in every form, and does not see it in the list.
        Assert.DoesNotContain(PersonalTitle, await admin.GetHtmlAsync("/Personal"));
        Assert.Equal(HttpStatusCode.NotFound, (await admin.Http.GetAsync($"/Personal/Details?id={id}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.Http.GetAsync($"/Personal/Edit?id={id}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.Http.GetAsync($"/Personal/History?id={id}")).StatusCode);
        var adminReveal = await RevealPersonalAsync(admin, id, new { code = admin.NextCode(), action = "reveal", field = "password" });
        Assert.Equal(HttpStatusCode.NotFound, adminReveal.Status);

        // The admin audit page shows the owner's reveal, but not its content.
        var audit = await admin.GetHtmlAsync("/Admin/Audit");
        Assert.Contains("Revealed personal item", audit);
        Assert.DoesNotContain(PersonalTitle, audit);
        Assert.DoesNotContain(PersonalPassword, audit);
    }

    [Fact]
    public async Task Personal_reveal_without_csrf_header_is_rejected()
    {
        var owner = await SignInAsync("owner2@corp.test");
        var id = await CreatePersonalCredentialAsync(owner, "Zebra-Csrf-Login", PersonalPassword);
        var noCsrf = await owner.Http.PostAsJsonAsync($"/api/personal/{id}/reveal", new { code = owner.NextCode(), action = "reveal", field = "password" });
        Assert.Equal(HttpStatusCode.BadRequest, noCsrf.StatusCode);
    }

    [Fact]
    public async Task Personal_items_can_be_deleted_restored_and_show_history()
    {
        var owner = await SignInAsync("owner3@corp.test");
        var id = await CreatePersonalCredentialAsync(owner, "Zebra-Trash-Login", PersonalPassword);

        var del = await owner.PostFormAsync($"/Personal/Details?id={id}", $"/Personal/Details?id={id}&handler=Delete", new());
        Assert.Equal(HttpStatusCode.Redirect, del.StatusCode);
        Assert.DoesNotContain("Zebra-Trash-Login", await owner.GetHtmlAsync("/Personal"));
        Assert.Contains("Zebra-Trash-Login", await owner.GetHtmlAsync("/Personal?deleted=true"));

        var restore = await owner.PostFormAsync($"/Personal/Details?id={id}", $"/Personal/Details?id={id}&handler=Restore", new());
        Assert.Equal(HttpStatusCode.Redirect, restore.StatusCode);
        Assert.Contains("Zebra-Trash-Login", await owner.GetHtmlAsync("/Personal"));

        var history = await owner.GetHtmlAsync($"/Personal/History?id={id}");
        Assert.Contains("Version history", history);
        Assert.DoesNotContain(PersonalPassword, history);
    }
}
