using Microsoft.AspNetCore.Mvc;
using SatuVault.Data;
using SatuVault.Services;

namespace SatuVault.Pages.Databases;

public sealed class DetailsModel(VaultService vault, Data.Servers servers, Data.Items items, Data.Teams teams, Users users) : AppPageModel
{
    public DatabaseRecord Database { get; private set; } = null!;
    public Server? Server { get; private set; }
    public Team? Team { get; private set; }
    [BindProperty(SupportsGet = true, Name = "p")] public int P { get; set; } = 1;

    public PagedList<Item> Credentials { get; private set; } = Paging.Of<Item>([], 1);
    public Dictionary<string, UserRecord> UsersById { get; private set; } = [];

    public async Task<IActionResult> OnGetAsync(string id) => await Act(async () =>
    {
        Database = await vault.GetDatabaseAsync(Me, id);
        Server = Database.ServerId is null ? null : await servers.GetAsync(Database.ServerId) is { DeletedAt: null } s ? s : null;
        Team = await teams.GetAsync(Database.TeamId);
        Credentials = Paging.Of(await items.ListAsync([Database.TeamId], databaseId: id), P);
        UsersById = await users.GetManyAsync([Database.UpdatedBy]);
        return Page();
    }, () => Redirect("~/Databases"));

    public async Task<IActionResult> OnPostDeleteAsync(string id) => await Act(async () =>
    {
        await vault.SetDatabaseDeletedAsync(Me, Req, id, true);
        Flash = "Database deleted. A team manager can restore it.";
        return Redirect("~/Databases");
    }, () => RedirectToPage(new { id }));

    public async Task<IActionResult> OnPostRestoreAsync(string id) => await Act(async () =>
    {
        await vault.SetDatabaseDeletedAsync(Me, Req, id, false);
        Flash = "Database restored.";
        return RedirectToPage(new { id });
    }, () => RedirectToPage(new { id }));
}
