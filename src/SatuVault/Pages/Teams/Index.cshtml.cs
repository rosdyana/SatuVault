using Microsoft.AspNetCore.Mvc;
using SatuVault.Data;
using SatuVault.Services;

namespace SatuVault.Pages.Teams;

public sealed class IndexModel(VaultService vault, Data.Teams teams, Users users) : AppPageModel
{
    [BindProperty(SupportsGet = true, Name = "p")] public int P { get; set; } = 1;

    public PagedList<Team> List { get; private set; } = Paging.Of<Team>([], 1);
    public Dictionary<string, int> MemberCounts { get; private set; } = [];

    [BindProperty] public string NewName { get; set; } = "";
    [BindProperty] public string ManagerEmail { get; set; } = "";

    public async Task OnGetAsync()
    {
        List = Paging.Of(await teams.ListAsync(Me.VisibleTeamIds), P);
        foreach (var t in List.Items) MemberCounts[t.Id] = (await teams.MembersAsync(t.Id)).Count;
        if (string.IsNullOrEmpty(ManagerEmail)) ManagerEmail = Me.User.Email;
    }

    public async Task<IActionResult> OnPostCreateAsync() => await Act(async () =>
    {
        var manager = await users.FindByEmailAsync(ManagerEmail) ?? throw new InvalidInputException("No user with that email has signed in yet.");
        var id = await vault.CreateTeamAsync(Me, Req, NewName, manager.Id);
        Flash = $"Team “{NewName.Trim()}” created.";
        return RedirectToPage("Details", new { id });
    }, () => RedirectToPage());
}
