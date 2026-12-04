using Microsoft.AspNetCore.Mvc;
using SatuVault.Data;

namespace SatuVault.Pages.Databases;

public sealed class IndexModel(Data.Databases databases, Data.Servers servers, Data.Teams teams) : AppPageModel
{
    [BindProperty(SupportsGet = true)] public string? Q { get; set; }
    [BindProperty(SupportsGet = true)] public string? Team { get; set; }
    [BindProperty(SupportsGet = true)] public bool Deleted { get; set; }
    [BindProperty(SupportsGet = true, Name = "p")] public int P { get; set; } = 1;

    public PagedList<DatabaseRecord> Results { get; private set; } = Paging.Of<DatabaseRecord>([], 1);
    public Dictionary<string, Team> TeamsById { get; private set; } = [];
    public Dictionary<string, Server> ServersById { get; private set; } = [];

    public async Task OnGetAsync()
    {
        var visible = Me.VisibleTeamIds.Where(t => Team is null || t == Team).ToList();
        if (Deleted) visible = visible.Where(Me.CanManage).ToList();
        TeamsById = (await teams.ListAsync(Me.VisibleTeamIds)).ToDictionary(t => t.Id);
        ServersById = (await servers.ListAsync(visible)).ToDictionary(s => s.Id);
        var all = await databases.ListAsync(visible, Deleted);
        var filtered = string.IsNullOrWhiteSpace(Q) ? all : all.Where(d => Matches(d.Info, Q.Trim())).ToList();
        Results = Paging.Of(filtered, P);
    }

    private static bool Matches(DatabaseInfo d, string q) =>
        new[] { d.Name, DbEngines.Label(d.Engine), d.Host, d.Instance, d.DatabaseNames, d.Environment, d.Location, d.Notes, d.Version }
            .Any(v => v?.Contains(q, StringComparison.OrdinalIgnoreCase) == true);
}
