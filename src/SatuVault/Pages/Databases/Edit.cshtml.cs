using Microsoft.AspNetCore.Mvc;
using SatuVault.Data;
using SatuVault.Services;

namespace SatuVault.Pages.Databases;

public sealed class EditModel(VaultService vault, Data.Servers servers, Data.Teams teams) : AppPageModel
{
    public sealed class InputModel
    {
        public string? TeamId { get; set; }
        public string Name { get; set; } = "";
        public DbEngine Engine { get; set; }
        public string? Host { get; set; }
        public int? Port { get; set; }
        public string? Instance { get; set; }
        public string? DatabaseNames { get; set; }
        public string? Environment { get; set; }
        public string? EngineVersion { get; set; }
        public string? Location { get; set; }
        public string? Notes { get; set; }
        public string? ServerId { get; set; }
        public int Version { get; set; }

        public DatabaseInfo ToInfo() => new(Name, Engine, Host, Port, Instance, DatabaseNames, Environment, EngineVersion, Location, Notes);
    }

    [BindProperty] public InputModel Input { get; set; } = new();
    [BindProperty(SupportsGet = true)] public string? Id { get; set; }

    public bool IsNew => Id is null;
    public List<Team> EditableTeams { get; private set; } = [];
    /// <summary>Live servers the database can be linked to: the chosen team's, or all editable teams' when none is chosen yet.</summary>
    public List<Server> TeamServers { get; private set; } = [];

    private async Task LoadAsync()
    {
        EditableTeams = (await teams.ListAsync(Me.VisibleTeamIds)).Where(t => Me.CanEdit(t.Id)).ToList();
        IEnumerable<string> teamIds = IsNew && string.IsNullOrEmpty(Input.TeamId)
            ? EditableTeams.Select(t => t.Id)
            : [Input.TeamId!];
        TeamServers = await servers.ListAsync(teamIds);
    }

    public async Task<IActionResult> OnGetAsync(string? team, string? server) => await Act(async () =>
    {
        if (!IsNew)
        {
            var d = await vault.GetDatabaseAsync(Me, Id!);
            if (d.DeletedAt is not null) return RedirectToPage("Details", new { id = Id });
            var i = d.Info;
            Input = new InputModel
            {
                TeamId = d.TeamId, ServerId = d.ServerId, Name = i.Name, Engine = i.Engine, Host = i.Host, Port = i.Port,
                Instance = i.Instance, DatabaseNames = i.DatabaseNames, Environment = i.Environment, EngineVersion = i.Version,
                Location = i.Location, Notes = i.Notes, Version = d.Version,
            };
        }
        else
        {
            Input.TeamId = team;
            // Prefill from a server's "Add database" link: its team, and the link itself.
            if (server is not null && await servers.GetAsync(server) is { DeletedAt: null } s && Me.CanEdit(s.TeamId))
            {
                Input.TeamId = s.TeamId;
                Input.ServerId = s.Id;
            }
        }
        await LoadAsync();
        if (IsNew && EditableTeams.Count == 0)
        {
            FlashError = "You need to be in a team to add databases.";
            return Redirect("~/Databases");
        }
        return Page();
    }, () => Redirect("~/Databases"));

    public async Task<IActionResult> OnPostAsync() => await Form(async () =>
    {
        var serverId = string.IsNullOrEmpty(Input.ServerId) ? null : Input.ServerId;
        if (IsNew)
        {
            if (string.IsNullOrEmpty(Input.TeamId)) throw new InvalidInputException("Choose a team");
            var id = await vault.CreateDatabaseAsync(Me, Req, Input.TeamId, serverId, Input.ToInfo());
            Flash = "Database saved.";
            return RedirectToPage("Details", new { id });
        }
        await vault.UpdateDatabaseAsync(Me, Req, Id!, Input.Version, serverId, Input.ToInfo());
        Flash = "Database saved.";
        return RedirectToPage("Details", new { id = Id });
    }, async () =>
    {
        if (!IsNew) Input.TeamId = (await vault.GetDatabaseAsync(Me, Id!)).TeamId;
        await LoadAsync();
    });
}
