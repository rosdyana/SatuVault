using SatuVault.Data;
using SatuVault.Security;
using SatuVault.Services;

namespace SatuVault.Pages;

/// <summary>One row of the "Due for password change" panel. Href is an app path without the ~ prefix.</summary>
public sealed record RotationRow(string Title, string Where, string Href, DateTime DueAt, RotationState State);

public sealed class IndexModel(Data.Items items, Data.Servers servers, Data.Teams teams, Users users, SetupToken setup,
    PersonalService personal, TimeProvider clock) : AppPageModel
{
    public const int DueListSize = 10;

    public int ItemCount { get; private set; }
    public int ServerCount { get; private set; }
    public List<Team> MyTeams { get; private set; } = [];
    public List<Item> Recent { get; private set; } = [];
    public Dictionary<string, Team> TeamsById { get; private set; } = [];
    public Dictionary<string, UserRecord> UsersById { get; private set; } = [];
    public bool SetupPending { get; private set; }
    /// <summary>Overdue and due-soon passwords, soonest due first (teams and personal items).</summary>
    public List<RotationRow> Due { get; private set; } = [];
    public int DueTotal { get; private set; }
    public DateTime Now { get; private set; }

    public async Task OnGetAsync()
    {
        var visible = Me.VisibleTeamIds;
        var all = await items.ListAsync(visible);
        ItemCount = all.Count;
        Recent = all.OrderByDescending(i => i.UpdatedAt).Take(5).ToList();
        ServerCount = (await servers.ListAsync(visible)).Count;
        TeamsById = (await teams.ListAsync(visible)).ToDictionary(t => t.Id);
        MyTeams = TeamsById.Values.Where(t => Me.Roles.ContainsKey(t.Id)).OrderBy(t => t.Name).ToList();
        UsersById = await users.GetManyAsync(Recent.Select(i => i.UpdatedBy));
        SetupPending = !await setup.IsDoneAsync();

        var now = Now = clock.GetUtcNow().UtcDateTime;
        var rows = new List<RotationRow>();
        foreach (var i in all)
        {
            if (i.Kind != ItemKind.Credential || Rotation.DueAt(i.SecretChangedAt, i.RotateDays) is not { } due) continue;
            var state = Rotation.State(i.SecretChangedAt, i.RotateDays, now);
            if (state is RotationState.DueSoon or RotationState.Overdue)
                rows.Add(new RotationRow(i.Meta.Title, TeamsById.GetValueOrDefault(i.TeamId)?.Name ?? "Team", $"/Items/Details?id={i.Id}", due, state));
        }
        foreach (var p in await personal.ListAsync(Me))
        {
            if (p.Kind != PersonalKind.Credential || Rotation.DueAt(p.SecretChangedAt, p.RotateDays) is not { } due) continue;
            var state = Rotation.State(p.SecretChangedAt, p.RotateDays, now);
            if (state is RotationState.DueSoon or RotationState.Overdue)
                rows.Add(new RotationRow(p.Meta.Title, "Personal", $"/Personal/Details?id={p.Id}", due, state));
        }
        DueTotal = rows.Count;
        Due = rows.OrderBy(r => r.DueAt).Take(DueListSize).ToList();
    }
}
