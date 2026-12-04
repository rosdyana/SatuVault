using Microsoft.AspNetCore.Mvc;
using SatuVault.Data;
using SatuVault.Services;

namespace SatuVault.Pages.Servers;

public sealed class EditModel(VaultService vault, Data.Teams teams) : AppPageModel
{
    public sealed class InputModel
    {
        public string? TeamId { get; set; }
        public string Hostname { get; set; } = "";
        public string? IpAddress { get; set; }
        public string? Os { get; set; }
        public string? Cpu { get; set; }
        public string? Ram { get; set; }
        public string? Disk { get; set; }
        public string? AssetId { get; set; }
        public string? Environment { get; set; }
        public string? Location { get; set; }
        public string? Notes { get; set; }
        public int? SshPort { get; set; }
        public int? RdpPort { get; set; }
        public bool ClearHostKey { get; set; }
        public int Version { get; set; }

        /// <summary>The pinned host key is never taken from the form; the caller passes the stored value.</summary>
        public ServerInfo ToInfo(string? sshHostKey) => new(Hostname, IpAddress, Os, Cpu, Ram, Disk, AssetId, Environment, Location, Notes, SshPort, RdpPort, sshHostKey);
    }

    [BindProperty] public InputModel Input { get; set; } = new();
    [BindProperty(SupportsGet = true)] public string? Id { get; set; }

    public bool IsNew => Id is null;
    public List<Team> EditableTeams { get; private set; } = [];
    /// <summary>Host key pinned on first SSH login; shown read-only.</summary>
    public string? PinnedHostKey { get; private set; }

    private async Task LoadAsync()
    {
        EditableTeams = (await teams.ListAsync(Me.VisibleTeamIds)).Where(t => Me.CanEdit(t.Id)).ToList();
        if (!IsNew) PinnedHostKey = (await vault.GetServerAsync(Me, Id!)).Info.SshHostKey;
    }

    public async Task<IActionResult> OnGetAsync(string? team) => await Act(async () =>
    {
        if (!IsNew)
        {
            var s = await vault.GetServerAsync(Me, Id!);
            if (s.DeletedAt is not null) return RedirectToPage("Details", new { id = Id });
            var i = s.Info;
            Input = new InputModel
            {
                TeamId = s.TeamId, Hostname = i.Hostname, IpAddress = i.IpAddress, Os = i.Os, Cpu = i.Cpu, Ram = i.Ram, Disk = i.Disk,
                AssetId = i.AssetId, Environment = i.Environment, Location = i.Location, Notes = i.Notes, Version = s.Version,
                SshPort = i.SshPort, RdpPort = i.RdpPort,
            };
        }
        else
        {
            Input.TeamId = team;
        }
        await LoadAsync();
        if (IsNew && EditableTeams.Count == 0)
        {
            FlashError = "You need to be in a team to add servers.";
            return Redirect("~/Servers");
        }
        return Page();
    }, () => Redirect("~/Servers"));

    public async Task<IActionResult> OnPostAsync() => await Form(async () =>
    {
        if (IsNew)
        {
            if (string.IsNullOrEmpty(Input.TeamId)) throw new InvalidInputException("Choose a team");
            var id = await vault.CreateServerAsync(Me, Req, Input.TeamId, Input.ToInfo(null));
            Flash = "Server saved.";
            return RedirectToPage("Details", new { id });
        }
        // Keep the stored host key unless the user asked to clear it.
        var current = await vault.GetServerAsync(Me, Id!);
        await vault.UpdateServerAsync(Me, Req, Id!, Input.Version, Input.ToInfo(Input.ClearHostKey ? null : current.Info.SshHostKey));
        Flash = "Server saved.";
        return RedirectToPage("Details", new { id = Id });
    }, LoadAsync);
}
