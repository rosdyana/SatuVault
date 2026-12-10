using Microsoft.AspNetCore.Mvc;
using SatuVault.Data;
using SatuVault.Services;

namespace SatuVault.Pages.Personal;

public sealed class HistoryModel(PersonalService personal) : AppPageModel
{
    /// <summary>One table row: the current version (Current = true) or an earlier one.</summary>
    public sealed record HistoryRow(int Version, PersonalMeta Meta, DateTime ChangedAt, bool Current);

    [BindProperty(SupportsGet = true, Name = "p")] public int P { get; set; } = 1;

    public PersonalItem Item { get; private set; } = null!;
    public List<PersonalItemVersion> Versions { get; private set; } = [];
    public PagedList<HistoryRow> Rows { get; private set; } = Paging.Of<HistoryRow>([], 1);

    public async Task<IActionResult> OnGetAsync(string id) => await Act(async () =>
    {
        Item = await personal.GetAsync(Me, id);
        Versions = await personal.VersionsAsync(Me, id);
        // The current version is the first row, then the earlier versions, newest first.
        var rows = new List<HistoryRow> { new(Item.Version, Item.Meta, Item.UpdatedAt, true) };
        rows.AddRange(Versions.Select(v => new HistoryRow(v.Version, v.Meta, v.ChangedAt, false)));
        Rows = Paging.Of(rows, P);
        return Page();
    }, () => Redirect("~/Personal"));
}
