using Microsoft.AspNetCore.Mvc;
using SatuVault.Data;
using SatuVault.Services;

namespace SatuVault.Pages.Items;

public sealed class HistoryModel(VaultService vault, Data.Items items, Users users) : AppPageModel
{
    /// <summary>One table row: the current version (Current = true) or an earlier one.</summary>
    public sealed record HistoryRow(int Version, ItemMeta Meta, DateTime ChangedAt, string ChangedBy, bool Current);

    [BindProperty(SupportsGet = true, Name = "p")] public int P { get; set; } = 1;

    public Item Item { get; private set; } = null!;
    public List<ItemVersion> Versions { get; private set; } = [];
    public PagedList<HistoryRow> Rows { get; private set; } = Paging.Of<HistoryRow>([], 1);
    public Dictionary<string, UserRecord> UsersById { get; private set; } = [];

    public async Task<IActionResult> OnGetAsync(string id) => await Act(async () =>
    {
        Item = await vault.GetItemAsync(Me, id);
        Versions = await items.VersionsAsync(id);
        // The current version is the first row, then the earlier versions, newest first.
        var rows = new List<HistoryRow> { new(Item.Version, Item.Meta, Item.UpdatedAt, Item.UpdatedBy, true) };
        rows.AddRange(Versions.Select(v => new HistoryRow(v.Version, v.Meta, v.ChangedAt, v.ChangedBy, false)));
        Rows = Paging.Of(rows, P);
        UsersById = await users.GetManyAsync(Rows.Items.Select(r => r.ChangedBy));
        return Page();
    }, () => Redirect("~/Items"));
}
