using Microsoft.AspNetCore.Mvc;
using SatuVault.Data;
using SatuVault.Services;

namespace SatuVault.Pages.Personal;

/// <summary>The signed-in user's own personal items. Nothing here is ever shared, admins included.</summary>
public sealed class IndexModel(PersonalService personal) : AppPageModel
{
    [BindProperty(SupportsGet = true)] public string? Q { get; set; }
    /// <summary>"credential", "note", or empty for both.</summary>
    [BindProperty(SupportsGet = true)] public string? Kind { get; set; }
    [BindProperty(SupportsGet = true)] public bool Deleted { get; set; }
    [BindProperty(SupportsGet = true, Name = "p")] public int P { get; set; } = 1;

    public PagedList<PersonalItem> Results { get; private set; } = Paging.Of<PersonalItem>([], 1);

    public async Task OnGetAsync()
    {
        var all = await personal.ListAsync(Me, Deleted);
        var ofKind = Kind switch
        {
            "credential" => all.Where(i => i.Kind == PersonalKind.Credential).ToList(),
            "note" => all.Where(i => i.Kind == PersonalKind.Note).ToList(),
            _ => all,
        };
        // Everything is encrypted in MySQL, so search runs here over decrypted metadata.
        var filtered = string.IsNullOrWhiteSpace(Q)
            ? ofKind
            : ofKind.Where(i => Matches(i, Q.Trim())).ToList();
        Results = Paging.Of(filtered, P);
    }

    private static bool Matches(PersonalItem i, string q) =>
        new[] { i.Meta.Title, i.Meta.Username, i.Meta.Url, i.Meta.Tags }
            .Any(v => v?.Contains(q, StringComparison.OrdinalIgnoreCase) == true);
}
