using Microsoft.AspNetCore.Mvc.RazorPages;

namespace SatuVault.Pages.Shares;

/// <summary>
/// The anonymous recipient page (/s/{id}). A GET only renders the page: it never reads or opens the share,
/// so link scanners that fetch URLs can't use the link up. The reveal is a POST made by share-open.js.
/// </summary>
public sealed class OpenModel : PageModel
{
    public string Id { get; private set; } = "";

    public void OnGet(string id) => Id = id;
}
