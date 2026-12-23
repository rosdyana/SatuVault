using Microsoft.AspNetCore.Mvc;
using SatuVault.Services;

namespace SatuVault.Pages.Shares;

/// <summary>The caller's own one-time links, with their status. Only the creator sees or revokes a link.</summary>
public sealed class IndexModel(ShareService shares) : AppPageModel
{
    [BindProperty(SupportsGet = true, Name = "p")] public int P { get; set; } = 1;

    public PagedList<ShareSummary> Results { get; private set; } = Paging.Of<ShareSummary>([], 1);

    public async Task OnGetAsync() => Results = Paging.Of(await shares.ListMineAsync(Me), P);

    public async Task<IActionResult> OnPostRevokeAsync(string id) => await Act(async () =>
    {
        await shares.RevokeAsync(Me, Req, id);
        Flash = "Link revoked. Nobody can open it now.";
        return RedirectToPage();
    }, () => RedirectToPage());
}
