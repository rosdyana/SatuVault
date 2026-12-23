using Microsoft.AspNetCore.Mvc.RazorPages;

namespace SatuVault.Pages.Shares;

/// <summary>The form only. The browser encrypts the text and posts the ciphertext to /api/shares (share-create.js).</summary>
public sealed class NewModel : PageModel
{
    public void OnGet()
    {
    }
}
