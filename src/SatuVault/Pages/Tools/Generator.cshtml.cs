using Microsoft.AspNetCore.Mvc.RazorPages;

namespace SatuVault.Pages.Tools;

/// <summary>
/// The generator runs entirely in the browser (generator.js). The server only serves the page: nothing
/// generated ever reaches it, so there is nothing to audit.
/// </summary>
public sealed class GeneratorModel : PageModel
{
    public void OnGet()
    {
    }
}
