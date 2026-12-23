using Microsoft.AspNetCore.Mvc;
using SatuVault.Data;
using SatuVault.Services;

namespace SatuVault.Pages.Personal;

public sealed class DetailsModel(PersonalService personal, TimeProvider clock) : AppPageModel
{
    public PersonalItem Item { get; private set; } = null!;
    public DateTime Now { get; private set; }

    public async Task<IActionResult> OnGetAsync(string id) => await Act(async () =>
    {
        Now = clock.GetUtcNow().UtcDateTime;
        Item = await personal.GetAsync(Me, id);
        return Page();
    }, () => Redirect("~/Personal"));

    public async Task<IActionResult> OnPostDeleteAsync(string id) => await Act(async () =>
    {
        await personal.SetDeletedAsync(Me, Req, id, true);
        Flash = "Item deleted. You can restore it from Deleted items.";
        return Redirect("~/Personal");
    }, () => RedirectToPage(new { id }));

    public async Task<IActionResult> OnPostRestoreAsync(string id) => await Act(async () =>
    {
        await personal.SetDeletedAsync(Me, Req, id, false);
        Flash = "Item restored.";
        return RedirectToPage(new { id });
    }, () => RedirectToPage(new { id }));
}
