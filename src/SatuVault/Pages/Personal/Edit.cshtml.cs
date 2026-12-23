using Microsoft.AspNetCore.Mvc;
using SatuVault.Data;
using SatuVault.Services;

namespace SatuVault.Pages.Personal;

public sealed class EditModel(PersonalService personal) : AppPageModel
{
    public sealed class InputModel
    {
        public PersonalKind Kind { get; set; } = PersonalKind.Credential;
        public string Title { get; set; } = "";
        public string? Username { get; set; }
        public string? Url { get; set; }
        public string? Tags { get; set; }
        public string? Password { get; set; }
        /// <summary>The body of a secret note.</summary>
        public string? SecretText { get; set; }
        public string? Notes { get; set; }
        /// <summary>Set by the page script after "Load current secrets": the fields then replace everything.</summary>
        public bool SecretLoaded { get; set; }
        public int Version { get; set; }
        /// <summary>Change the password every N days (credentials only). Null: never.</summary>
        public int? RotateDays { get; set; }
    }

    [BindProperty] public InputModel Input { get; set; } = new();
    [BindProperty(SupportsGet = true)] public string? Id { get; set; }

    public bool IsNew => Id is null;

    public async Task<IActionResult> OnGetAsync(string? kind) => await Act(async () =>
    {
        if (!IsNew)
        {
            var item = await personal.GetAsync(Me, Id!);
            if (item.DeletedAt is not null) return RedirectToPage("Details", new { id = Id });
            // Secrets are never written into the page: they load only through the code-protected button.
            Input = new InputModel
            {
                Kind = item.Kind, Title = item.Meta.Title, Username = item.Meta.Username,
                Url = item.Meta.Url, Tags = item.Meta.Tags, Version = item.Version, RotateDays = item.RotateDays,
            };
        }
        else if (string.Equals(kind, "note", StringComparison.OrdinalIgnoreCase))
        {
            Input.Kind = PersonalKind.Note;
        }
        return Page();
    }, () => Redirect("~/Personal"));

    public async Task<IActionResult> OnPostAsync() => await Form(async () =>
    {
        var meta = new PersonalMeta(Input.Title, Input.Username, Input.Url, Input.Tags);
        if (IsNew)
        {
            var secret = new PersonalSecret(N(Input.Password), N(Input.SecretText), N(Input.Notes));
            var id = await personal.CreateAsync(Me, Req, Input.Kind, meta, secret, Input.RotateDays);
            Flash = "Item saved.";
            return RedirectToPage("Details", new { id });
        }
        // The kind is fixed at creation; never trust a posted value.
        var existing = await personal.GetAsync(Me, Id!);
        Input.Kind = existing.Kind;
        await personal.UpdateAsync(Me, Req, Id!, Input.Version, meta,
            new SatuVault.Services.SecretPatch(N(Input.Password), N(Input.SecretText), N(Input.Notes), Input.SecretLoaded), Input.RotateDays);
        Flash = "Item saved.";
        return RedirectToPage("Details", new { id = Id });
    }, async () =>
    {
        // Never echo typed secrets back into the page.
        Input.Password = Input.SecretText = Input.Notes = null;
        Input.SecretLoaded = false;
        if (!IsNew) Input.Kind = (await personal.GetAsync(Me, Id!)).Kind;
    });

    private static string? N(string? s) => string.IsNullOrEmpty(s) ? null : s;
}
