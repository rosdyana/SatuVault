using Microsoft.AspNetCore.Http;

namespace SatuVault.Pages;

/// <summary>One page of an in-memory list. Total is the size of the full (filtered) list.</summary>
public sealed record PagedList<T>(IReadOnlyList<T> Items, int Page, int PageSize, int Total)
{
    public int TotalPages => Math.Max(1, (Total + PageSize - 1) / PageSize);
    public bool HasPrev => Page > 1;
    public bool HasNext => Page < TotalPages;
    public int First => Total == 0 ? 0 : (Page - 1) * PageSize + 1;
    public int Last => Math.Min(Page * PageSize, Total);
}

/// <summary>What the shared _Pager partial needs to render.</summary>
public sealed record PagerModel(int Page, int TotalPages, int First, int Last, int Total, string Param);

public static class Paging
{
    public const int PageSize = 10;

    /// <summary>Slices an already filtered and sorted list. The page is clamped to [1, TotalPages].</summary>
    public static PagedList<T> Of<T>(IReadOnlyList<T> all, int page, int pageSize = PageSize)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(pageSize, 1);
        var totalPages = Math.Max(1, (all.Count + pageSize - 1) / pageSize);
        var p = Math.Clamp(page, 1, totalPages);
        var items = all.Skip((p - 1) * pageSize).Take(pageSize).ToList();
        return new PagedList<T>(items, p, pageSize, all.Count);
    }

    public static PagerModel Pager<T>(PagedList<T> list, string param) =>
        new(list.Page, list.TotalPages, list.First, list.Last, list.Total, param);

    /// <summary>Page numbers to link to: first, last and current ±2. Gaps are left for the view to show.</summary>
    public static IReadOnlyList<int> Window(int page, int totalPages)
    {
        var set = new SortedSet<int> { 1, totalPages };
        for (var i = page - 2; i <= page + 2; i++)
        {
            if (i >= 1 && i <= totalPages) set.Add(i);
        }
        return set.ToList();
    }

    /// <summary>
    /// The current request's path and query with one value replaced, or removed when value is null.
    /// All other query values are kept as they are.
    /// </summary>
    public static string Url(HttpRequest request, string key, string? value)
    {
        var pairs = new List<KeyValuePair<string, string?>>();
        foreach (var (k, values) in request.Query)
        {
            if (string.Equals(k, key, StringComparison.OrdinalIgnoreCase)) continue;
            foreach (var v in values) pairs.Add(new KeyValuePair<string, string?>(k, v));
        }
        if (value is not null) pairs.Add(new KeyValuePair<string, string?>(key, value));
        return (request.PathBase + request.Path).ToUriComponent() + QueryString.Create(pairs).ToUriComponent();
    }
}
