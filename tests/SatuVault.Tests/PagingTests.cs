using SatuVault.Pages;

namespace SatuVault.Tests;

// Plain unit tests: no database and no web host needed.
public class PagingTests
{
    private static List<int> Numbers(int count) => Enumerable.Range(1, count).ToList();

    [Fact]
    public void Empty_list_has_one_empty_page()
    {
        var page = Paging.Of(Numbers(0), 1);

        Assert.Empty(page.Items);
        Assert.Equal(0, page.Total);
        Assert.Equal(1, page.TotalPages);
        Assert.Equal(1, page.Page);
        Assert.Equal(0, page.First);
        Assert.Equal(0, page.Last);
        Assert.False(page.HasPrev);
        Assert.False(page.HasNext);
    }

    [Fact]
    public void Exactly_one_full_page_is_a_single_page()
    {
        var page = Paging.Of(Numbers(10), 1);

        Assert.Equal(10, page.Items.Count);
        Assert.Equal(1, page.TotalPages);
        Assert.Equal(1, page.First);
        Assert.Equal(10, page.Last);
        Assert.False(page.HasNext);
    }

    [Fact]
    public void Eleven_items_make_two_pages()
    {
        var first = Paging.Of(Numbers(11), 1);
        Assert.Equal(2, first.TotalPages);
        Assert.Equal(Enumerable.Range(1, 10), first.Items);
        Assert.Equal(1, first.First);
        Assert.Equal(10, first.Last);
        Assert.True(first.HasNext);
        Assert.False(first.HasPrev);

        var second = Paging.Of(Numbers(11), 2);
        Assert.Equal(new[] { 11 }, second.Items);
        Assert.Equal(11, second.First);
        Assert.Equal(11, second.Last);
        Assert.Equal(11, second.Total);
        Assert.False(second.HasNext);
        Assert.True(second.HasPrev);
    }

    [Fact]
    public void Last_page_is_partial_and_Last_is_capped_at_Total()
    {
        var page = Paging.Of(Numbers(57), 6);

        Assert.Equal(7, page.Items.Count);
        Assert.Equal(51, page.First);
        Assert.Equal(57, page.Last);
        Assert.Equal(6, page.TotalPages);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(int.MinValue)]
    public void Page_below_one_clamps_to_the_first_page(int requested)
    {
        var page = Paging.Of(Numbers(25), requested);

        Assert.Equal(1, page.Page);
        Assert.Equal(Enumerable.Range(1, 10), page.Items);
    }

    [Theory]
    [InlineData(999)]
    [InlineData(int.MaxValue)]
    public void Page_beyond_the_end_clamps_to_the_last_page(int requested)
    {
        var page = Paging.Of(Numbers(25), requested);

        Assert.Equal(3, page.Page);
        Assert.Equal(Enumerable.Range(21, 5), page.Items);
        Assert.Equal(21, page.First);
        Assert.Equal(25, page.Last);
    }

    [Fact]
    public void Page_beyond_the_end_of_an_empty_list_clamps_to_one()
    {
        var page = Paging.Of(Numbers(0), 999);

        Assert.Equal(1, page.Page);
        Assert.Empty(page.Items);
    }

    [Fact]
    public void Page_size_defaults_to_ten()
    {
        Assert.Equal(10, Paging.PageSize);
        Assert.Equal(10, Paging.Of(Numbers(30), 2).PageSize);
    }

    [Fact]
    public void Window_shows_first_last_and_neighbours_of_the_current_page()
    {
        Assert.Equal(new[] { 1, 2, 3, 4, 5, 6, 7 }, Paging.Window(4, 7));
        Assert.Equal(new[] { 1, 2, 3 }, Paging.Window(1, 3));
        Assert.Equal(new[] { 1 }, Paging.Window(1, 1));
        Assert.Equal(new[] { 1, 8, 9, 10 }, Paging.Window(10, 10));
    }
}
