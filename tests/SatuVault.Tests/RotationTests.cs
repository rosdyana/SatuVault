using SatuVault.Data;

namespace SatuVault.Tests;

/// <summary>Pure rotation state: no database. The boundaries must agree with the SQL count (due &lt;= now + 14 days).</summary>
public class RotationTests
{
    private static readonly DateTime Changed = new(2026, 6, 1, 12, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void No_interval_means_no_state_and_no_due_date()
    {
        Assert.Equal(RotationState.None, Rotation.State(Changed, null, Changed.AddYears(10)));
        Assert.Null(Rotation.DueAt(Changed, null));
    }

    [Fact]
    public void Well_before_the_window_is_ok()
    {
        // 90-day interval: due 2026-08-30 12:00. Window opens 14 days earlier.
        var due = Changed.AddDays(90);
        Assert.Equal(due, Rotation.DueAt(Changed, 90));
        Assert.Equal(RotationState.Ok, Rotation.State(Changed, 90, due.AddDays(-14).AddTicks(-1)));
        Assert.Equal(RotationState.Ok, Rotation.State(Changed, 90, Changed));
    }

    [Fact]
    public void Due_soon_starts_exactly_14_days_before_the_due_date()
    {
        var due = Changed.AddDays(90);
        Assert.Equal(RotationState.DueSoon, Rotation.State(Changed, 90, due.AddDays(-14)));
        Assert.Equal(RotationState.DueSoon, Rotation.State(Changed, 90, due.AddDays(-1)));
    }

    [Fact]
    public void Due_now_is_still_due_soon_and_overdue_starts_after_the_due_time()
    {
        var due = Changed.AddDays(90);
        Assert.Equal(RotationState.DueSoon, Rotation.State(Changed, 90, due));
        Assert.Equal(RotationState.Overdue, Rotation.State(Changed, 90, due.AddTicks(1)));
        Assert.Equal(RotationState.Overdue, Rotation.State(Changed, 90, due.AddDays(30)));
    }

    [Fact]
    public void Days_left_and_days_overdue_are_whole_days()
    {
        var due = Changed.AddDays(90);
        Assert.Equal(14, Rotation.DaysUntilDue(due, due.AddDays(-14)));
        Assert.Equal(0, Rotation.DaysUntilDue(due, due));
        Assert.Equal(1, Rotation.DaysOverdue(due, due.AddHours(2)));
        Assert.Equal(3, Rotation.DaysOverdue(due, due.AddDays(2).AddHours(1)));
    }
}
