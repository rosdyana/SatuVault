namespace SatuVault.Data;

public enum RotationState { None, Ok, DueSoon, Overdue }

/// <summary>
/// Password rotation: the due date is secret_changed_at + rotate_days. The SQL counts in
/// <see cref="Items.CountRotationDueAsync"/> use the same cut-off (due &lt;= now + DueSoonDays).
/// </summary>
public static class Rotation
{
    public const int DueSoonDays = 14;

    public static DateTime? DueAt(DateTime changedAt, int? days) => days is null ? null : changedAt.AddDays(days.Value);

    public static RotationState State(DateTime changedAt, int? days, DateTime now)
    {
        var due = DueAt(changedAt, days);
        if (due is null) return RotationState.None;
        if (now > due.Value) return RotationState.Overdue;
        if (now >= due.Value.AddDays(-DueSoonDays)) return RotationState.DueSoon;
        return RotationState.Ok;
    }

    /// <summary>Whole days left until the due date, rounded up (0 when due now).</summary>
    public static int DaysUntilDue(DateTime due, DateTime now) => Math.Max(0, (int)Math.Ceiling((due - now).TotalDays));

    /// <summary>Whole days past the due date, rounded up, at least 1.</summary>
    public static int DaysOverdue(DateTime due, DateTime now) => Math.Max(1, (int)Math.Ceiling((now - due).TotalDays));

    /// <summary>The choices offered in the editors ("Never" is null).</summary>
    public static readonly int[] Choices = [30, 60, 90, 180, 365];
}
