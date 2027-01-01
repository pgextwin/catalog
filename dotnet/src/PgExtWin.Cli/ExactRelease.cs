using System.Globalization;
using System.Text.RegularExpressions;

namespace PgExtWin.Cli;

internal sealed record ExactRelease(string Version, int Revision)
{
    private static readonly Regex SafeVersion = new(@"\A[0-9A-Za-z][0-9A-Za-z._+-]{0,79}\z");

    internal static ExactRelease Parse(string? version, string? revision)
    {
        if (version is null || !SafeVersion.IsMatch(version) ||
            !int.TryParse(revision, NumberStyles.None, CultureInfo.InvariantCulture, out var number) ||
            number < 1 || revision != number.ToString(CultureInfo.InvariantCulture))
            throw new V1Error(2, "invalid_argument", "Use both an exact --version and a positive --revision.");
        return new(version, number);
    }
}
