using System.Text.RegularExpressions;

namespace PgExtWin.Releases;

// This pin is supplied by the verified feed, not by an unsigned local policy.
public sealed record ReleasePins(string Extension, string PgMajor, string Tag,
    string AssetName, string AssetSha256, long RepositoryId, long ReleaseId,
    IReadOnlyDictionary<string, long> AssetIds, string CatalogCommit)
{
    public string Repository { get; init; } = "";
    public string Origin { get; init; } = "";
    public string? DownloadUrl { get; init; }
    public long? Bytes { get; init; }
    public string? ZipProfile { get; init; }
    public bool IsExternalOrigin => Origin is "external" or "standalone";
}

internal static class PinnedReleaseSelector
{
    public const string CentralRepository = "pgextwin/build";
    private static readonly Regex ExtensionName = new(@"\A[a-z][a-z0-9_]{0,63}\z", RegexOptions.CultureInvariant);
    private static readonly Regex CentralTagSuffix = new(
        @"\Av[0-9]+(?:\.[0-9]+){1,3}(?:-[0-9]{8})?-windows\.[1-9][0-9]*\z",
        RegexOptions.CultureInvariant);

    public static bool SafeAssetName(string name) =>
        name.Length is > 0 and <= 160 &&
        Regex.IsMatch(name, @"\A[A-Za-z0-9][A-Za-z0-9._-]*\z", RegexOptions.CultureInvariant) &&
        !name.EndsWith(".", StringComparison.Ordinal) &&
        !name.Equals(".", StringComparison.Ordinal) && !name.Equals("..", StringComparison.Ordinal) &&
        !new[] { "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5",
                 "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4",
                 "LPT5", "LPT6", "LPT7", "LPT8", "LPT9" }
          .Contains(name.Split('.')[0], StringComparer.OrdinalIgnoreCase);

    public static bool SafeCentralReleaseTag(string tag, string expectedExtension)
    {
        if (string.IsNullOrEmpty(tag) || tag.Length > 225 || !ExtensionName.IsMatch(expectedExtension))
            return false;
        var slash = tag.IndexOf('/');
        if (slash <= 0 || slash != tag.LastIndexOf('/') || slash == tag.Length - 1)
            return false;
        var prefix = tag[..slash];
        var suffix = tag[(slash + 1)..];
        return prefix == expectedExtension &&
               SafeAssetName(suffix) &&
               CentralTagSuffix.IsMatch(suffix);
    }

}
