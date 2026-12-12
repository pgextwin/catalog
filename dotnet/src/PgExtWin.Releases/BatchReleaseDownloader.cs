using System.Security.Cryptography;
using System.Text.Json;

namespace PgExtWin.Releases;

/// <summary>
/// Downloads all selected ORIGINAL assets without repackaging, installing,
/// signing, attesting or granting trust. A staging folder is published by one
/// directory rename only after every exact-byte SHA256 check succeeds.
/// </summary>
public static class BatchReleaseDownloader
{
    public sealed record BatchResult(string Directory, int Count, long Bytes,
        string VerificationLevel = "INTEGRITY_ONLY");

    public static async Task<BatchResult> StageAsync(
        IReadOnlyList<ReleasePins> pins, string pgSelection, string outputParent,
        Func<ReleasePins, string, CancellationToken, Task<DownloadReceipt>> downloadOne,
        IReadOnlyList<string> approvedMajors, CancellationToken cancellationToken = default,
        Action<string>? progress = null)
    {
        var accepted = approvedMajors.ToArray();
        if (accepted.Length is < 1 or > 12 ||
            accepted.Any(x => !int.TryParse(x, out var n) || n < 14 || n > 32 ||
                              n.ToString(System.Globalization.CultureInfo.InvariantCulture) != x) ||
            !accepted.SequenceEqual(Enumerable.Range(int.Parse(accepted[0]), accepted.Length)
                .Select(n => n.ToString(System.Globalization.CultureInfo.InvariantCulture))) ||
            (pgSelection != "all" && !accepted.Contains(pgSelection, StringComparer.Ordinal)) ||
            pins.Count == 0 || downloadOne is null)
            throw new InvalidDataException("Invalid batch selection or approved PG cohort");
        var majors = pgSelection == "all"
            ? new HashSet<string>(accepted, StringComparer.Ordinal)
            : new HashSet<string>(new[] { pgSelection }, StringComparer.Ordinal);
        // Bound the input by the authoritative trusted extension roster and
        // selected major count; no new numeric ZIP ceiling for later extensions.
        if (pins.Count > VerifiedFleetRoster.MaximumCount * majors.Count)
            throw new InvalidDataException("Batch exceeds allowed fleet capacity");
        var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pin in pins)
        {
            var isStandalone = pin.Origin == "standalone" && pin.PgMajor == "any";
            var majorDirName = isStandalone ? "any" : "pg" + pin.PgMajor;
            if ((!isStandalone && !majors.Contains(pin.PgMajor)) ||
                !System.Text.RegularExpressions.Regex.IsMatch(
                    pin.Extension, @"\A[a-z][a-z0-9_]*\z") ||
                !PinnedReleaseSelector.SafeAssetName(pin.AssetName) ||
                (pin.IsPgExtWinOrigin &&
                 (!pin.AssetName.StartsWith(pin.Extension + "-", StringComparison.Ordinal) ||
                  !pin.AssetName.EndsWith("-pg" + pin.PgMajor + "-windows-x64.zip", StringComparison.Ordinal))) ||
                !System.Text.RegularExpressions.Regex.IsMatch(pin.AssetSha256, @"\A[0-9a-f]{64}\z") ||
                !keys.Add(majorDirName + "/" + pin.AssetName))
                throw new InvalidDataException("Unsafe, duplicate, or mismatched batch ZIP");
        }

        var outputName = pgSelection == "all"
            ? "pgextwin-pg" + accepted[0] + "-" + accepted[^1]
            : "pgextwin-pg" + pgSelection;
        var transaction = new AtomicOriginalBatchDirectory(outputParent, outputName);
        var stage = transaction.StageDirectory;
        try
        {
            progress?.Invoke($"BATCH_START pg={pgSelection} zip_count={pins.Count} trust=INTEGRITY_ONLY");
            var rows = new List<BatchPackage>();
            long total = 0;
            foreach (var pin in pins)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var isStandalone = pin.Origin == "standalone" && pin.PgMajor == "any";
                var majorDirName = isStandalone ? "any" : "pg" + pin.PgMajor;
                progress?.Invoke($"ZIP_START index={rows.Count + 1}/{pins.Count} extension={pin.Extension} pg={pin.PgMajor} asset={pin.AssetName}");
                var majorDir = Path.Combine(stage, majorDirName);
                System.IO.Directory.CreateDirectory(majorDir);
                var receipt = await downloadOne(pin, majorDir, cancellationToken);
                var expected = Path.Combine(majorDir, pin.AssetName);
                var expectedAssetId = pin.AssetIds.TryGetValue(pin.AssetName, out var aid) ? aid : 0L;
                if (!string.Equals(Path.GetFullPath(receipt.FilePath),
                        Path.GetFullPath(expected), StringComparison.OrdinalIgnoreCase) ||
                    receipt.Sha256 != pin.AssetSha256 ||
                    receipt.VerificationLevel != "INTEGRITY_ONLY" ||
                    receipt.RepositoryId != pin.RepositoryId ||
                    receipt.ReleaseId != pin.ReleaseId ||
                    (pin.IsPgExtWinOrigin && expectedAssetId <= 0) ||
                    receipt.AssetId != expectedAssetId)
                    throw new InvalidDataException("Batch download receipt identity mismatch");
                var maxAllowedBytes = pin.AssetName.EndsWith(".zip", StringComparison.OrdinalIgnoreCase)
                    ? HttpsPinVerifier.ResolveZipProfile(pin.ZipProfile, pin.AssetName).MaxCompressedOriginalBytes
                    : HttpsPinVerifier.MaxStandaloneBytes;
                var file = new FileInfo(expected);
                if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0 ||
                    file.Length <= 0 || file.Length > maxAllowedBytes ||
                    file.Length != receipt.Size)
                    throw new InvalidDataException("Invalid batch ZIP size or link");
                await using var stream = new FileStream(expected, FileMode.Open, FileAccess.Read, FileShare.Read);
                var rehash = Convert.ToHexStringLower(
                    await SHA256.HashDataAsync(stream, cancellationToken));
                if (rehash != pin.AssetSha256)
                    throw new InvalidDataException("Original ZIP changed after download");
                total = checked(total + file.Length);
                progress?.Invoke($"ZIP_VERIFIED index={rows.Count + 1}/{pins.Count} extension={pin.Extension} pg={pin.PgMajor} bytes={file.Length} sha256={rehash} trust=INTEGRITY_ONLY");
                rows.Add(new BatchPackage(
                    pin.Extension, pin.PgMajor, pin.Tag, pin.CatalogCommit,
                    majorDirName + "/" + pin.AssetName,
                    rehash, file.Length, pin.RepositoryId, pin.ReleaseId, expectedAssetId, pin.Version, pin.License));
            }
            var info = new BatchDownloadInfo(
                "pgextwin-cli-batch-download/v1",
                "SIGSTORE_SIGNED_CATALOG_FEED_ORIGINAL_ZIPS",
                ReleaseMetadataVerified: false, "INTEGRITY_ONLY",
                SignatureVerified: false, ProvenanceVerified: false,
                PublicationAuthorized: false, DistributionAuthorized: false,
                InstallAuthorized: false, rows.Count, rows);
            var receiptPath = Path.Combine(stage, "DOWNLOAD-INFO.json");
            await File.WriteAllTextAsync(receiptPath, JsonSerializer.Serialize(info, BatchReceiptJsonContext.Default.BatchDownloadInfo), cancellationToken);
            var final = transaction.Commit();
            progress?.Invoke($"BATCH_COMPLETE zip_count={rows.Count} bytes={total} trust=INTEGRITY_ONLY");
            return new BatchResult(final, rows.Count, total);
        }
        finally
        {
            transaction.Dispose();
        }
    }
}
