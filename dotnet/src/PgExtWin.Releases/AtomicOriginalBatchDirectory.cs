using System.Text.RegularExpressions;

namespace PgExtWin.Releases;

/// <summary>
/// Common original-ZIP batch transaction used by native and (only after
/// independent authorization) external provider adapters. No admission or
/// signing authority is conveyed by creating or committing a local directory.
/// </summary>
internal sealed class AtomicOriginalBatchDirectory : IDisposable
{
    internal string StageDirectory { get; }
    internal string FinalDirectory { get; }

    internal AtomicOriginalBatchDirectory(string outputParent, string outputName)
    {
        if (!Regex.IsMatch(outputName, @"\A[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}\z",
                RegexOptions.CultureInvariant))
            throw new InvalidDataException("Unsafe original-batch output name");
        if (Regex.IsMatch(outputName, @"\A(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])\z",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
            throw new InvalidDataException("Reserved original-batch output name");
        var parent = Path.GetFullPath(outputParent);
        if (!Directory.Exists(parent))
            throw new DirectoryNotFoundException("Batch output parent must already exist");
        AtomicStageGuard.RequireNoReparsePointsInAncestors(parent);
        FinalDirectory = Path.Combine(parent, outputName);
        RequireAbsent(parent, outputName);
        StageDirectory = Path.Combine(parent,
            ".pgextwin-batch-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(StageDirectory);
        try
        {
            AtomicStageGuard.InitializeStageDirectory(StageDirectory);
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    internal string Commit()
    {
        var parent = Path.GetDirectoryName(FinalDirectory)!;
        AtomicStageGuard.RequireNoReparsePointsInAncestors(parent);
        if ((new DirectoryInfo(StageDirectory).Attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("Atomic batch stage root became a link");
        RequireAbsent(parent, Path.GetFileName(FinalDirectory));
        // Same-volume directory rename is the only public visibility boundary.
        // Never publish a partial collection or overwrite an existing batch.
        Directory.Move(StageDirectory, FinalDirectory);
        return FinalDirectory;
    }

    private static void RequireAbsent(string parent, string name)
    {
        if (Directory.EnumerateFileSystemEntries(parent).Any(x =>
            string.Equals(Path.GetFileName(x), name, StringComparison.OrdinalIgnoreCase)))
            throw new IOException("Batch destination already exists; refusing overwrite");
    }

    public void Dispose()
    {
        if (Directory.Exists(StageDirectory))
        {
            AtomicStageGuard.RestoreWritablePermissions(StageDirectory, writableFiles: true);
            Directory.Delete(StageDirectory, recursive: true);
        }
    }
}
