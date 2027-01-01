using System.Globalization;
using System.Text.Json;
using PgExtWin.Core;
using PgExtWin.Releases;

namespace PgExtWin.Cli;

internal sealed class V1Error(int exit, string code, string message) : Exception(message)
{
    public int Exit { get; } = exit;
    public string Code { get; } = code;
}

internal sealed record V1Args(string Verb, string? Target = null, bool Bulk = false, bool Json = false,
    bool Verbose = false, string? Origin = null, int? Major = null, bool AllMajors = false,
    string? Arch = null,
    string? Category = null, string? Query = null, string? Output = null, string[]? ParityFilter = null,
    ExactRelease? Exact = null
#if PGEXTWIN_INSTALL_PLAN
    , string? Cache = null
#endif
);

internal static partial class V1Program
{
    private const string ResultSchema = "pgextwin.cli.result/v1";
    private const string ReceiptSchema = "pgextwin.download.receipt/v1";
    private const string ReceiptFile = "DOWNLOAD-INFO.json";

    public static async Task<int> Main(string[] args)
    {
        var json = args.Contains("--json", StringComparer.Ordinal);
        var verb = args.FirstOrDefault() switch
        {
            "list" or "download" or "verify" => args[0],
#if PGEXTWIN_INSTALL_PLAN
            "install" => args[0],
#endif
            _ => null,
        };
        using var cancel = new CancellationTokenSource();
        ConsoleCancelEventHandler handler = (_, e) => { e.Cancel = true; cancel.Cancel(); };
        Console.CancelKeyPress += handler;
        try
        {
            if (args is ["--version"])
            {
                Console.WriteLine("1.1.0");
                return 0;
            }
            if (args is ["--help"] || args is [_, "--help"] && verb is not null)
            {
                Help(verb);
                return 0;
            }
#if PGEXTWIN_INSTALL_PLAN
            if (verb == "install")
                return await RunInstallAsync(InstallCandidate.Parse(args), cancel.Token);
#endif
            var options = Parse(args);
            if (options.Verb == "verify")
            {
                var directory = RequireDirectoryPath(options.Target!);
                var result = await VerifyAsync(directory, cancel.Token);
                WriteSuccess(options, result.Catalog, result.Items, directory);
                return 0;
            }

            var catalog = await V1Feed.FetchAsync(cancel.Token);
            if (options.Verb == "list")
            {
                var items = Choose(options, catalog);
                WriteSuccess(options, catalog, items);
                return items.Length == 0 ? 3 : 0;
            }

            var (_, buildId) = V1Feed.ConfiguredIds();
            using var downloader = new PinnedBrowserDownloader(centralRepositoryId: buildId);
            var downloaded = await DownloadSelectedAsync(options, catalog, downloader, cancel.Token);
            WriteSuccess(options, catalog, downloaded.Items, downloaded.Output);
            return 0;
        }
        catch (V1Error e)
        {
            return Fail(json, verb, e.Exit, e.Code, e.Message);
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested)
        {
            return Fail(json, verb, 130, "cancelled", "Operation cancelled.");
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException)
        {
            return Fail(json, verb, 4, "network_error", "The fixed Catalog or artifact endpoint is unavailable.");
        }
        catch (Exception e) when (e is InvalidDataException or JsonException or FormatException or
                                     KeyNotFoundException or InvalidOperationException or OverflowException)
        {
            return Fail(json, verb, 5, "verification_failed",
                Environment.GetEnvironmentVariable("PGEXTWIN_DEBUG") == "1"
                    ? "Verification failed: " + e.Message
                    : "The Catalog, receipt or asset failed verification.");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return Fail(json, verb, 6, "local_io_error", "Local input or output could not be opened safely.");
        }
        catch (Exception e)
        {
            return Fail(json, verb, 1, "internal_error",
                Environment.GetEnvironmentVariable("PGEXTWIN_DEBUG") == "1"
                    ? "Unexpected internal error: " + e.GetType().Name + ": " + e.Message
                    : "Unexpected internal error.");
        }
        finally
        {
            Console.CancelKeyPress -= handler;
        }
    }

    internal static V1Args Parse(string[] args)
    {
        if (args.Length == 0 || args[0] is not ("list" or "download" or "verify"))
            throw Usage("Choose list, download or verify. See --help.");
        var result = new V1Args(args[0]);
        string? version = null, revision = null;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 1; i < args.Length; i++)
        {
            var arg = args[i];
            if (!arg.StartsWith("--", StringComparison.Ordinal))
            {
                if (result.Verb == "list" || result.Target is not null || string.IsNullOrWhiteSpace(arg))
                    throw Usage("Unexpected positional value.");
                result = result with { Target = arg };
                continue;
            }
            if (!seen.Add(arg))
                throw Usage("Duplicate option.");
            string ReadValue()
            {
                if (++i >= args.Length || args[i].StartsWith("--", StringComparison.Ordinal) ||
                    string.IsNullOrWhiteSpace(args[i]) || args[i].Any(char.IsControl))
                    throw Usage("An option requires a non-empty value.");
                return args[i];
            }

            switch (arg)
            {
                case "--json": result = result with { Json = true }; break;
                case "--verbose": result = result with { Verbose = true }; break;
                case "--all" when result.Verb == "download": result = result with { Bulk = true }; break;
                case "--query" when result.Verb == "list":
                    result = result with { Query = ReadValue().Trim() };
                    break;
                case "--origin" when result.Verb != "verify":
                    var origin = ReadValue();
                    if (origin != "all" && !V1Feed.Origins.Contains(origin))
                        throw Usage("Origin must be central, external, standalone or all.");
                    result = result with { Origin = origin };
                    break;
                case "--version" when result.Verb == "download": version = ReadValue(); break;
                case "--revision" when result.Verb == "download": revision = ReadValue(); break;
                case "--arch" when result.Verb != "verify":
                    var arch = ReadValue();
                    if (arch != "all" && !V1Feed.Architectures.Contains(arch))
                        throw Usage("Architecture must be x64, x86 or all.");
                    result = result with { Arch = arch };
                    break;
                case "--pg" when result.Verb != "verify":
                    var pg = ReadValue();
                    if (pg == "all") result = result with { AllMajors = true };
                    else if (int.TryParse(pg, NumberStyles.None, CultureInfo.InvariantCulture, out var major) &&
                        major is >= 15 and <= 32 && pg == major.ToString(CultureInfo.InvariantCulture))
                        result = result with { Major = major };
                    else throw Usage("Use a supported PostgreSQL major, or all for list/bulk download.");
                    break;
                case "--parity" when result.Verb is "list" or "download":
                    if (!V1Parity.TryParseSelector(ReadValue(), out var parity))
                        throw Usage("Use --parity all or distinct comma-separated values: upstream, noted, custom-port, limited.");
                    result = result with { ParityFilter = parity };
                    break;
                case "--category" when result.Verb != "verify":
                    var category = ReadValue();
                    if (!V1Feed.Categories.Contains(category))
                        throw Usage("Category must be extensions, spatial, tools or drivers.");
                    result = result with { Category = category };
                    break;
#if PGEXTWIN_INSTALL_PLAN
                case "--cache" when result.Verb == "download":
                    var cache = ReadValue();
                    if(!Path.IsPathFullyQualified(cache)) throw Usage("--cache requires a fully qualified output directory.");
                    result = result with { Cache=cache }; break;
#endif
                case "--output" when result.Verb == "download":
                    result = result with { Output = ReadValue() };
                    break;
                default:
                    throw Usage("Unknown option for this command.");
            }
        }
        if (result.Json && result.Verbose)
            throw Usage("--json and --verbose cannot be combined.");
        if (result.Verb == "verify" && result.Target is null)
            throw Usage("verify needs a download directory.");
        if (result.Verb != "download")
            return result;
#if PGEXTWIN_INSTALL_PLAN
        if (result.Output is not null && result.Cache is not null)
            throw Usage("Use --output or --cache, not both.");
#endif
        if (version is not null || revision is not null)
        {
            if (result.Bulk) throw Usage("Exact release selection requires one named package.");
            result = result with { Exact = ExactRelease.Parse(version, revision) };
        }
        if (result.Bulk)
        {
            if (result.Target is not null || result.Origin is null || result.Arch is null ||
                (result.Major is null && !result.AllMajors) ||
                (result.Origin == "standalone" && !result.AllMajors))
                throw Usage("Bulk download requires --all, explicit --origin, --pg and --arch.");
        }
        else
        {
            if (result.Target is null || !V1Feed.NamePattern.IsMatch(result.Target.ToLowerInvariant()) ||
                result.AllMajors || result.Arch == "all" || result.Category is not null ||
                (result.Origin == "standalone" && result.Major is not null))
                throw Usage("Choose a package ID and, for a PostgreSQL package, one major.");
        }
        return result;
    }

    internal static V1Item[] Choose(V1Args options, V1Catalog feed)
    {
        if (options.Major is int major && !feed.Majors.Contains(major))
            throw Usage("The PostgreSQL major is outside the signed Catalog roster.");
        IEnumerable<V1Item> result = feed.Items;
        if (options.Origin is not (null or "all"))
            result = result.Where(x => x.Origin == options.Origin);
        if (options.Category is not null)
            result = result.Where(x => x.Category == options.Category);
        if (options.Query is string query)
            result = result.Where(x => x.Name.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                x.DisplayName.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                x.Summary.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                x.Aliases.Any(alias => alias.Name.Contains(query, StringComparison.OrdinalIgnoreCase)));
        result = SelectSlots(result, options.Target, options.Major, options.Arch, options.Exact);
        if (options.Verb == "download" && !options.Bulk && options.Major is null &&
            result.Any(x => x.PgMajor is not null))
            throw Usage("A PostgreSQL package requires --pg MAJOR.");
        if (options.ParityFilter is { Length: > 0 } parity)
        {
            var eligible = result.ToArray();
            if (eligible.Any(x => x.Compatibility is null))
                throw new V1Error(5, "parity_not_available", "The signed Catalog has unclassified matching slots; no compatibility value was inferred.");
            result = eligible.Where(x => parity.Contains(x.Compatibility!.Parity, StringComparer.Ordinal));
        }
        var rows = result.ToArray();
        if (options.Verb == "download" && !options.Bulk)
        {
            if (rows.Length > 1)
                throw new V1Error(2, "ambiguous_target", "Choose --origin and/or --arch for one of: " +
                    string.Join(", ", rows.Select(row => row.Origin + "/" + row.Architecture)
                        .Distinct(StringComparer.Ordinal)));
        }
        return rows;
    }

    internal static IEnumerable<V1Item> SelectSlots(IEnumerable<V1Item> items, string? target,
        int? major, string? arch, ExactRelease? exact)
    {
        if (major is not null) items = items.Where(x => x.PgMajor == major);
        if (arch is not (null or "all")) items = items.Where(x => x.Architecture == arch);
        if (target is not null)
            items = items.Where(x => NamedVersion(x, target) is string listed &&
                (exact is null || (x.PackagingRevision == exact.Revision && listed == exact.Version)));
        return items;
    }

    private static string? NamedVersion(V1Item item, string name) =>
        item.Name.Equals(name, StringComparison.OrdinalIgnoreCase) ? item.Version :
        item.Aliases.FirstOrDefault(alias => alias.Name.Equals(name, StringComparison.OrdinalIgnoreCase))?.Version;

    private static string DefaultOutput(V1Args a, V1Catalog feed) =>
        "pgextwin-" + (a.Bulk ? a.Origin : a.Target?.ToLowerInvariant()) + "-" +
        (a.Major?.ToString(CultureInfo.InvariantCulture) ?? "all") + "-" +
        (a.Arch ?? "auto") + "-" + feed.Commit[..12];

    internal static async Task<(V1Item[] Items, string Output)> DownloadSelectedAsync(V1Args options,
        V1Catalog catalog, PinnedBrowserDownloader downloader, CancellationToken token)
    {
        var rows = Choose(options, catalog);
        if (rows.Length == 0)
            throw new V1Error(3, "no_match", "No packages match the explicit selection.");
#if PGEXTWIN_INSTALL_PLAN
        var output = Path.GetFullPath(options.Output ?? options.Cache ?? DefaultOutput(options, catalog));
#else
        var output = Path.GetFullPath(options.Output ?? DefaultOutput(options, catalog));
#endif
        await StageAsync(options, catalog, rows, output, downloader, token);
        return (rows, output);
    }

    private static async Task StageAsync(V1Args options, V1Catalog catalog, V1Item[] rows,
        string destination, PinnedBrowserDownloader downloader, CancellationToken token)
    {
        var parent = Path.GetDirectoryName(destination);
        if (parent is null)
            throw new V1Error(6, "local_io_error", "Output must have an existing parent directory.");
        RequireDirectoryPath(parent);
        RequireAbsent(parent, Path.GetFileName(destination));
        using var transaction = new AtomicOriginalBatchDirectory(parent, Path.GetFileName(destination));
        var stage = transaction.StageDirectory;
        foreach (var row in rows)
        {
            token.ThrowIfCancellationRequested();
            if (options.Verbose)
                Console.Error.WriteLine($"Fetching {row.Name} {row.Slot} ({row.Origin})");
            var folder = Path.Combine(stage, row.Slot, row.Architecture, row.Name);
            AtomicStageGuard.CreateOwnerOnlySubdirectory(stage, folder);
            DownloadReceipt got;
            try
            {
                got = await downloader.DownloadAsync(row.Pin(catalog.Commit), folder, token);
            }
            catch (InvalidDataException)
            {
                throw new V1Error(5, "artifact_mismatch", "Original asset failed its signed byte/structure pin.");
            }
            if (got.Sha256 != row.Sha256 || got.Size != row.Bytes ||
                got.RepositoryId != (row.RepositoryId ?? 0) || got.ReleaseId != (row.ReleaseId ?? 0) ||
                got.AssetId != (row.AssetId ?? 0) || got.VerificationLevel != "INTEGRITY_ONLY" ||
                Path.GetFullPath(got.FilePath) != Path.GetFullPath(Path.Combine(folder, row.AssetName)))
                throw new V1Error(5, "artifact_mismatch", "Original asset differs from the signed pin.");
            await CheckAssetAsync(got.FilePath, row, token);
        }
        await File.WriteAllBytesAsync(Path.Combine(stage, V1Feed.EnvelopeFile), catalog.Envelope, token);
        await File.WriteAllBytesAsync(Path.Combine(stage, ReceiptFile), WriteReceipt(catalog, rows, options.Target), token);
        token.ThrowIfCancellationRequested();
        _ = transaction.Commit();
    }

    private static async Task<(V1Catalog Catalog, V1Item[] Items)> VerifyAsync(string dir, CancellationToken token)
    {
        var ids = V1Feed.ConfiguredIds();
        var envelope = await ReadFileAsync(Path.Combine(dir, V1Feed.EnvelopeFile), V1Feed.MaxEnvelope, token);
        var catalog = await V1Feed.VerifyEnvelopeAsync(envelope, ids, token, offline: true);
        using var receipt = StrictJson.Parse(await ReadFileAsync(Path.Combine(dir, ReceiptFile), V1Feed.MaxEnvelope, token));
        var root = receipt.RootElement;
        V1Feed.CheckFields(root, "schemaVersion", "catalogCommit", "catalogReleaseTag", "catalogSha256",
            "catalogAuthenticated", "verificationLevel", "artifactSignatureVerified", "installAuthorized",
            "publicationAuthorized", "executionAuthorized", "assetCount", "requestedTarget", "packages");
        if (V1Feed.ReadString(root, "schemaVersion", 64) != ReceiptSchema ||
            V1Feed.ReadString(root, "catalogCommit", 40) != catalog.Commit ||
            V1Feed.ReadString(root, "catalogReleaseTag", 64) != catalog.Tag ||
            V1Feed.ReadString(root, "catalogSha256", 64) != catalog.Sha256 ||
            V1Feed.ReadString(root, "verificationLevel", 64) != "INTEGRITY_ONLY" ||
            root.GetProperty("catalogAuthenticated").ValueKind != JsonValueKind.True ||
            root.GetProperty("artifactSignatureVerified").ValueKind != JsonValueKind.False ||
            root.GetProperty("installAuthorized").ValueKind != JsonValueKind.False ||
            root.GetProperty("publicationAuthorized").ValueKind != JsonValueKind.False ||
            root.GetProperty("executionAuthorized").ValueKind != JsonValueKind.False)
            throw new InvalidDataException("Receipt does not describe this signed Catalog.");
        var packages = root.GetProperty("packages");
        if (packages.GetArrayLength() < 1 || packages.GetArrayLength() > catalog.Items.Length ||
            packages.GetArrayLength() != V1Feed.ReadLong(root, "assetCount"))
            throw new InvalidDataException("Incorrect receipt count.");

        var expected = catalog.Items.ToDictionary(x => x.RelativePath, StringComparer.Ordinal);
        var manifest = new HashSet<string>(StringComparer.Ordinal) { ReceiptFile, V1Feed.EnvelopeFile };
        var folders = new HashSet<string>(StringComparer.Ordinal);
        var checkedRows = new List<V1Item>();
        foreach (var received in packages.EnumerateArray())
        {
            var relative = V1Feed.ReadString(received, "relativePath", 256);
            var pinned = FindReceiptAsset(relative, expected, manifest);
            VerifyReceiptRow(received, pinned);
            var folder = Path.Combine(dir, pinned.Slot, pinned.Architecture, pinned.Name);
            RequireDirectoryPath(folder);
            await CheckAssetAsync(Path.Combine(folder, pinned.AssetName), pinned, token);
            folders.Add(pinned.Slot);
            folders.Add(pinned.Slot + "/" + pinned.Architecture);
            folders.Add(pinned.Slot + "/" + pinned.Architecture + "/" + pinned.Name);
            checkedRows.Add(pinned);
        }
        var requested = root.GetProperty("requestedTarget");
        if (requested.ValueKind != JsonValueKind.Null)
        {
            var requestedName = V1Feed.ReadString(root, "requestedTarget", 64);
            if (!V1Feed.NamePattern.IsMatch(requestedName) || checkedRows.Count != 1 ||
                NamedVersion(checkedRows[0], requestedName) is null)
                throw new InvalidDataException("Receipt's requested alias does not name its canonical asset.");
        }
        CheckNoExtras(dir, "", manifest, folders, token);
        return (catalog, checkedRows.OrderBy(row => row.Name, StringComparer.Ordinal)
            .ThenBy(row => row.Origin, StringComparer.Ordinal).ThenBy(row => row.PgMajor ?? int.MaxValue)
            .ThenBy(row => row.Architecture, StringComparer.Ordinal)
            .ThenBy(row => row.AssetName, StringComparer.Ordinal).ToArray());
    }

    internal static void VerifyReceiptRow(JsonElement received, V1Item pinned)
    {
        using var reference = StrictJson.Parse(Object(writer => WriteItem(writer, pinned, true)));
        if (!JsonElement.DeepEquals(reference.RootElement, received))
            throw new InvalidDataException("Receipt asset fields do not match the signed Catalog.");
    }

    internal static V1Item FindReceiptAsset(string relative,
        IReadOnlyDictionary<string, V1Item> expected, HashSet<string> manifest)
    {
        if (!expected.TryGetValue(relative, out var pinned) || relative != pinned.RelativePath ||
            !manifest.Add(relative))
            throw new InvalidDataException("Duplicate, noncanonical or unknown receipt asset.");
        return pinned;
    }

    private static void CheckNoExtras(string dir, string prefix, HashSet<string> files, HashSet<string> folders,
        CancellationToken token)
    {
        foreach (var item in Directory.EnumerateFileSystemEntries(dir))
        {
            token.ThrowIfCancellationRequested();
            var attributes = File.GetAttributes(item);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("The download directory includes a link.");
            var relative = prefix + Path.GetFileName(item);
            if ((attributes & FileAttributes.Directory) != 0)
            {
                if (!folders.Contains(relative))
                    throw new InvalidDataException("Unexpected package directory.");
                CheckNoExtras(item, relative + "/", files, folders, token);
            }
            else if (!files.Contains(relative))
                throw new InvalidDataException("Unexpected file outside the verified receipt.");
        }
    }

    private static async Task<byte[]> ReadFileAsync(string path, int maximum, CancellationToken token)
    {
        var info = new FileInfo(path);
        var attributes = info.Attributes;
        if ((attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device)) != 0 ||
            info.Length < 1 || info.Length > maximum)
            throw new InvalidDataException("Unsafe local input or invalid size.");
        await using var data = File.OpenRead(path);
        return await V1Feed.ReadBoundedAsync(data, maximum, token);
    }

    private static async Task CheckAssetAsync(string path, V1Item row, CancellationToken token)
    {
        var data = await ReadFileAsync(path, checked((int)row.Bytes), token);
        try
        {
            if (row.AssetKind == "zip")
                HttpsPinVerifier.VerifyBytes(data, row.Bytes, row.Sha256, row.AssetName, row.ZipProfile);
            else if (row.AssetKind == "msi")
                MsiArtifactIntegrity.VerifyBytes(data, row.Bytes, row.Sha256);
            else
                throw new InvalidDataException("Unknown signed asset format.");
        }
        catch (InvalidDataException)
        {
            throw new V1Error(5, "artifact_mismatch", "Original asset failed its signed byte/structure pin.");
        }
    }

    private static string RequireDirectoryPath(string input)
    {
        var full = Path.GetFullPath(input);
        if (!Directory.Exists(full))
            throw new DirectoryNotFoundException("Required output parent or download directory does not exist.");
        for (DirectoryInfo? dir = new(full); dir is not null; dir = dir.Parent)
        {
            if ((dir.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new V1Error(6, "local_io_error", "Directory paths must not traverse links.");
        }
        return full;
    }

    private static void RequireAbsent(string parent, string leaf)
    {
        if (string.IsNullOrWhiteSpace(leaf) || Directory.EnumerateFileSystemEntries(parent).Any(x =>
               string.Equals(Path.GetFileName(x), leaf, StringComparison.OrdinalIgnoreCase)))
            throw new V1Error(6, "output_exists", "Output already exists; pgextwin never overwrites a download.");
    }

    internal static byte[] WriteReceipt(V1Catalog catalog, V1Item[] rows, string? requested) => Object(writer =>
    {
        writer.WriteStartObject();
        writer.WriteString("schemaVersion", ReceiptSchema);
        writer.WriteString("catalogCommit", catalog.Commit);
        writer.WriteString("catalogReleaseTag", catalog.Tag);
        writer.WriteString("catalogSha256", catalog.Sha256);
        writer.WriteBoolean("catalogAuthenticated", true);
        writer.WriteString("verificationLevel", "INTEGRITY_ONLY");
        writer.WriteBoolean("artifactSignatureVerified", false);
        writer.WriteBoolean("installAuthorized", false);
        writer.WriteBoolean("publicationAuthorized", false);
        writer.WriteBoolean("executionAuthorized", false);
        writer.WriteNumber("assetCount", rows.Length);
        if (requested is null) writer.WriteNull("requestedTarget");
        else writer.WriteString("requestedTarget", requested.ToLowerInvariant());
        writer.WriteStartArray("packages");
        foreach (var row in rows) WriteItem(writer, row, true);
        writer.WriteEndArray();
        writer.WriteEndObject();
    });

    private static void WriteItem(Utf8JsonWriter writer, V1Item row, bool downloaded)
    {
        writer.WriteStartObject();
        writer.WriteString("name", row.Name);
        writer.WriteString("origin", row.Origin);
        writer.WriteString("category", row.Category);
        row.Compatibility?.Write(writer);
        if (row.PgMajor is int major) writer.WriteNumber("pgMajor", major);
        else writer.WriteNull("pgMajor");
        writer.WriteString("architecture", row.Architecture);
        writer.WriteString("assetKind", row.AssetKind);
        writer.WriteString("providerId", row.ProviderId);
        writer.WriteStartArray("aliases");
        foreach (var alias in row.Aliases)
        {
            writer.WriteStartObject();
            writer.WriteString("name", alias.Name);
            writer.WriteString("version", alias.Version);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
        writer.WriteString("version", row.Version);
        writer.WriteNumber("packagingRevision", row.PackagingRevision);
        writer.WriteString("releaseTag", row.ReleaseTag);
        writer.WriteString("assetName", row.AssetName);
        writer.WriteNumber("bytes", row.Bytes);
        writer.WriteString("sha256", row.Sha256);
        writer.WriteString("downloadUrl", row.DownloadUrl);
        writer.WriteString("license", row.License);
        if (row.RepositoryId is long repoId) writer.WriteNumber("repositoryId", repoId);
        else writer.WriteNull("repositoryId");
        if (row.ReleaseId is long releaseId) writer.WriteNumber("releaseId", releaseId);
        else writer.WriteNull("releaseId");
        if (row.AssetId is long assetId) writer.WriteNumber("assetId", assetId);
        else writer.WriteNull("assetId");
        if (downloaded) writer.WriteString("relativePath", row.RelativePath);
        writer.WriteEndObject();
    }

    private static void WriteSuccess(V1Args a, V1Catalog catalog, V1Item[] rows, string? directory = null)
    {
        if (!a.Json)
        {
            if (directory is not null)
            {
                Console.WriteLine($"{a.Verb}: {rows.Length} original file(s), checked against the signed Catalog. {directory}");
                if (a.Verb == "download" && !a.Bulk && rows.Length == 1)
                {
                    var c = rows[0].Compatibility;
                    if (c is not null && c.Parity != "upstream")
                        Console.WriteLine($"Compatibility: {c.Parity} ({string.Join(", ", c.Reasons)}). See the extension's Catalog notes.");
                }
            }
            else if (rows.Length == 0)
                Console.WriteLine("No matching packages.");
            else foreach (var row in rows)
                Console.WriteLine($"{row.Name}\t{row.Slot}\t{row.Architecture}\t{row.AssetKind}\t{row.Version}\t{row.Origin}\t{row.License}");
            return;
        }
        Print(Object(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString("schemaVersion", ResultSchema);
            writer.WriteString("command", a.Verb);
            writer.WriteString("status", rows.Length == 0 ? "no_match" : "ok");
            writer.WriteStartObject("catalog");
            writer.WriteString("commit", catalog.Commit);
            writer.WriteString("releaseTag", catalog.Tag);
            writer.WriteString("feedSha256", catalog.Sha256);
            writer.WriteBoolean("authenticated", true);
            writer.WriteEndObject();
            writer.WriteNumber("count", rows.Length);
            if (directory is not null)
            {
                writer.WriteString("directory", directory);
                writer.WriteString("verificationLevel", "INTEGRITY_ONLY");
                writer.WriteBoolean("artifactSignatureVerified", false);
            }
            writer.WriteStartArray("items");
            foreach (var row in rows) WriteItem(writer, row, directory is not null);
            writer.WriteEndArray();
            writer.WriteEndObject();
        }), false);
    }

    private static int Fail(bool json, string? command, int status, string code, string message)
    {
        if (json)
            Print(Object(writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("schemaVersion", ResultSchema);
                if (command is null) writer.WriteNull("command");
                else writer.WriteString("command", command);
                writer.WriteString("status", "error");
                writer.WriteStartObject("error");
                writer.WriteString("code", code);
                writer.WriteString("message", message);
                writer.WriteEndObject();
                writer.WriteEndObject();
            }), true);
        else Console.Error.WriteLine(message);
        return status;
    }

    private static byte[] Object(Action<Utf8JsonWriter> write)
    {
        using var memory = new MemoryStream();
        using (var writer = new Utf8JsonWriter(memory)) write(writer);
        memory.WriteByte((byte)'\n');
        return memory.ToArray();
    }

    private static void Print(byte[] bytes, bool error)
    {
        var stream = error ? Console.OpenStandardError() : Console.OpenStandardOutput();
        stream.Write(bytes);
        stream.Flush();
    }

    private static V1Error Usage(string message) => new(2, "invalid_argument", message);

    private static void Help(string? command)
    {
        if (command is null or "list")
            Console.WriteLine("pgextwin list [--query TEXT] [--origin ORIGIN] [--pg MAJOR|all] [--arch x64|x86|all] [--category CATEGORY] [--parity PARITY] [--json]");
        if (command is null or "download")
        {
#if PGEXTWIN_INSTALL_PLAN
            Console.WriteLine("pgextwin download NAME [--version VERSION --revision N] [--origin ORIGIN] [--pg MAJOR] [--arch x64|x86] [--output DIR | --cache DIR] [--parity PARITY] [--json]");
            Console.WriteLine("pgextwin download --all --origin ORIGIN --pg MAJOR|all --arch x64|x86|all [--category CATEGORY] [--output DIR | --cache DIR] [--parity PARITY] [--json]");
#else
            Console.WriteLine("pgextwin download NAME [--version VERSION --revision N] [--origin ORIGIN] [--pg MAJOR] [--arch x64|x86] [--output DIR] [--parity PARITY] [--json]");
            Console.WriteLine("pgextwin download --all --origin ORIGIN --pg MAJOR|all --arch x64|x86|all [--category CATEGORY] [--output DIR] [--parity PARITY] [--json]");
#endif
        }
        if (command is null or "verify")
            Console.WriteLine("pgextwin verify DIR [--json]");
#if PGEXTWIN_INSTALL_PLAN
        if (command is null or "install")
        {
            Console.WriteLine("pgextwin install NAME --version VERSION --revision NUMBER --pg-config ABSOLUTE_PATH [--origin central|external] [--proof-dir DIR] [--apply [--replace]] [--json]");
            Console.WriteLine("pgextwin install NAME --version VERSION --revision NUMBER --pg-config ABSOLUTE_PATH [--origin central|external] --offline (--cache DIR | --bundle DIR) --proof-dir DIR [--apply [--replace]] [--json]");
            Console.WriteLine("Default is dry-run plan only. --apply writes verified files via protected NTFS journal when PostgreSQL is stopped.");
        }
#endif
        if (command is null)
            Console.WriteLine("pgextwin --help | --version");
    }
}
