using System.Globalization;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using PgExtWin.Core;
using PgExtWin.Releases;
using Sigstore;

namespace PgExtWin.Cli;

internal sealed record V1Alias(string Name, string Version);

internal sealed record V1Catalog(string Commit, string Tag, string Sha256, int[] Majors,
    V1Item[] Items, byte[] Envelope);
internal sealed record V1Item(string Name, string DisplayName, string Summary, string Category,
    string Origin, int? PgMajor, string Architecture, string AssetKind, string ProviderId, V1Alias[] Aliases, string Version, int PackagingRevision, string ReleaseTag,
    string AssetName, long Bytes, string Sha256, string DownloadUrl, string License,
    string? ZipProfile, string? Repository, long? RepositoryId, long? ReleaseId, long? AssetId, V1Parity? Compatibility = null)
{
    public string Slot => PgMajor is int major ? "pg" + major.ToString(CultureInfo.InvariantCulture) : "standalone";
    public string RelativePath => Slot + "/" + Architecture + "/" + Name + "/" + AssetName;
    public ReleasePins Pin(string commit) => new(Name, PgMajor?.ToString(CultureInfo.InvariantCulture) ?? "all",
        ReleaseTag, AssetName, Sha256, RepositoryId ?? 0, ReleaseId ?? 0,
        AssetId is long asset ? new Dictionary<string, long> { [AssetName] = asset } :
            new Dictionary<string, long>(), commit)
    {
        Repository = Repository ?? "",
        Origin = Origin, DownloadUrl = DownloadUrl, Bytes = Bytes, ZipProfile = ZipProfile
    };
}

internal static class V1Feed
{
    internal const string FeedSchema = "pgextwin.catalog.feed/v1";
    internal const string EnvelopeSchema = "pgextwin.catalog.envelope/v1";
    internal const string EnvelopeFile = "CATALOG-ENVELOPE.json";
    private const string Endpoint = "https://pgextwin.github.io/catalog/feed/v1/current.json";
    private const string CatalogRepository = "pgextwin/catalog";
    private const string San = "https://github.com/pgextwin/catalog/.github/workflows/cli-signed-catalog-feed.yml@refs/heads/main";
    internal const int MaxEnvelope = 4 * 1024 * 1024;
    private const int MaxFeed = 2 * 1024 * 1024;
    private static readonly Regex Hex40 = new(@"\A[0-9a-f]{40}\z");
    internal static readonly Regex Hex64 = new(@"\A[0-9a-f]{64}\z");
    internal static readonly Regex NamePattern = new(@"\A[a-z][a-z0-9_-]{0,63}\z");
    private static readonly Regex RepoPattern = new(@"\A[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\z");
    private static readonly Regex TagPattern = new(@"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,127})?\z");
    private static readonly Regex AssetPattern = new(@"\A[A-Za-z0-9][A-Za-z0-9._-]{0,154}\.(?:zip|msi)\z");
    internal static readonly HashSet<string> Origins = ["central", "external", "standalone"];
    internal static readonly HashSet<string> Architectures = ["x64", "x86"];
    internal static readonly HashSet<string> Categories = ["extensions", "spatial", "tools", "drivers"];
    private static readonly HashSet<string> Devices = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL", "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
        "COM8", "COM9", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    internal static (long Catalog, long Build) ConfiguredIds()
    {
        var metadata = Assembly.GetExecutingAssembly().GetCustomAttributes<AssemblyMetadataAttribute>()
            .Where(a => a.Key is "CatalogRepositoryId" or "BuildRepositoryId")
            .ToDictionary(a => a.Key, a => a.Value, StringComparer.Ordinal);
        metadata.TryGetValue("CatalogRepositoryId", out var catalog);
        metadata.TryGetValue("BuildRepositoryId", out var build);
        if (!PositiveId(catalog, out var catalogId) || !PositiveId(build, out var buildId) || catalogId == buildId)
            throw new V1Error(5, "release_identity_not_configured",
                "This build has no fixed production repository IDs.");
        return (catalogId, buildId);
    }

    private static bool PositiveId(string? value, out long number) => long.TryParse(value, NumberStyles.None,
        CultureInfo.InvariantCulture, out number) && number > 0 &&
        number.ToString(CultureInfo.InvariantCulture) == value;

    public static async Task<V1Catalog> FetchAsync(CancellationToken token)
    {
        var ids = ConfiguredIds();
        using var http = new HttpClient(new SocketsHttpHandler
        {
            AllowAutoRedirect = false, UseCookies = false, AutomaticDecompression = DecompressionMethods.None
        }) { Timeout = TimeSpan.FromMinutes(2) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("pgextwin/1.0.0");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromMinutes(2));
        using var response = await http.GetAsync(Endpoint, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength > MaxEnvelope)
            throw new InvalidDataException("Signed envelope exceeds size limit.");
        await using var stream = await response.Content.ReadAsStreamAsync(timeout.Token);
        var bytes = await ReadBoundedAsync(stream, MaxEnvelope, timeout.Token);
        return await VerifyEnvelopeAsync(bytes, ids, token);
    }

    internal static async Task<byte[]> ReadBoundedAsync(Stream stream, int maximum, CancellationToken token)
    {
        using var memory = new MemoryStream();
        var buffer = new byte[64 * 1024];
        while (true)
        {
            var read = await stream.ReadAsync(buffer, token);
            if (read == 0)
                break;
            if (memory.Length + read > maximum)
                throw new InvalidDataException("Input exceeds size limit.");
            memory.Write(buffer, 0, read);
        }
        return memory.ToArray();
    }

    public static async Task<V1Catalog> VerifyEnvelopeAsync(byte[] envelope,
        (long Catalog, long Build) ids, CancellationToken token, bool offline = false)
    {
        if (envelope.Length == 0 || envelope.Length > MaxEnvelope)
            throw new InvalidDataException("Invalid signed envelope size.");
        using var wrapper = StrictJson.Parse(envelope);
        var root = wrapper.RootElement;
        CheckFields(root, "schemaVersion", "feedBytesBase64", "bundle");
        if (ReadString(root, "schemaVersion", 64) != EnvelopeSchema)
            throw new InvalidDataException("Unsupported signed envelope schema.");
        var encoded = ReadString(root, "feedBytesBase64", 3 * 1024 * 1024);
        var payload = Convert.FromBase64String(encoded);
        if (payload.Length == 0 || payload.Length > MaxFeed || Convert.ToBase64String(payload) != encoded)
            throw new InvalidDataException("Invalid feed payload serialization.");
        var feedDigest = StrictJson.Sha256(payload);

        VerificationResult proof;
        try
        {
            var bundle = SigstoreBundle.Deserialize(root.GetProperty("bundle").GetRawText());
            var verifier = offline ? CreateOfflineVerifier() : new SigstoreVerifier();
            proof = await verifier.VerifyAsync(payload, bundle, new VerificationPolicy
            {
                RequireTransparencyLog = true,
                CertificateIdentity = new CertificateIdentity
                {
                    SubjectAlternativeName = San,
                    Issuer = "https://token.actions.githubusercontent.com",
                    Extensions = new CertificateExtensionPolicy
                    {
                        SourceRepositoryUri = "https://github.com/pgextwin/catalog",
                        SourceRepositoryRef = "refs/heads/main",
                        SourceRepositoryIdentifier = ids.Catalog.ToString(CultureInfo.InvariantCulture),
                        RunnerEnvironment = "github-hosted"
                    }
                }
            }, token);
        }
        catch (Exception e) when (e is VerificationException or JsonException or FormatException or
                                   InvalidOperationException or HttpRequestException or IOException or ArgumentException)
        {
            throw new InvalidDataException("Sigstore verification of the fixed Catalog identity failed.", e);
        }

        using var signed = StrictJson.Parse(payload);
        var signedRoot = signed.RootElement;
        var catalogCommit = ReadString(signedRoot, "catalogCommit", 40);
        var sourceDigest = proof.SignerIdentity?.Extensions?.SourceRepositoryDigest;
        var subjects = proof.Statement?.Subject?.ToArray();
        if (!Hex40.IsMatch(catalogCommit) || proof.SignerIdentity?.SubjectAlternativeName != San ||
            (sourceDigest != catalogCommit && sourceDigest != "sha1:" + catalogCommit) ||
            proof.Statement?.PredicateType != "https://slsa.dev/provenance/v1" ||
            proof.VerifiedTimestamps.Count == 0 || subjects is null || subjects.Length != 1 ||
            subjects[0].Name != "catalog-latest.json" ||
            !subjects[0].Digest.TryGetValue("sha256", out var attestedSha) || attestedSha != feedDigest)
            throw new InvalidDataException("Catalog statement subject, source commit, predicate or time mismatches.");
        return ParseAuthenticated(signedRoot, ids, feedDigest, envelope);
    }

    internal static SigstoreVerifier CreateOfflineVerifier()
    {
        using var root = Assembly.GetExecutingAssembly().GetManifestResourceStream("pgextwin.trusted_root.json");
        if (root is null)
            throw new V1Error(5, "offline_trust_root_not_configured", "This build has no separately pinned offline trust root.");
        using var reader = new StreamReader(root, Encoding.UTF8, detectEncodingFromByteOrderMarks: false);
        // gh attestation trusted-root emits JSON Lines (Sigstore public-good
        // root plus the GitHub root); merge their authority arrays into one
        // TrustedRoot document for the Sigstore verifier.
        var merged = new JsonObject
        {
            ["mediaType"] = "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
            ["tlogs"] = new JsonArray(),
            ["certificateAuthorities"] = new JsonArray(),
            ["ctlogs"] = new JsonArray(),
            ["timestampAuthorities"] = new JsonArray()
        };
        foreach (var line in reader.ReadToEnd().Split('\n'))
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            var document = JsonNode.Parse(line) as JsonObject
                ?? throw new InvalidDataException("Offline trust root line is not a JSON object.");
            foreach (var field in new[] { "tlogs", "certificateAuthorities", "ctlogs", "timestampAuthorities" })
            {
                if (document[field] is JsonArray entries)
                    foreach (var entry in entries)
                        ((JsonArray)merged[field]!).Add(entry?.DeepClone());
            }
        }
        return new SigstoreVerifier(new InMemoryTrustRootProvider(
            TrustedRoot.Deserialize(merged.ToJsonString())));
    }

    // This receives *only* bytes that VerifyEnvelopeAsync has authenticated; never call it for CLI inputs.
    private static V1Catalog ParseAuthenticated(JsonElement root, (long Catalog, long Build) ids,
        string feedDigest, byte[] envelope)
    {
        CheckFields(root, "schemaVersion", "catalogCommit", "repository", "catalogRepositoryId", "buildRepositoryId",
            "releaseTag", "supportedPgMajors", "verificationLevel", "extensionSignatureVerified",
            "publicationAuthorized", "installAuthorized", "items");
        var commit = ReadString(root, "catalogCommit", 40);
        var tag = ReadString(root, "releaseTag", 64);
        if (!Hex40.IsMatch(commit) || ReadString(root, "schemaVersion", 64) != FeedSchema ||
            ReadString(root, "repository", 128) != CatalogRepository ||
            tag != "catalog-feed-" + commit || ReadLong(root, "catalogRepositoryId") != ids.Catalog ||
            ReadLong(root, "buildRepositoryId") != ids.Build ||
            ReadString(root, "verificationLevel", 64) != "CATALOG_FEED_SIGNED_CLAIM_ONLY" ||
            root.GetProperty("extensionSignatureVerified").ValueKind != JsonValueKind.False ||
            root.GetProperty("publicationAuthorized").ValueKind != JsonValueKind.False ||
            root.GetProperty("installAuthorized").ValueKind != JsonValueKind.False)
            throw new InvalidDataException("Catalog identity or verification boundary is invalid.");

        var majors = root.GetProperty("supportedPgMajors").EnumerateArray().Select(v => v.GetInt32()).ToArray();
        if (majors.Length is < 1 or > 12 || majors[0] < 15 || majors[^1] > 32 ||
            !majors.SequenceEqual(Enumerable.Range(majors[0], majors.Length)))
            throw new InvalidDataException("Invalid PostgreSQL major roster.");
        var itemArray = root.GetProperty("items");
        if (itemArray.GetArrayLength() is < 1 or > 4096)
            throw new InvalidDataException("Invalid signed Catalog item roster size.");
        var items = itemArray.EnumerateArray().Select(item => ParseItem(item, majors, ids.Build)).ToArray();
        if (items.Select(x => (x.Name, x.PgMajor, x.Architecture)).Distinct().Count() != items.Length ||
            items.Select(x => x.RelativePath).Distinct(StringComparer.OrdinalIgnoreCase).Count() != items.Length)
            throw new InvalidDataException("Duplicate package/major/architecture or output path.");
        CheckCanonicalMappings(items);
        return new V1Catalog(commit, tag, feedDigest, majors,
            items.OrderBy(x => x.Name, StringComparer.Ordinal).ThenBy(x => x.Origin, StringComparer.Ordinal)
                .ThenBy(x => x.PgMajor ?? int.MaxValue).ThenBy(x => x.Architecture, StringComparer.Ordinal)
                .ThenBy(x => x.AssetName, StringComparer.Ordinal).ToArray(),
            envelope);
    }

    internal static void CheckCanonicalMappings(V1Item[] items)
    {
        var packageCategories = new Dictionary<string, string>(StringComparer.Ordinal);
        var aliasToPackage = new Dictionary<string, string>(StringComparer.Ordinal);
        var canonicals = items.Select(x => x.Name).ToHashSet(StringComparer.Ordinal);
        foreach (var item in items)
        {
            if (!packageCategories.TryAdd(item.Name, item.Category) &&
                packageCategories[item.Name] != item.Category)
                throw new InvalidDataException("Conflicting canonical package category.");
            foreach (var alias in item.Aliases)
            {
                if (canonicals.Contains(alias.Name) ||
                    (!aliasToPackage.TryAdd(alias.Name, item.Name) && aliasToPackage[alias.Name] != item.Name))
                    throw new InvalidDataException("Alias collides with another canonical package.");
            }
        }
    }

    private static V1Item ParseItem(JsonElement row, int[] majors, long buildId)
    {
        string[] fields = ["name", "displayName", "summary", "origin", "providerId", "category", "pgMajor", "architecture", "assetKind", "aliases",
            "version", "packagingRevision", "releaseTag", "assetName", "bytes", "sha256", "downloadUrl", "license",
            "zipProfile", "githubRepository", "repositoryId", "releaseId", "assetId", "evidenceRefs"];
        var compatibility = V1Parity.Read(row);
        CheckFields(row, compatibility is null ? fields : [.. fields, "parity", "sourcePatch", "parityReasons"]);
        var name = ReadString(row, "name", 64);
        var assetName = ReadString(row, "assetName", 164);
        var version = ReadString(row, "version", 128);
        var origin = ReadString(row, "origin", 16);
        var category = ReadString(row, "category", 16);
        var pg = NullableLong(row, "pgMajor");
        var arch = ReadString(row, "architecture", 8);
        var kind = ReadString(row, "assetKind", 4);
        var tag = ReadString(row, "releaseTag", 257);
        var url = ReadString(row, "downloadUrl", 1024);
        var digest = ReadString(row, "sha256", 64);
        var profile = row.GetProperty("zipProfile").ValueKind == JsonValueKind.Null ? null :
            ReadString(row, "zipProfile", 16);
        var repo = row.GetProperty("githubRepository").ValueKind == JsonValueKind.Null ? null :
            ReadString(row, "githubRepository", 160);
        var repoId = NullableLong(row, "repositoryId");
        var releaseId = NullableLong(row, "releaseId");
        var assetId = NullableLong(row, "assetId");
        var bytes = ReadLong(row, "bytes");
        var revision = ReadLong(row, "packagingRevision");
        if (!NamePattern.IsMatch(name) || Devices.Contains(name) || !AssetPattern.IsMatch(assetName) ||
            Devices.Contains(assetName.Split('.')[0]) || !NamePattern.IsMatch(ReadString(row, "providerId", 64)) ||
            !Origins.Contains(origin) || !Categories.Contains(category) || !TagPattern.IsMatch(tag) ||
            !Architectures.Contains(arch) || kind is not ("zip" or "msi") ||
            !assetName.EndsWith("." + kind, StringComparison.Ordinal) ||
            (origin == "standalone" ? pg is not null : pg is null || pg < 15 || pg > 32 ||
                !majors.Contains((int)pg.Value) || arch != "x64" || kind != "zip") ||
            !Hex64.IsMatch(digest) || revision is < 1 or > int.MaxValue ||
            (kind == "zip" ?
                !HttpsPinVerifier.IsValidZipProfile(profile) || bytes < 4 ||
                    bytes > HttpsPinVerifier.ResolveZipProfile(profile, assetName).MaxCompressedOriginalBytes :
                profile is not null || bytes < MsiArtifactIntegrity.MinimumBytes ||
                    bytes > MsiArtifactIntegrity.MaxBytes))
            throw new InvalidDataException("Invalid signed asset pin.");
        var parsedUri = HttpsPinVerifier.ValidateUrl(url, assetName);
        if (url.Contains('%') || url.Contains('\\') || parsedUri.Query.Length != 0 ||
            !url.StartsWith("https://" + parsedUri.Host + "/", StringComparison.Ordinal))
            throw new InvalidDataException("The signed asset URL is not canonical.");
        if (repo is null)
        {
            if (repoId is not null || releaseId is not null || assetId is not null || parsedUri.Host == "github.com")
                throw new InvalidDataException("Missing GitHub asset identity.");
        }
        else if (!RepoPattern.IsMatch(repo) || repoId is null or <= 0 || releaseId is null or <= 0 ||
                 assetId is null or <= 0 || url != $"https://github.com/{repo}/releases/download/{tag}/{assetName}")
        {
            throw new InvalidDataException("Signed GitHub asset identity does not match its URL.");
        }
        if (origin == "central")
        {
            if (repo != PinnedReleaseSelector.CentralRepository || repoId != buildId ||
                !PinnedReleaseSelector.SafeCentralReleaseTag(tag, name) ||
                !tag.EndsWith("-windows." + revision.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal) ||
                !assetName.StartsWith(name + "-", StringComparison.Ordinal) ||
                !assetName.EndsWith("-pg" + pg?.ToString(CultureInfo.InvariantCulture) + "-windows-x64.zip", StringComparison.Ordinal))
                throw new InvalidDataException("Wrong central tag, PG or repository ID.");
        }
        else if (repo == PinnedReleaseSelector.CentralRepository || repoId == buildId)
        {
            throw new InvalidDataException("External row uses the central identity.");
        }
        var kinds = new HashSet<string>(StringComparer.Ordinal);
        var keys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var evidence in row.GetProperty("evidenceRefs").EnumerateArray())
        {
            CheckFields(evidence, "kind", "url", "sha256");
            var evidenceKind = ReadString(evidence, "kind", 20);
            if (evidenceKind is not ("license" or "upstream" or "original-get" or "provenance" or "sbom") ||
                !Uri.TryCreate(ReadString(evidence, "url", 2048), UriKind.Absolute, out var evidenceUri) ||
                evidenceUri.Scheme != "https" || !evidenceUri.IsDefaultPort || evidenceUri.UserInfo.Length > 0 ||
                !Hex64.IsMatch(ReadString(evidence, "sha256", 64)) || !keys.Add(evidenceKind + "\n" + evidenceUri.AbsoluteUri))
                throw new InvalidDataException("Invalid or duplicate licensing/provenance evidence.");
            kinds.Add(evidenceKind);
        }
        if (!kinds.Contains("license") || !(origin == "central" ?
            kinds.Contains("provenance") && kinds.Contains("sbom") :
            kinds.Contains("upstream") && kinds.Contains("original-get")))
            throw new InvalidDataException("Signed Catalog row lacks mandatory evidence.");
        var rawAliases = row.GetProperty("aliases");
        if (rawAliases.GetArrayLength() > 16)
            throw new InvalidDataException("Too many component aliases.");
        var aliases = rawAliases.EnumerateArray().Select(alias =>
        {
            CheckFields(alias, "name", "version");
            var aliasName = ReadString(alias, "name", 64);
            if (!NamePattern.IsMatch(aliasName) || Devices.Contains(aliasName))
                throw new InvalidDataException("Unsafe Catalog alias.");
            return new V1Alias(aliasName, ReadString(alias, "version", 128));
        }).ToArray();
        if (aliases.Select(a => a.Name).Distinct(StringComparer.Ordinal).Count() != aliases.Length)
            throw new InvalidDataException("Duplicate component alias.");
        return new V1Item(name, ReadString(row, "displayName", 256), ReadString(row, "summary", 1024),
            category, origin, (int?)pg, arch, kind, ReadString(row, "providerId", 64), aliases, version, (int)revision, tag, assetName, bytes, digest, url,
            ReadString(row, "license", 256), profile, repo, repoId, releaseId, assetId, compatibility);
    }

    internal static void CheckFields(JsonElement node, params string[] fields)
    {
        if (node.ValueKind != JsonValueKind.Object || node.EnumerateObject().Count() != fields.Length ||
            fields.Any(key => !node.TryGetProperty(key, out _)))
            throw new InvalidDataException("Unexpected schema fields.");
    }

    internal static string ReadString(JsonElement node, string name, int max)
    {
        var value = node.GetProperty(name).GetString();
        if (string.IsNullOrWhiteSpace(value) || value.Length > max || value.Any(char.IsControl))
            throw new InvalidDataException("Missing or invalid string: " + name);
        return value;
    }

    internal static long ReadLong(JsonElement node, string name) => node.GetProperty(name).GetInt64();
    internal static long? NullableLong(JsonElement node, string name) =>
        node.GetProperty(name).ValueKind == JsonValueKind.Null ? null : ReadLong(node, name);
}
