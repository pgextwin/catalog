using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using PgExtWin.Core;
using Sigstore;

namespace PgExtWin.Releases;

/// <summary>
/// REST-quota-independent, cryptographically verified unified Catalog feed (v4)
/// selector covering central, legacy, external, and standalone packages.
/// Validates the actual GitHub Actions Sigstore signed metadata against the
/// pinned workflow/repository/main identity before accepting ANY pins.
/// Original extension ZIP signatures are NOT verified by the feed signature.
/// </summary>
public static class SignedPublicCatalogFeed
{
    private const string ReleaseRoot = "https://github.com/pgextwin/catalog/releases/";
    private const string TagPrefix = "catalog-feed-";
    private const string SignerSan =
        "https://github.com/pgextwin/catalog/.github/workflows/cli-signed-catalog-feed.yml@refs/heads/main";
    private const int MaxBytes = 2 * 1024 * 1024;
    private static readonly Regex Sha40 = new(@"\A[0-9a-f]{40}\z", RegexOptions.CultureInvariant);
    private static readonly Regex Sha64 = new(@"\A[0-9a-f]{64}\z", RegexOptions.CultureInvariant);
    private static readonly Regex RepoPattern = new(@"\A[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\z", RegexOptions.CultureInvariant);
    public const string Schema = "pgextwin-signed-catalog-feed/v4";

    private static readonly HashSet<string> ValidOrigins = new(StringComparer.Ordinal)
    {
        "central", "legacy", "external", "standalone"
    };

    private static readonly HashSet<string> ValidVerificationStrengths = new(StringComparer.Ordinal)
    {
        "sigstore-attested", "detached-signature", "checksum-verified", "https-pin-only"
    };

    private static readonly HashSet<string> ValidVerificationMethods = new(StringComparer.Ordinal)
    {
        "pgextwin-central-ci", "pgextwin-legacy-ci",
        "upstream-sigstore", "upstream-pgp", "upstream-sha256", "intake-byte-hash-pin"
    };

    public sealed record Selection(string Commit, string SourceReleaseTag,
        IReadOnlyList<ReleasePins> Pins, IReadOnlyList<string> ApprovedMajors);

    public static async Task<Selection> AcquireAsync(string pgSelection,
        string? extension = null, string? version = null,
        HttpMessageHandler? handler = null, CancellationToken token = default,
        Action<string>? progress = null, string? sourceFilter = null,
        string? categoryFilter = null, bool allowEmpty = false,
        bool includeAliases = false)
    {
        if (pgSelection != "all" &&
            (!int.TryParse(pgSelection, out var requested) ||
             requested < PostgresqlFeedCohort.FirstSupportedMajor || requested > PostgresqlFeedCohort.HighestPermittedMajor ||
             requested.ToString(System.Globalization.CultureInfo.InvariantCulture) != pgSelection))
            throw new InvalidDataException("Unsupported signed Catalog PG selection");
        using var owned = handler is null ? new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None
        } : null;
        using var http = new HttpClient(handler ?? owned!, disposeHandler: false)
        { Timeout = TimeSpan.FromMinutes(3) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("pgextwin-signed-catalog-feed/0.4");

        var (feedBytes, bundleBytes, tag) = await FetchFeedAsync(http, token, progress);

        // Never use Catalog or Release-provided keys. Sigstore's TUF public-good
        // trust root is independent; OIDC issuer, SAN and repository/main are fixed here.
        using var feed = StrictJson.Parse(feedBytes);
        var root = feed.RootElement;
        var commit = root.GetProperty("catalogCommit").GetString() ?? "";
        if (root.GetProperty("schemaVersion").GetString() != Schema)
            throw new InvalidDataException("Unknown signed Catalog feed schema");
        if (!Sha40.IsMatch(commit) ||
            root.GetProperty("repository").GetString() != "pgextwin/catalog" ||
            root.GetProperty("verificationLevel").GetString() != "CATALOG_FEED_SIGNED_CLAIM_ONLY" ||
            root.GetProperty("extensionSignatureVerified").ValueKind != JsonValueKind.False ||
            root.GetProperty("publicationAuthorized").ValueKind != JsonValueKind.False ||
            root.GetProperty("installAuthorized").ValueKind != JsonValueKind.False ||
            tag != TagPrefix + commit)
            throw new InvalidDataException("Signed Catalog feed identity or trust boundary invalid");

        progress?.Invoke("FEED_SIGSTORE_VERIFY_START signer=pinned-workflow");
        VerificationResult proof;
        try
        {
            var bundle = SigstoreBundle.Deserialize(Encoding.UTF8.GetString(bundleBytes).Trim());
            var verifier = new SigstoreVerifier();
            proof = await verifier.VerifyAsync(feedBytes, bundle, new VerificationPolicy
            {
                RequireTransparencyLog = true,
                CertificateIdentity = new CertificateIdentity
                {
                    SubjectAlternativeName = SignerSan,
                    Issuer = "https://token.actions.githubusercontent.com",
                    Extensions = new CertificateExtensionPolicy
                    {
                        SourceRepositoryUri = "https://github.com/pgextwin/catalog",
                        SourceRepositoryRef = "refs/heads/main",
                        SourceRepositoryIdentifier = "1405939279",
                        RunnerEnvironment = "github-hosted"
                    }
                }
            }, token);
        }
        catch (Exception ex) when (ex is VerificationException or JsonException or
                                   FormatException or InvalidOperationException or
                                   HttpRequestException or IOException)
        {
            throw new InvalidDataException("Independent Catalog feed Sigstore verification failed", ex);
        }
        var ext = proof.SignerIdentity?.Extensions;
        var sourceDigest = ext?.SourceRepositoryDigest ?? "";
        if (proof.SignerIdentity?.SubjectAlternativeName != SignerSan ||
            (sourceDigest != commit && sourceDigest != "sha1:" + commit) ||
            proof.Statement?.PredicateType != "https://slsa.dev/provenance/v1" ||
            proof.VerifiedTimestamps.Count == 0)
            throw new InvalidDataException("Sigstore certificate source SHA, SLSA or time mismatches signed Catalog");

        // Bind the exact feed bytes to the DSSE statement subject digest.
        var feedSha256 = StrictJson.Sha256(feedBytes);
        var subject = proof.Statement?.Subject?.FirstOrDefault(s => s.Name == "catalog-latest.json");
        if (subject is null ||
            !subject.Digest.TryGetValue("sha256", out var subjectSha256) ||
            !string.Equals(subjectSha256, feedSha256, StringComparison.Ordinal))
            throw new InvalidDataException(
                "Catalog feed Sigstore verification failed: statement subject digest does not match the fetched feed bytes");

        progress?.Invoke($"FEED_SIGSTORE_VERIFIED catalog_commit={commit} trust=CATALOG_ONLY");
        var cohort = PostgresqlFeedCohort.Parse(root);
        var pins = SelectPins(root, cohort, pgSelection, extension, version,
            sourceFilter, categoryFilter, allowEmpty, includeAliases);
        progress?.Invoke($"CATALOG_PINS_SELECTED count={pins.Count} pg={pgSelection} extension_auth=INTEGRITY_ONLY");
        return new Selection(commit, tag, pins, cohort.Majors);
    }

    // Called only on the inventory authenticated by the pinned feed signer.
    internal static IReadOnlyList<ReleasePins> SelectPins(JsonElement root,
        PostgresqlFeedCohort cohort, string pgSelection, string? extension = null,
        string? version = null, string? sourceFilter = null,
        string? categoryFilter = null, bool allowEmpty = false,
        bool includeAliases = false)
    {
        if (pgSelection != "all" && !cohort.Majors.Contains(pgSelection, StringComparer.Ordinal))
            throw new InvalidDataException("Requested PG major is not in signer-approved Catalog cohort");
        if (version is not null && extension is null)
            throw new ArgumentException("An exact signed Catalog selection requires an item name");
        if (sourceFilter is not (null or "pgextwin" or "external" or "all"))
            throw new InvalidDataException("Unsupported source filter: " + sourceFilter);

        var commit = root.GetProperty("catalogCommit").GetString()!;
        var extensions = root.GetProperty("extensions").EnumerateArray().ToArray();
        VerifiedFleetRoster.Require(extensions.Select(e => e.GetProperty("extension").GetString() ?? ""));
        var pins = new List<ReleasePins>();
        var optionalLatest = false;

        foreach (var info in extensions)
        {
            var name = info.GetProperty("extension").GetString()!;
            var entryOrigin = RequireOrigin(info, "extension");
            var isPgExtWinEntry = entryOrigin is "central" or "legacy";
            var entryCategory = ParseOptionalString(info, "category", 64);
            var topRepoId = ParseOptionalPositiveInt64(info, "repositoryId", required: isPgExtWinEntry);
            var latest = info.GetProperty("latestReleaseTag").GetString();
            var tags = new HashSet<string>(StringComparer.Ordinal);
            var keys = new HashSet<(string Major, string Version, string Asset)>();

            var releases = info.GetProperty("releases");
            if (releases.ValueKind != JsonValueKind.Array || releases.GetArrayLength() == 0)
                throw new InvalidDataException("Signed Catalog extension has no releases");
            var externalReleaseCount = releases.EnumerateArray()
                .Count(r => RequireOrigin(r, "release") is "external" or "standalone");

            foreach (var release in releases.EnumerateArray())
            {
                var releaseOrigin = RequireOrigin(release, "release");
                var isPgExtWinRelease = releaseOrigin is "central" or "legacy";
                var tag = release.GetProperty("releaseTag").GetString() ?? "";
                var releaseId = ParseOptionalPositiveInt64(release, "releaseId", required: isPgExtWinRelease);
                var admission = release.GetProperty("admission").GetProperty("catalogCommit").GetString() ?? "";
                var isLatest = tag == latest;
                var packages = release.GetProperty("packages");
                var (releaseRepo, releaseRepoId) = ResolveReleaseSource(release, releaseOrigin, name, topRepoId);

                if (string.IsNullOrEmpty(tag) || tag.Length > 225 || !tags.Add(tag) ||
                    !Sha40.IsMatch(admission) || (isLatest && admission != commit) ||
                    packages.ValueKind != JsonValueKind.Array || packages.GetArrayLength() == 0)
                    throw new InvalidDataException("Invalid signed Catalog Release or admission");

                if (isPgExtWinRelease)
                {
                    if (!PinnedReleaseSelector.SafeReleaseTag(tag, releaseRepo, name))
                        throw new InvalidDataException("Invalid signed Catalog Release tag for " + releaseOrigin);
                }
                else
                {
                    if (tag.Contains("..", StringComparison.Ordinal) ||
                        tag.Any(ch => char.IsControl(ch) || char.IsWhiteSpace(ch)))
                        throw new InvalidDataException("Unsafe external Release tag");
                }

                var covered = new HashSet<string>(StringComparer.Ordinal);
                foreach (var row in packages.EnumerateArray())
                {
                    var pkgOrigin = RequireOrigin(row, "package");
                    var isPgExtWinPkg = pkgOrigin is "central" or "legacy";
                    var isStandalonePkg = pkgOrigin == "standalone";
                    if (isPgExtWinPkg != isPgExtWinRelease)
                        throw new InvalidDataException("Package origin conflicts with release origin");

                    string major;
                    var pgMajorEl = row.GetProperty("pgMajor");
                    if (isStandalonePkg)
                    {
                        if (pgMajorEl.ValueKind != JsonValueKind.Null)
                            throw new InvalidDataException("Standalone package pgMajor must be null");
                        major = "any";
                    }
                    else
                    {
                        if (pgMajorEl.ValueKind != JsonValueKind.String)
                            throw new InvalidDataException("Non-standalone package pgMajor must be a string");
                        major = pgMajorEl.GetString() ?? "";
                        if (!cohort.Majors.Contains(major, StringComparer.Ordinal) || !covered.Add(major))
                            throw new InvalidDataException("Invalid or duplicate signed Catalog PG major");
                    }

                    var packageVersion = row.GetProperty("version").GetString() ?? "";
                    var asset = row.GetProperty("asset").GetString() ?? "";
                    var downloadUrl = row.GetProperty("downloadUrl").GetString() ?? "";
                    var sha = row.GetProperty("sha256").GetString() ?? "";
                    var assetId = ParseOptionalPositiveInt64(row, "assetId", required: isPgExtWinPkg);
                    long? byteSize = ParseOptionalBytes(row, required: !isPgExtWinPkg);

                    var isZip = asset.EndsWith(".zip", StringComparison.OrdinalIgnoreCase);
                    var zipProfile = ParseZipProfile(row, required: isPgExtWinPkg || isZip);
                    var license = ParseLicense(row.GetProperty("license"));
                    var verification = ParseUpstreamVerification(row.GetProperty("upstreamVerification"));

                    if (string.IsNullOrWhiteSpace(packageVersion) || packageVersion.Length > 128 ||
                        !PinnedReleaseSelector.SafeAssetName(asset) ||
                        !Sha64.IsMatch(sha) ||
                        !keys.Add((major, packageVersion, asset)))
                        throw new InvalidDataException("Invalid or duplicate signed Catalog package");

                    var validatedUri = HttpsPinVerifier.ValidateUrl(downloadUrl, asset);

                    if (isPgExtWinPkg)
                    {
                        if (!asset.StartsWith(name + "-", StringComparison.Ordinal) ||
                            !asset.EndsWith("-pg" + major + "-windows-x64.zip", StringComparison.Ordinal))
                            throw new InvalidDataException("Invalid signed Catalog ZIP filename");
                        var expectedUrl = "https://github.com/" + releaseRepo +
                            "/releases/download/" + tag + "/" + asset;
                        if (!string.Equals(downloadUrl, expectedUrl, StringComparison.Ordinal))
                            throw new InvalidDataException("Signed Catalog downloadUrl does not match repository/tag/asset");
                    }
                    else
                    {
                        if (isZip)
                        {
                            var profile = HttpsPinVerifier.ResolveZipProfile(zipProfile, asset);
                            if (byteSize!.Value < 4 || byteSize.Value > profile.MaxCompressedOriginalBytes)
                                throw new InvalidDataException("External ZIP size exceeds zipProfile bound");
                        }
                        if (validatedUri.Host.Equals("github.com", StringComparison.OrdinalIgnoreCase) &&
                            releaseRepo.StartsWith("pgextwin/", StringComparison.OrdinalIgnoreCase))
                            throw new InvalidDataException("External package cannot claim pgextwin repository");
                    }

                    var explicitIsLatest = ParseOptionalBoolean(row, "isLatest");
                    var rowIsLatest = explicitIsLatest ??
                        (isLatest || (!isPgExtWinRelease && isPgExtWinEntry && admission == commit && externalReleaseCount == 1));
                    if (rowIsLatest && admission != commit)
                        throw new InvalidDataException("Invalid signed Catalog Release or admission");

                    if (rowIsLatest && cohort.Optional is not null && !isStandalonePkg && major == cohort.Optional)
                        optionalLatest = true;

                    var effectiveCategory = entryCategory ?? (isPgExtWinPkg ? "extensions" : null);
                    var matchesSource = sourceFilter switch
                    {
                        null or "all" => true,
                        "pgextwin" => isPgExtWinPkg,
                        "external" => !isPgExtWinPkg,
                        _ => false
                    };
                    var matchesCategory = categoryFilter is null ||
                        string.Equals(effectiveCategory, categoryFilter, StringComparison.OrdinalIgnoreCase);
                    var aliases = ParseAliases(row, name);
                    var matchesExtension = extension is null ||
                        name.Equals(extension, StringComparison.OrdinalIgnoreCase);
                    var matchesMajor = pgSelection == "all" || isStandalonePkg || major == pgSelection;
                    var matchesVersion = version is null
                        ? rowIsLatest
                        : string.Equals(version, packageVersion, StringComparison.Ordinal);

                    if (matchesSource && matchesCategory && matchesExtension && matchesMajor && matchesVersion)
                    {
                        var assetIds = assetId > 0
                            ? new Dictionary<string, long> { [asset] = assetId }
                            : new Dictionary<string, long>();
                        pins.Add(new ReleasePins(name, major, tag, asset, sha, releaseRepoId, releaseId,
                            assetIds, commit)
                        {
                            Repository = releaseRepo,
                            Origin = pkgOrigin,
                            Category = effectiveCategory,
                            Version = packageVersion,
                            DownloadUrl = downloadUrl,
                            Bytes = byteSize,
                            ZipProfile = zipProfile,
                            License = license,
                            UpstreamVerification = verification,
                            IsLatest = rowIsLatest
                        });
                    }
                    if (aliases.Count > 0 && matchesSource && matchesCategory && matchesMajor)
                    {
                        foreach (var (aliasName, aliasVersion) in aliases)
                        {
                            var aliasMatchesExt = extension is not null
                                ? aliasName.Equals(extension, StringComparison.OrdinalIgnoreCase)
                                : includeAliases;
                            var aliasMatchesVer = version is null
                                ? rowIsLatest
                                : string.Equals(version, aliasVersion, StringComparison.Ordinal);
                            if (aliasMatchesExt && aliasMatchesVer)
                            {
                                var assetIds = assetId > 0
                                    ? new Dictionary<string, long> { [asset] = assetId }
                                    : new Dictionary<string, long>();
                                pins.Add(new ReleasePins(aliasName, major, tag, asset, sha, releaseRepoId, releaseId,
                                    assetIds, commit)
                                {
                                    Repository = releaseRepo,
                                    Origin = pkgOrigin,
                                    Category = effectiveCategory,
                                    Version = aliasVersion,
                                    DownloadUrl = downloadUrl,
                                    Bytes = byteSize,
                                    ZipProfile = zipProfile,
                                    License = license,
                                    UpstreamVerification = verification,
                                    IsLatest = rowIsLatest
                                });
                            }
                        }
                    }
                }
            }
            if (latest is null || !tags.Contains(latest))
                throw new InvalidDataException("Signed Catalog latest tag is absent from inventory");
        }
        if (cohort.Optional is not null && !optionalLatest)
            throw new InvalidDataException("Signed Catalog optional major lacks a latest package");
        if (sourceFilter is null or "all")
        {
            var officialMajors = new HashSet<(string Extension, string Major)>(
                pins.Where(p => p.Origin is "external" or "standalone")
                    .Select(p => (p.Extension, p.PgMajor)));
            if (officialMajors.Count > 0)
            {
                pins.RemoveAll(p =>
                    p.Origin is "central" or "legacy" &&
                    officialMajors.Contains((p.Extension, p.PgMajor)));
            }
        }
        if (!allowEmpty && pins.Count == 0)
            throw new InvalidDataException("No signed Catalog download matches the item, PostgreSQL major and version selection");
        return pins;
    }

    private static string RequireOrigin(JsonElement obj, string level)
    {
        if (!obj.TryGetProperty("origin", out var el) || el.ValueKind != JsonValueKind.String)
            throw new InvalidDataException($"Missing {level} origin in signed Catalog feed v4");
        var origin = el.GetString() ?? "";
        if (!ValidOrigins.Contains(origin))
            throw new InvalidDataException($"Unsupported {level} origin in signed Catalog feed v4: {origin}");
        return origin;
    }

    private static IReadOnlyList<(string Extension, string Version)> ParseAliases(JsonElement row, string primaryName)
    {
        if (!row.TryGetProperty("aliases", out var el) || el.ValueKind == JsonValueKind.Null)
            return Array.Empty<(string, string)>();
        if (el.ValueKind != JsonValueKind.Array)
            throw new InvalidDataException("Invalid aliases in signed Catalog feed v4");
        var list = new List<(string, string)>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { primaryName };
        foreach (var item in el.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
                throw new InvalidDataException("Invalid alias entry in signed Catalog feed v4");
            var aliasExt = item.TryGetProperty("extension", out var extEl) && extEl.ValueKind == JsonValueKind.String
                ? extEl.GetString() ?? "" : "";
            var aliasVer = item.TryGetProperty("version", out var verEl) && verEl.ValueKind == JsonValueKind.String
                ? verEl.GetString() ?? "" : "";
            if (string.IsNullOrWhiteSpace(aliasExt) || aliasExt.Length > 64 ||
                string.IsNullOrWhiteSpace(aliasVer) || aliasVer.Length > 128 ||
                !seen.Add(aliasExt))
                throw new InvalidDataException("Invalid or duplicate alias in signed Catalog feed v4");
            list.Add((aliasExt, aliasVer));
        }
        return list;
    }

    private static bool? ParseOptionalBoolean(JsonElement obj, string property)
    {
        if (!obj.TryGetProperty(property, out var el) || el.ValueKind == JsonValueKind.Null)
            return null;
        if (el.ValueKind == JsonValueKind.True)
            return true;
        if (el.ValueKind == JsonValueKind.False)
            return false;
        throw new InvalidDataException($"Invalid {property} in signed Catalog feed v4");
    }

    private static string? ParseOptionalString(JsonElement obj, string property, int maxLength)
    {
        if (!obj.TryGetProperty(property, out var el) || el.ValueKind == JsonValueKind.Null)
            return null;
        if (el.ValueKind != JsonValueKind.String)
            throw new InvalidDataException($"Invalid {property} in signed Catalog feed v4");
        var value = el.GetString() ?? "";
        if (string.IsNullOrWhiteSpace(value) || value.Length > maxLength)
            throw new InvalidDataException($"Invalid {property} length in signed Catalog feed v4");
        return value;
    }

    private static long ParseOptionalPositiveInt64(JsonElement obj, string property, bool required)
    {
        if (!obj.TryGetProperty(property, out var el) || el.ValueKind == JsonValueKind.Null)
        {
            if (required)
                throw new InvalidDataException($"Missing required {property} in signed Catalog feed v4");
            return 0;
        }
        if (el.ValueKind != JsonValueKind.Number || !el.TryGetInt64(out var value) || value <= 0)
            throw new InvalidDataException($"Invalid {property} in signed Catalog feed v4");
        return value;
    }

    private static long? ParseOptionalBytes(JsonElement obj, bool required)
    {
        if (!obj.TryGetProperty("bytes", out var el) || el.ValueKind == JsonValueKind.Null)
        {
            if (required)
                throw new InvalidDataException("Missing required bytes in signed Catalog feed v4");
            return null;
        }
        if (el.ValueKind != JsonValueKind.Number || !el.TryGetInt64(out var value) ||
            value < 1 || value > HttpsPinVerifier.MaxStandaloneBytes)
            throw new InvalidDataException("Invalid package bytes in signed Catalog feed v4");
        return value;
    }

    private static string? ParseZipProfile(JsonElement obj, bool required)
    {
        if (!obj.TryGetProperty("zipProfile", out var el) || el.ValueKind == JsonValueKind.Null)
        {
            if (required)
                throw new InvalidDataException("Missing required zipProfile in signed Catalog feed v4");
            return null;
        }
        if (el.ValueKind != JsonValueKind.String)
            throw new InvalidDataException("Invalid zipProfile in signed Catalog feed v4");
        var profile = el.GetString() ?? "";
        if (!HttpsPinVerifier.IsValidZipProfile(profile))
            throw new InvalidDataException("Unsupported zipProfile in signed Catalog feed v4: " + profile);
        return profile;
    }

    private static ReleasePackageLicense ParseLicense(JsonElement license)
    {
        var name = license.GetProperty("name").GetString() ?? "";
        var evidenceUrls = license.GetProperty("evidenceUrls").EnumerateArray()
            .Select(url => url.GetString() ?? "").ToArray();
        if (string.IsNullOrWhiteSpace(name) || name.Length > 200 || evidenceUrls.Length == 0 ||
            evidenceUrls.Any(url => !Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
                                    uri.Scheme != Uri.UriSchemeHttps))
            throw new InvalidDataException("Invalid license metadata in signed Catalog feed v4");

        List<LicenseEvidenceItem>? evidence = null;
        if (license.TryGetProperty("evidence", out var evEl) && evEl.ValueKind != JsonValueKind.Null)
        {
            if (evEl.ValueKind != JsonValueKind.Array || evEl.GetArrayLength() == 0)
                throw new InvalidDataException("Invalid license.evidence in signed Catalog feed v4");
            evidence = new List<LicenseEvidenceItem>();
            foreach (var item in evEl.EnumerateArray())
            {
                var url = item.GetProperty("url").GetString() ?? "";
                var file = item.GetProperty("file").GetString() ?? "";
                var sha = item.GetProperty("sha256").GetString() ?? "";
                if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
                    string.IsNullOrWhiteSpace(file) || !Sha64.IsMatch(sha))
                    throw new InvalidDataException("Invalid license.evidence item in signed Catalog feed v4");
                evidence.Add(new LicenseEvidenceItem(url, file, sha));
            }
        }
        return new ReleasePackageLicense(name, evidenceUrls, evidence);
    }

    private static UpstreamVerification ParseUpstreamVerification(JsonElement el)
    {
        if (el.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("Missing upstreamVerification in signed Catalog feed v4");
        var strength = el.GetProperty("strength").GetString() ?? "";
        var method = el.GetProperty("method").GetString() ?? "";
        if (!ValidVerificationStrengths.Contains(strength) || !ValidVerificationMethods.Contains(method))
            throw new InvalidDataException("Invalid upstreamVerification strength or method");
        var verifiedAt = ParseOptionalString(el, "verifiedAt", 64);
        var notes = ParseOptionalString(el, "notes", 300);
        return new UpstreamVerification(strength, method, verifiedAt, notes);
    }

    private static (string Repository, long RepositoryId) ResolveReleaseSource(
        JsonElement release, string releaseOrigin, string extensionName, long topRepositoryId)
    {
        var hasRepo = release.TryGetProperty("repository", out var repoEl) && repoEl.ValueKind != JsonValueKind.Null;
        var hasRepoId = release.TryGetProperty("repositoryId", out var repoIdEl) && repoIdEl.ValueKind != JsonValueKind.Null;

        if (releaseOrigin == "central")
        {
            if (!hasRepo || !hasRepoId ||
                repoEl.ValueKind != JsonValueKind.String ||
                repoIdEl.ValueKind != JsonValueKind.Number ||
                !repoIdEl.TryGetInt64(out var rowRepoId) ||
                repoEl.GetString() != PinnedReleaseSelector.CentralRepository ||
                rowRepoId != PinnedReleaseSelector.CentralRepositoryId)
                throw new InvalidDataException("Central signed Catalog Release repository identity mismatch");
            return (PinnedReleaseSelector.CentralRepository, PinnedReleaseSelector.CentralRepositoryId);
        }

        if (releaseOrigin == "legacy")
        {
            var legacyRepo = "pgextwin/" + extensionName;
            if (!hasRepo || !hasRepoId ||
                repoEl.ValueKind != JsonValueKind.String ||
                repoIdEl.ValueKind != JsonValueKind.Number ||
                !repoIdEl.TryGetInt64(out var rowRepoId) ||
                repoEl.GetString() != legacyRepo ||
                rowRepoId <= 0 ||
                (topRepositoryId > 0 && topRepositoryId != PinnedReleaseSelector.CentralRepositoryId && rowRepoId != topRepositoryId))
                throw new InvalidDataException("Legacy signed Catalog Release repository identity mismatch");
            return (legacyRepo, rowRepoId);
        }

        // external or standalone: repository and repositoryId are optional.
        var repo = "";
        if (hasRepo)
        {
            if (repoEl.ValueKind != JsonValueKind.String)
                throw new InvalidDataException("Invalid external release repository");
            repo = repoEl.GetString() ?? "";
            if (!RepoPattern.IsMatch(repo) || repo.StartsWith("pgextwin/", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Unsupported external release repository: " + repo);
        }
        long repoId = 0;
        if (hasRepoId)
        {
            if (repoIdEl.ValueKind != JsonValueKind.Number || !repoIdEl.TryGetInt64(out repoId) || repoId <= 0)
                throw new InvalidDataException("Invalid external release repositoryId");
        }
        return (repo, repoId);
    }

    // The feed JSON is resolved exactly once through releases/latest. The exact
    // Release tag is taken from that redirect chain and the Sigstore bundle GET
    // is pinned to it, so a latest advance mid-fetch cannot mix two Releases.
    internal static async Task<(byte[] Feed, byte[] Bundle, string Tag)> FetchFeedAsync(
        HttpClient http, CancellationToken token = default, Action<string>? progress = null)
    {
        const string stem = "catalog-latest";
        progress?.Invoke($"FEED_FETCH_START asset={stem}.json");
        var (feedBytes, tag) = await GetReleaseAssetAsync(http, stem + ".json", null, token);
        progress?.Invoke($"FEED_FETCH_OK bytes={feedBytes.Length}");
        progress?.Invoke($"FEED_BUNDLE_FETCH_START asset={stem}.sigstore.json");
        var (bundleBytes, bundleTag) = await GetReleaseAssetAsync(
            http, stem + ".sigstore.json", tag, token);
        progress?.Invoke($"FEED_BUNDLE_FETCH_OK bytes={bundleBytes.Length}");
        if (tag != bundleTag)
            throw new InvalidDataException("Signed feed and Sigstore bundle originate from different Releases");
        return (feedBytes, bundleBytes, tag);
    }

    private static async Task<(byte[] Bytes, string Tag)> GetReleaseAssetAsync(
        HttpClient http, string asset, string? pinnedTag, CancellationToken token)
    {
        var path = (pinnedTag is null ? "latest/download/" : "download/" + pinnedTag + "/") + asset;
        var next = new Uri(ReleaseRoot + path);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var release = pinnedTag;
        for (var hop = 0; hop < 6; hop++)
        {
            if (next.Scheme != Uri.UriSchemeHttps || next.Port != 443 ||
                !string.IsNullOrEmpty(next.UserInfo) || !string.IsNullOrEmpty(next.Fragment) ||
                !seen.Add(next.AbsoluteUri))
                throw new InvalidDataException("Unsafe feed redirect");
            if (hop == 0)
            {
                if (next.Host != "github.com" || next.AbsolutePath != "/pgextwin/catalog/releases/" + path)
                    throw new InvalidDataException("Wrong Catalog feed public URI");
            }
            else if (next.Host == "github.com")
            {
                var match = Regex.Match(next.AbsolutePath,
                    @"\A/pgextwin/catalog/releases/download/(catalog-feed-[0-9a-f]{40})/" +
                    Regex.Escape(asset) + @"\z", RegexOptions.CultureInvariant);
                if (!match.Success)
                    throw new InvalidDataException("Feed asset escaped its exact Release tag");
                if (release is null)
                    release = match.Groups[1].Value;
                else if (release != match.Groups[1].Value)
                    throw new InvalidDataException("Feed asset escaped its exact Release tag");
            }
            else if (release is null || !HttpsPinVerifier.GitHubReleaseCdnHosts.Contains(next.Host))
                throw new InvalidDataException("Unapproved Catalog feed CDN");

            using var req = new HttpRequestMessage(HttpMethod.Get, next);
            using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, token);
            if (resp.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.MovedPermanently
                or HttpStatusCode.RedirectMethod or HttpStatusCode.TemporaryRedirect
                or HttpStatusCode.PermanentRedirect)
            {
                var location = resp.Headers.Location;
                if (location is null || !location.IsAbsoluteUri)
                    throw new InvalidDataException("Relative or missing feed redirect");
                next = location;
                continue;
            }
            if (resp.StatusCode != HttpStatusCode.OK)
                throw new HttpRequestException("Catalog signed feed HTTP " + (int)resp.StatusCode);
            if (release is null || next.Host == "github.com" ||
                resp.Content.Headers.ContentType?.MediaType == "text/html")
                throw new InvalidDataException("Catalog feed not returned from approved CDN");
            return (await ReadBoundedAsync(resp.Content, token), release);
        }
        throw new InvalidDataException("Too many signed feed redirects");
    }

    private static async Task<byte[]> ReadBoundedAsync(
        HttpContent content, CancellationToken token)
    {
        if (content.Headers.ContentLength is long len && (len <= 0 || len > MaxBytes))
            throw new InvalidDataException("Signed Catalog payload exceeds 2MiB cap");
        await using var stream = await content.ReadAsStreamAsync(token);
        using var mem = new MemoryStream();
        var buffer = new byte[81920];
        while (true)
        {
            int count = await stream.ReadAsync(buffer, token);
            if (count == 0) break;
            if (mem.Length + count > MaxBytes)
                throw new InvalidDataException("Signed Catalog payload exceeds 2MiB cap");
            mem.Write(buffer, 0, count);
        }
        if (mem.Length == 0) throw new InvalidDataException("Empty signed Catalog payload");
        return mem.ToArray();
    }
}
