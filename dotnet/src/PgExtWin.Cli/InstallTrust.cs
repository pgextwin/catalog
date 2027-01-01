using System.Globalization;
using System.Net;
using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;
using PgExtWin.Core;
using PgExtWin.Releases;
using Sigstore;

namespace PgExtWin.Cli;

// Install trust is anchored in two independently pinned identities:
//  * the catalog grant workflow (pgextwin/catalog, refs/heads/main) signs a
//    single manifest binding each approved slot, its placement files and its
//    provenance class to the exact signed feed commit/digest;
//  * central assets need legacy SLSA provenance from the frozen
//    legacy build identity (old build repository, central-extension-attested
//    workflow on refs/heads/main), current SLSA provenance from the current
//    build repository tag workflow, or the frozen observed-production
//    evidence exception. External assets require an original-get pin. Neither bundle can introduce a trust
//    root, workflow, repository or policy.
internal static class InstallTrust
{
    private const string GrantSchema = "pgextwin.install-grant/v2";
    private const string EnvelopeSchema = "pgextwin.install-grant-envelope/v2";
    private const string GrantFile = "INSTALL-GRANT.json";
    private const string GrantProof = "INSTALL-GRANT.sigstore.json";
    private const string ArtifactProof = "ARTIFACT-PROVENANCE.sigstore.json";
    private const string GrantEndpoint = "https://pgextwin.github.io/catalog/grant/v2/current.json";
    private const string Issuer = "https://token.actions.githubusercontent.com";
    private const string Slsa = "https://slsa.dev/provenance/v1";
    // Frozen legacy allowlist (owner decision 2026-12-28): the pre-cutover
    // build repository identity that produced the existing 250 slots. It is
    // accepted only when the signed catalog grant binds the exact asset.
    private const long LegacyBuildRepositoryId = 1405931353;
    private const string LegacyBuildWorkflow = "central-extension-attested.yml";
    // The legacy attestation was minted by a reusable workflow: the SAN is
    // central-extension-attested.yml@<commit>. That exact workflow path in
    // the frozen legacy repository, plus repository ID/ref/URI below, is the
    // pinned identity.
    // Frozen observed-production evidence for the 46 slots without individual
    // attestation (owner decision 2026-12-28).
    private const string ObservedEvidenceSha256 =
        "b5edd8f553102e0f0bfa7171067e2d0ac356129a6a3bb24204068e0f6c2ce4dc";
    private const int MaxGrant = 4 * 1024 * 1024;
    private const int MaxEnvelope = 8 * 1024 * 1024;
    private static readonly Regex GitCommit = new(@"\A[0-9a-f]{40}\z");
    private static readonly Regex Workflow = new(@"\A[A-Za-z0-9][A-Za-z0-9._-]{0,79}\.ya?ml\z");

    internal sealed record Policy(string CatalogApprovalWorkflow, string BuildWorkflow, long SequenceFloor)
    {
        public static Policy FromTrustedAssembly()
        {
            var m = Assembly.GetExecutingAssembly().GetCustomAttributes<AssemblyMetadataAttribute>()
                .Where(x => x.Key is "InstallApprovalWorkflow" or "InstallBuildWorkflow" or "InstallSequenceFloor")
                .ToDictionary(x => x.Key, x => x.Value);
            var catalog = m.GetValueOrDefault("InstallApprovalWorkflow");
            var build = m.GetValueOrDefault("InstallBuildWorkflow");
            if (catalog is null || build is null || !Workflow.IsMatch(catalog) || !Workflow.IsMatch(build) ||
                !long.TryParse(m.GetValueOrDefault("InstallSequenceFloor"), NumberStyles.None,
                    CultureInfo.InvariantCulture, out var min) || min < 1)
                throw new V1Error(5, "install_trust_not_configured",
                    "No independently pinned install approval/build policy is enrolled. Bundle files cannot grant trust.");
            return new(catalog, build, min);
        }
    }

    // Online: proofDirectory may be null; the grant envelope and the artifact
    // provenance bundle are fetched from their fixed/pinned URLs and verified
    // offline against the embedded trust root. Offline: proofDirectory must
    // contain INSTALL-GRANT.json, INSTALL-GRANT.sigstore.json and, for
    // provenance-backed slots, ARTIFACT-PROVENANCE.sigstore.json.
    public static async Task<GrantEntry> SelectAsync(string? proofDirectory, V1Catalog catalog,
        V1Item asset, string? origin, DateTimeOffset trustedNow, CancellationToken token)
    {
        var policy = Policy.FromTrustedAssembly();
        var ids = V1Feed.ConfiguredIds();
        byte[] grantBytes, grantProof;
        if (proofDirectory is not null)
        {
            if (!Path.IsPathFullyQualified(proofDirectory))
                throw new InvalidDataException("Absolute local proof directory required.");
            grantBytes = await InstallCandidate.ReadFileBounded(
                Path.Combine(proofDirectory, GrantFile), MaxGrant, token);
            grantProof = await InstallCandidate.ReadFileBounded(
                Path.Combine(proofDirectory, GrantProof), V1Feed.MaxEnvelope, token);
        }
        else
        {
            var envelope = await FetchBoundedAsync(GrantEndpoint, MaxEnvelope, token);
            (grantBytes, grantProof) = UnpackEnvelope(envelope);
        }

        var verifier = V1Feed.CreateOfflineVerifier(); // local independently embedded root; never network fallback
        var grantCommit = await VerifySubject(verifier, "install-grant-v2.json", grantBytes, grantProof,
            "pgextwin/catalog", ids.Catalog, policy.CatalogApprovalWorkflow, "refs/heads/main", token);
        using var d = StrictJson.Parse(grantBytes);
        var entry = ParseGrant(d.RootElement, catalog, asset, policy.SequenceFloor, trustedNow,
            out var catalogCommit, ids.Build, origin);
        if (grantCommit != catalogCommit)
            throw new InvalidDataException("Signed grant source commit mismatch.");

        return entry;
    }

    internal static async Task<InstallGrant> VerifyAssetAsync(string? proofDirectory, GrantEntry entry,
        byte[] assetBytes, CancellationToken token)
    {
        var asset = entry.Asset;
        if (assetBytes.LongLength != asset.Bytes || StrictJson.Sha256(assetBytes) != asset.Sha256)
            throw new InvalidDataException("Asset differs from signed install pin.");
        var policy = Policy.FromTrustedAssembly();
        var ids = V1Feed.ConfiguredIds();
        var verifier = V1Feed.CreateOfflineVerifier();
        switch (entry.ProvenanceKind)
        {
            case "external-original-pin":
            case "observed-production":
                // ParseGrant already checked the signed pin or frozen evidence digest.
                break;
            case "legacy-slsa":
            {
                var proof = await LoadArtifactProof(proofDirectory, entry, token);
                await VerifySubject(verifier, asset.AssetName, assetBytes, proof,
                    "pgextwin/build", LegacyBuildRepositoryId, LegacyBuildWorkflow,
                    "refs/heads/main", token, legacyReusableWorkflow: true);
                break;
            }
            case "current-slsa":
            {
                var proof = await LoadArtifactProof(proofDirectory, entry, token);
                await VerifySubject(verifier, asset.AssetName, assetBytes, proof,
                    "pgextwin/build", ids.Build, policy.BuildWorkflow,
                    "refs/tags/" + asset.ReleaseTag, token);
                break;
            }
            default:
                throw new InvalidDataException("Unknown install provenance class.");
        }
        return entry.Grant;
    }

    private static async Task<byte[]> LoadArtifactProof(string? proofDirectory, GrantEntry entry,
        CancellationToken token)
    {
        byte[] proof;
        if (proofDirectory is not null)
        {
            proof = await InstallCandidate.ReadFileBounded(
                Path.Combine(proofDirectory, ArtifactProof), V1Feed.MaxEnvelope, token);
        }
        else
        {
            if (entry.ProofUrl is null)
                throw new InvalidDataException("Grant entry has no pinned provenance URL.");
            proof = await FetchBoundedAsync(entry.ProofUrl, V1Feed.MaxEnvelope, token);
        }
        if (entry.ProofSha256 is null || StrictJson.Sha256(proof) != entry.ProofSha256)
            throw new InvalidDataException("Artifact provenance bundle differs from the signed grant pin.");
        return proof;
    }

    internal sealed record GrantEntry(V1Item Asset, InstallGrant Grant, string ProvenanceKind,
        string? ProofUrl, string? ProofSha256);

    internal static GrantEntry ParseGrant(JsonElement x, V1Catalog catalog, V1Item asset,
        long minimum, DateTimeOffset now, out string catalogCommit, long buildId, string? origin = null)
    {
        V1Feed.CheckFields(x, "schemaVersion", "catalogCommit", "catalogDigest", "sequence",
            "notBefore", "notAfter", "observedEvidenceSha256", "entries");
        string S(JsonElement n, string name, int max = 160) => V1Feed.ReadString(n, name, max);
        DateTimeOffset T(string name)
        {
            var s = S(x, name, 20);
            if (!DateTimeOffset.TryParseExact(s, "yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var v))
                throw new InvalidDataException("Invalid UTC activation time.");
            return v;
        }
        catalogCommit = S(x, "catalogCommit", 40);
        var sequence = V1Feed.ReadLong(x, "sequence");
        var from = T("notBefore");
        var until = T("notAfter");
        if (S(x, "schemaVersion", 64) != GrantSchema ||
            S(x, "catalogDigest", 64) != catalog.Sha256 ||
            catalogCommit != catalog.Commit || !GitCommit.IsMatch(catalogCommit) ||
            S(x, "observedEvidenceSha256", 64) != ObservedEvidenceSha256 ||
            sequence < minimum || minimum < 1 || from > now || until <= now ||
            until - from > TimeSpan.FromDays(30))
            throw new InvalidDataException("Install grant does not bind the exact signed feed, or is stale.");
        var entries = x.GetProperty("entries");
        if (entries.ValueKind != JsonValueKind.Array || entries.GetArrayLength() is < 1 or > 1024)
            throw new InvalidDataException("Invalid signed install grant roster size.");
        GrantEntry? match = null;
        var seen = new HashSet<(string, string, long, string)>();
        var wanted = origin ?? asset.Origin;
        foreach (var e in entries.EnumerateArray())
        {
            V1Feed.CheckFields(e, "name", "version", "packagingRevision", "pgMajor", "architecture",
                "assetName", "assetSha256", "bytes", "repositoryId", "releaseId", "assetId",
                "releaseTag", "provenance", "files", "origin", "providerId", "downloadUrl", "zipProfile");
            var name = S(e, "name", 64);
            var route = S(e, "origin", 16);
            var pg = V1Feed.ReadLong(e, "pgMajor");
            var arch = S(e, "architecture", 8);
            if (!seen.Add((name, route, pg, arch)))
                throw new InvalidDataException("Duplicate signed install grant entry.");
            var provider = S(e, "providerId", 64);
            var url = S(e, "downloadUrl", 1024);
            var profile = S(e, "zipProfile", 16);
            var file = S(e, "assetName", 164);
            var hash = S(e, "assetSha256", 64);
            var tag = S(e, "releaseTag", 257);
            var size = V1Feed.ReadLong(e, "bytes");
            var repo = V1Feed.NullableLong(e, "repositoryId");
            var release = V1Feed.NullableLong(e, "releaseId");
            var id = V1Feed.NullableLong(e, "assetId");
            var version = S(e, "version", 128);
            var revision = V1Feed.ReadLong(e, "packagingRevision");
            if (pg is < 15 or > 32 || arch != "x64" || revision is < 1 or > int.MaxValue ||
                !V1Feed.Hex64.IsMatch(hash) || !HttpsPinVerifier.IsValidZipProfile(profile) ||
                size < 4 || size > HttpsPinVerifier.ResolveZipProfile(profile, file).MaxCompressedOriginalBytes)
                throw new InvalidDataException("Invalid grant ZIP pin.");
            if (route == "central")
            {
                if (provider != "pgextwin-build" || repo is null or <= 0 || release is null or <= 0 ||
                    id is null or <= 0 || repo != buildId ||
                    !PinnedReleaseSelector.SafeCentralReleaseTag(tag, name) ||
                    !tag.EndsWith("-windows." + revision.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal) ||
                    !PinnedReleaseSelector.SafeAssetName(file) || !file.StartsWith(name + "-", StringComparison.Ordinal) ||
                    !file.EndsWith($"-pg{pg}-windows-x64.zip", StringComparison.Ordinal) ||
                    url != $"https://github.com/pgextwin/build/releases/download/{tag}/{file}")
                    throw new InvalidDataException("Invalid central grant identity.");
            }
            else if (route != "external" || name != "pg_show_plans" || provider != "cybertec" ||
                     repo != null || release != null || id != null)
                throw new InvalidDataException("Invalid external grant identity.");
            var provenance = e.GetProperty("provenance");
            var kind = S(provenance, "kind", 32);
            string? proofUrl = null, proofSha = null;
            if (route == "external")
            {
                V1Feed.CheckFields(provenance, "kind", "originalGetUrl", "originalGetSha256");
                if (kind != "external-original-pin" || S(provenance, "originalGetUrl", 1024) != url ||
                    S(provenance, "originalGetSha256", 64) != hash)
                    throw new InvalidDataException("Invalid external original-get pin.");
            }
            else if (kind == "observed-production")
            {
                V1Feed.CheckFields(provenance, "kind");
            }
            else if (kind is "legacy-slsa" or "current-slsa")
            {
                V1Feed.CheckFields(provenance, "kind", "proofUrl", "proofSha256");
                proofUrl = S(provenance, "proofUrl", 1024);
                proofSha = S(provenance, "proofSha256", 64);
                var expected = url[..^".zip".Length] + ".slsa.sigstore.json";
                if (proofUrl != expected || !V1Feed.Hex64.IsMatch(proofSha))
                    throw new InvalidDataException("Install grant provenance pin is not the exact published bundle.");
            }
            else
            {
                throw new InvalidDataException("Unknown install provenance class.");
            }
            var files = e.GetProperty("files");
            if (files.ValueKind != JsonValueKind.Array || files.GetArrayLength() is < 1 or > 768)
                throw new InvalidDataException("Invalid signed installation manifest size.");
            var map = new Dictionary<string, string>(StringComparer.Ordinal);
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var f in files.EnumerateArray())
            {
                V1Feed.CheckFields(f, "path", "sha256");
                var p = S(f, "path", 220);
                var h = S(f, "sha256", 64);
                if (!InstallCandidate.InstallPath(p) || !V1Feed.Hex64.IsMatch(h) || !names.Add(p))
                    throw new InvalidDataException("Invalid/duplicate signed installation member.");
                map.Add(p, h);
            }
            if (name != asset.Name || pg != asset.PgMajor || arch != asset.Architecture || route != wanted)
                continue;
            if (version != asset.Version || revision != asset.PackagingRevision)
                throw new InvalidDataException("Install grant version mismatch.");
            var selected = asset;
            if (route != asset.Origin)
            {
                if (route != "central" || asset.Origin != "external" ||
                    kind is not ("legacy-slsa" or "current-slsa"))
                    throw new InvalidDataException("Unsupported install override.");
                selected = asset with { Origin = route, ProviderId = provider, Repository = "pgextwin/build",
                    RepositoryId = repo, ReleaseId = release, AssetId = id, ReleaseTag = tag,
                    DownloadUrl = url, ZipProfile = profile, AssetName = file, Bytes = size, Sha256 = hash };
            }
            else if (provider != asset.ProviderId || file != asset.AssetName || hash != asset.Sha256 ||
                     size != asset.Bytes || repo != asset.RepositoryId || release != asset.ReleaseId ||
                     id != asset.AssetId || tag != asset.ReleaseTag || url != asset.DownloadUrl || profile != asset.ZipProfile)
                throw new InvalidDataException("Install grant entry does not bind the exact asset.");
            match = new GrantEntry(selected,
                new InstallGrant(asset.Name, asset.Version, asset.PackagingRevision, hash, sequence, map),
                kind, proofUrl, proofSha);
        }
        return match ?? throw new InvalidDataException("Signed install grant has no entry for the exact asset.");
    }

    internal static (byte[] Grant, byte[] Proof) UnpackEnvelope(byte[] envelope)
    {
        if (envelope.Length == 0 || envelope.Length > MaxEnvelope)
            throw new InvalidDataException("Invalid signed grant envelope size.");
        using var wrapper = StrictJson.Parse(envelope);
        var root = wrapper.RootElement;
        V1Feed.CheckFields(root, "schemaVersion", "grantBytesBase64", "bundle");
        if (V1Feed.ReadString(root, "schemaVersion", 64) != EnvelopeSchema)
            throw new InvalidDataException("Unsupported signed grant envelope schema.");
        var encoded = V1Feed.ReadString(root, "grantBytesBase64", 6 * 1024 * 1024);
        var grant = Convert.FromBase64String(encoded);
        if (grant.Length == 0 || grant.Length > MaxGrant || Convert.ToBase64String(grant) != encoded)
            throw new InvalidDataException("Invalid grant payload serialization.");
        var proof = System.Text.Encoding.UTF8.GetBytes(root.GetProperty("bundle").GetRawText());
        if (proof.Length == 0 || proof.Length > V1Feed.MaxEnvelope)
            throw new InvalidDataException("Invalid grant proof size.");
        return (grant, proof);
    }

    private static async Task<byte[]> FetchBoundedAsync(string url, int maximum, CancellationToken token)
    {
        using var http = new HttpClient(new SocketsHttpHandler
        {
            AllowAutoRedirect = true, UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None
        }) { Timeout = TimeSpan.FromMinutes(2) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("pgextwin/1.1.0");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromMinutes(2));
        using var response = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength > maximum)
            throw new InvalidDataException("Install proof exceeds size limit.");
        await using var stream = await response.Content.ReadAsStreamAsync(timeout.Token);
        return await V1Feed.ReadBoundedAsync(stream, maximum, timeout.Token);
    }

    private static async Task<string> VerifySubject(SigstoreVerifier verifier, string name, byte[] subject,
        byte[] bytes, string repo, long repoId, string workflow, string reference, CancellationToken token,
        bool legacyReusableWorkflow = false)
    {
        var san = "https://github.com/" + repo + "/.github/workflows/" + workflow + "@" + reference;
        var sanPattern = legacyReusableWorkflow
            ? new Regex(@"\Ahttps://github\.com/" + Regex.Escape(repo) +
                        @"/\.github/workflows/" + Regex.Escape(workflow) + @"@[0-9a-f]{40}\z")
            : null;
        try
        {
            // The existing library checks Sigstore bundle signature, transparency log and root.
            // No verifier that consults an input bundle for the trust root is constructed here.
            using var proofJson = StrictJson.Parse(bytes);
            var result = await verifier.VerifyAsync(subject, SigstoreBundle.Deserialize(proofJson.RootElement.GetRawText()),
                new VerificationPolicy
                {
                    RequireTransparencyLog = true,
                    CertificateIdentity = new CertificateIdentity
                    {
                        SubjectAlternativeName = sanPattern is null ? san : null,
                        SubjectAlternativeNamePattern = sanPattern?.ToString(),
                        Issuer = Issuer,
                        Extensions = new CertificateExtensionPolicy
                        {
                            SourceRepositoryUri = "https://github.com/" + repo,
                            SourceRepositoryRef = reference,
                            SourceRepositoryIdentifier = repoId.ToString(CultureInfo.InvariantCulture),
                            RunnerEnvironment = "github-hosted"
                        }
                    }
                }, token);
            var raw = result.SignerIdentity?.Extensions?.SourceRepositoryDigest;
            var digest = raw is not null && raw.StartsWith("sha1:", StringComparison.Ordinal) ? raw[5..] : raw;
            var subjects = result.Statement?.Subject?.ToArray();
            var actualSan = result.SignerIdentity?.SubjectAlternativeName;
            if (digest is null || !GitCommit.IsMatch(digest) ||
                (sanPattern is null ? actualSan != san
                    : actualSan is null || !sanPattern.IsMatch(actualSan)) ||
                result.VerifiedTimestamps.Count == 0 ||
                result.Statement?.PredicateType != Slsa || subjects is not { Length: 1 } || subjects[0].Name != name ||
                !subjects[0].Digest.TryGetValue("sha256", out var sha) || sha != StrictJson.Sha256(subject))
                throw new InvalidDataException("Attestation does not bind the exact trusted subject.");
            return digest;
        }
        catch (Exception e) when (e is VerificationException or FormatException or JsonException or ArgumentException)
        {
            throw new InvalidDataException(
                "The Sigstore proof for " + name + " cannot verify against the pinned identity: " + e.Message, e);
        }
    }
}
