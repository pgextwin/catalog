using System.Text;
using System.Text.Json;
using PgExtWin.Core;
using PgExtWin.Catalog;

var cases = 0;
void Check(bool condition, string name)
{
    Interlocked.Increment(ref cases);
    if (!condition) throw new Exception("FAILED: " + name);
}
void Denies(Action action, string name)
{
    var rejected = false;
    try { action(); }
    catch (Exception e) when (e is InvalidDataException or JsonException or InvalidOperationException or KeyNotFoundException or ArgumentException)
    { rejected = true; }
    Check(rejected, name);
}

if (args is ["--signed-feed"])
{
    await SignedPublicCatalogFeedTests.RunAsync(Check);
    await PinnedBrowserDownloadTests.RunAsync(Check);
    await BatchDownloadTests.RunAsync(Check);
    Console.WriteLine($"PASS: {cases} signed feed and original ZIP contract checks.");
    return;
}

// The golden vector is Python P0's canonical(json) output, calculated with
// json.dumps(ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n'.
const string source = "{\"b\":2,\"a\":{\"z\":false,\"x\":\"日本語\"},\"arr\":[1,{\"b\":null,\"a\":true}]}";
const string golden = "{\"a\":{\"x\":\"日本語\",\"z\":false},\"arr\":[1,{\"a\":true,\"b\":null}],\"b\":2}\n";
using (var doc = StrictJson.Parse(Encoding.UTF8.GetBytes(source)))
{
    var canonical = StrictJson.CanonicalBytes(doc.RootElement);
    Check(Encoding.UTF8.GetString(canonical) == golden, "P0 golden canonical bytes including UTF-8/LF");
    Check(StrictJson.Sha256(canonical) == "f549d3d13ff8cd753fac9e53cc966d7d9e15d6496846dac28cad750ccda90fb3", "P0 golden SHA256");
}
Denies(() => { using var d = StrictJson.Parse("{\"a\":1,\"a\":2}"u8); }, "duplicate JSON root key");
Denies(() => { using var d = StrictJson.Parse("{\"x\":{\"a\":1,\"a\":2}}"u8); }, "duplicate nested key");
Denies(() => { using var d = StrictJson.Parse("{\"a\":NaN}"u8); }, "NaN rejected");
Denies(() => { using var d = StrictJson.Parse("{\"a\":1,}"u8); }, "trailing comma rejected");
Denies(() => { using var d = StrictJson.Parse("{\"a\":1.5}"u8); StrictJson.CanonicalBytes(d.RootElement); }, "non-integer canonicalization fail-closed");

const string unsignedEnvelope = "{\"schemaVersion\":\"pgextwin-distribution-manifest/v1\",\"trust\":{\"offlineTrustRoot\":\"EXTERNAL_REQUIRED\",\"outerArchiveSigned\":false},\"publicationAuthorized\":false,\"generatorVersion\":\"pgextwin-manifest-p0/1\",\"packages\":[],\"coverage\":[]}";
using (var doc = StrictJson.Parse(Encoding.UTF8.GetBytes(unsignedEnvelope)))
{
    var snapshotId = StrictJson.Sha256(StrictJson.CanonicalBytes(doc.RootElement));
    Check(snapshotId == "3f92e48464dfab030beead6ceaba94da124fb563458cd05c00e83f89b438eddb", "P0 manifest snapshot hash golden");
    var json = unsignedEnvelope.TrimEnd('}') + ",\"snapshotId\":\"" + snapshotId + "\"}";
    ManifestV1.CheckStructuralEnvelope(Encoding.UTF8.GetBytes(json));
    Check(true, "P0 nonpublishing envelope accepted structurally");
    Denies(() => ManifestV1.CheckStructuralEnvelope(Encoding.UTF8.GetBytes(json.Replace(snapshotId, new string('0',64)))), "P0 snapshot tampering");
    Denies(() => ManifestV1.CheckStructuralEnvelope(Encoding.UTF8.GetBytes(json.Replace("\"publicationAuthorized\":false", "\"publicationAuthorized\":true"))), "publicationAuthorization tampering");
    Denies(() => ManifestV1.CheckStructuralEnvelope(Encoding.UTF8.GetBytes(json.Replace("EXTERNAL_REQUIRED", "BUNDLED"))), "bundled root not authenticated");
}

// All test Catalog bytes are synthetic. Neither a signed manifest nor published Release is claimed.
var path = Path.Combine(Path.GetTempPath(), "pgextwin-pr1-tests-" + Guid.NewGuid().ToString("N"));
try
{
    Directory.CreateDirectory(Path.Combine(path, "extensions"));
    var index = "{\"schemaVersion\":2,\"extensions\":[\"pg_cron\",\"pg_hint_plan\"]}";
    File.WriteAllText(Path.Combine(path,"index.json"),index);
    string Make(string name, bool perMajor) => """
        {"schemaVersion":2,"name":"NAME","displayName":"NAME","description":"Synthetic test extension","repository":"pgextwin/NAME","architecture":"x64","latest":{"releaseTag":"v1.0-windows.1"},"upstream":UPSTREAM,"postgresql":{"14":{"available":true,"asset":"foo14.zip"},"18":{"available":true,"asset":"foo18.zip"}},"runtime":{"requirements":{"preload":"optional"}}}
        """.Replace("NAME",name).Replace("UPSTREAM",perMajor ? "{\"perPostgresql\":{\"14\":{\"version\":\"1.14\"},\"18\":{\"version\":\"1.18\"}}}" : "{\"version\":\"1.0\"}");
    File.WriteAllText(Path.Combine(path,"extensions","pg_cron.json"),Make("pg_cron",false));
    File.WriteAllText(Path.Combine(path,"extensions","pg_hint_plan.json"),Make("pg_hint_plan",true));
    var records = CatalogReader.LoadLocal(path);
    Check(records.Count == 2, "dynamic Catalog index fixture");
    Check(records.Single(r => r.Name == "pg_hint_plan").Versions.Single(v => v.Major == "18").Version == "1.18", "per-PG upstream version");
    Check(records.Single(r => r.Name == "pg_cron").Preload == "optional", "preload reported without applying");
    File.WriteAllText(Path.Combine(path,"index.json"),"{\"schemaVersion\":2,\"extensions\":[\"pg_cron\",\"pg_cron\"]}");
    Denies(() => CatalogReader.LoadLocal(path), "duplicated extension index denied");
    File.WriteAllText(Path.Combine(path,"index.json"),index);
    File.WriteAllText(Path.Combine(path,"extensions","pg_cron.json"),Make("pg_cron",false).Replace("\"architecture\":\"x64\"","\"architecture\":\"arm64\""));
    Denies(() => CatalogReader.LoadLocal(path), "wrong architecture denied");
    File.WriteAllText(Path.Combine(path,"extensions","pg_cron.json"),Make("pg_cron",false));
    File.WriteAllText(Path.Combine(path,"extensions","extra.json"),Make("extra",false));
    Denies(() => CatalogReader.LoadLocal(path), "unindexed record denied");
}
finally { Directory.Delete(path, recursive:true); }

// Check new-format identities+ledger layout alongside legacy v2 snapshot support.
var v3Path = Path.Combine(Path.GetTempPath(), "pgextwin-c3-v3-tests-" + Guid.NewGuid().ToString("N"));
try
{
    Directory.CreateDirectory(Path.Combine(v3Path, "identities"));
    Directory.CreateDirectory(Path.Combine(v3Path, "packages"));
    string MakeCandidateIndex(string[] extensions, object[] identities) =>
        JsonSerializer.Serialize(new
        {
            schemaVersion = 3,
            identitiesDir = "identities",
            packagesDir = "packages",
            extensions,
            identities
        });
    object[] DefaultIdentities() =>
    [
        new { name = "pg_cron", path = "identities/pg_cron.json", intakeClass = "distributed", ledgerPath = "packages/pg_cron.json" },
        new { name = "pg_hint_plan", path = "identities/pg_hint_plan.json", intakeClass = "distributed", ledgerPath = "packages/pg_hint_plan.json" },
        new { name = "postgis", path = "identities/postgis.json", intakeClass = "research-only" }
    ];
    string MakeLedger(string name, bool perMajor, bool includeDefaults = false, string architecture = "x64",
        bool mismatchSharedVersion = false, bool overlapUnavailable = false, long latestReleaseId = 202)
    {
        var upstream = perMajor
            ? (object)new { repository = "example/" + name, versionScheme = "perPostgresql" }
            : new { repository = "example/" + name };
        var packages = new object[]
        {
            new
            {
                pgMajor = "15",
                version = perMajor ? "1.15" : "1.0",
                asset = name + "-15.zip",
                assetId = 15L,
                sha256 = new string('a', 64),
                license = new { name = "PostgreSQL", evidenceUrls = new[] { "https://github.com/pgextwin/" + name + "/blob/main/LICENSE" } }
            },
            new
            {
                pgMajor = "18",
                version = perMajor ? "1.18" : (mismatchSharedVersion ? "1.1" : "1.0"),
                asset = name + "-18.zip",
                assetId = 18L,
                sha256 = new string('b', 64),
                license = new { name = "PostgreSQL", evidenceUrls = new[] { "https://github.com/pgextwin/" + name + "/blob/main/LICENSE" } }
            }
        };
        var releases = new object[]
        {
            new
            {
                releaseTag = "v0.9-windows.1",
                releaseId = 101L,
                admission = new { catalogCommit = new string('c', 40) },
                packages = new[]
                {
                    new
                    {
                        pgMajor = "13",
                        version = "0.9",
                        asset = name + "-13.zip",
                        assetId = 13L,
                        sha256 = new string('d', 64),
                        license = new { name = "PostgreSQL", evidenceUrls = new[] { "https://github.com/pgextwin/" + name + "/blob/main/LICENSE" } }
                    }
                }
            },
            new
            {
                releaseTag = "v1.0-windows.1",
                releaseId = 202L,
                publishedAt = "2026-10-19T00:00:00Z",
                checksumsAsset = "SHA256SUMS.txt",
                packages
            }
        };
        var payload = new Dictionary<string, object>
        {
            ["schemaVersion"] = 1,
            ["name"] = name,
            ["repository"] = "pgextwin/" + name,
            ["license"] = "PostgreSQL",
            ["architecture"] = architecture,
            ["upstream"] = upstream,
            ["repositoryId"] = 42L,
            ["latestReleaseId"] = latestReleaseId,
            ["unavailableMajors"] = overlapUnavailable ? new[] { "14", "18" } : new[] { "14" },
            ["releases"] = releases
        };
        if (!includeDefaults)
        {
            payload["displayName"] = name;
            payload["description"] = "Synthetic test extension";
            payload["runtime"] = new { requirements = new { preload = "optional" } };
        }
        return JsonSerializer.Serialize(payload);
    }

    var v3Index = MakeCandidateIndex(["pg_cron", "pg_hint_plan"], DefaultIdentities());
    File.WriteAllText(Path.Combine(v3Path, "index.json"), v3Index);
    File.WriteAllText(Path.Combine(v3Path, "packages", "pg_cron.json"), MakeLedger("pg_cron", false));
    File.WriteAllText(Path.Combine(v3Path, "packages", "pg_hint_plan.json"), MakeLedger("pg_hint_plan", true, includeDefaults: true));

    var records = CatalogReader.LoadLocal(v3Path);
    Check(records.Count == 2, "new-format Catalog index fixture");
    var hint = records.Single(r => r.Name == "pg_hint_plan");
    var cron = records.Single(r => r.Name == "pg_cron");
    Check(hint.Versions.Single(v => v.Major == "18").Version == "1.18", "new-format per-PG upstream version");
    Check(hint.DisplayName == "pg_hint_plan" && hint.Description == "" && hint.Preload == "unknown",
        "new-format fallback defaults match website_record");
    Check(cron.Versions.Select(v => v.Major).SequenceEqual(["15", "18"]) &&
          cron.Versions.All(v => v.Version == "1.0") &&
          cron.ReleaseTag == "v1.0-windows.1" && cron.Preload == "optional",
        "new-format latest release selected by latestReleaseId excluding unavailableMajors");

    File.WriteAllText(Path.Combine(v3Path, "index.json"),
        MakeCandidateIndex(["pg_cron", "pg_cron"], DefaultIdentities()));
    Denies(() => CatalogReader.LoadLocal(v3Path), "new-format duplicated roster denied");

    File.WriteAllText(Path.Combine(v3Path, "index.json"),
        MakeCandidateIndex(["pg_cron", "pg_hint_plan"],
        [
            new { name = "pg_cron", path = "identities/pg_cron.json", intakeClass = "research-only" },
            new { name = "pg_hint_plan", path = "identities/pg_hint_plan.json", intakeClass = "distributed", ledgerPath = "packages/pg_hint_plan.json" }
        ]));
    Denies(() => CatalogReader.LoadLocal(v3Path), "new-format research-only roster member denied");

    File.WriteAllText(Path.Combine(v3Path, "index.json"),
        MakeCandidateIndex(["pg_cron", "pg_hint_plan"],
        [
            new { name = "pg_cron", path = "identities/pg_cron.json", intakeClass = "distributed", ledgerPath = "extensions/pg_cron.json" },
            new { name = "pg_hint_plan", path = "identities/pg_hint_plan.json", intakeClass = "distributed", ledgerPath = "packages/pg_hint_plan.json" }
        ]));
    Denies(() => CatalogReader.LoadLocal(v3Path), "new-format wrong ledgerPath denied");

    File.WriteAllText(Path.Combine(v3Path, "index.json"), v3Index);
    File.WriteAllText(Path.Combine(v3Path, "packages", "pg_cron.json"),
        MakeLedger("pg_cron", false, architecture: "arm64"));
    Denies(() => CatalogReader.LoadLocal(v3Path), "new-format wrong architecture denied");

    File.WriteAllText(Path.Combine(v3Path, "packages", "pg_cron.json"),
        MakeLedger("pg_cron", false, mismatchSharedVersion: true));
    Denies(() => CatalogReader.LoadLocal(v3Path), "new-format mismatched shared upstream version denied");

    File.WriteAllText(Path.Combine(v3Path, "packages", "pg_cron.json"),
        MakeLedger("pg_cron", false, overlapUnavailable: true));
    Denies(() => CatalogReader.LoadLocal(v3Path), "new-format overlapping unavailableMajors denied");

    File.WriteAllText(Path.Combine(v3Path, "packages", "pg_cron.json"),
        MakeLedger("pg_cron", false, latestReleaseId: 101));
    Denies(() => CatalogReader.LoadLocal(v3Path), "new-format latestReleaseId on historical admission denied");

    File.WriteAllText(Path.Combine(v3Path, "packages", "pg_cron.json"), MakeLedger("pg_cron", false));
    File.WriteAllText(Path.Combine(v3Path, "packages", "extra.json"), MakeLedger("extra", false));
    Denies(() => CatalogReader.LoadLocal(v3Path), "new-format roster/ledger inventory mismatch denied");

    File.Delete(Path.Combine(v3Path, "packages", "extra.json"));
    File.Delete(Path.Combine(v3Path, "packages", "pg_hint_plan.json"));
    Denies(() => CatalogReader.LoadLocal(v3Path), "new-format missing package ledger denied");

    File.WriteAllText(Path.Combine(v3Path, "packages", "pg_hint_plan.json"), MakeLedger("pg_hint_plan", true, includeDefaults: true));

    // Central-only extension support (explicit distribution.centralOnly=true marker)
    var centralOnlyId = JsonSerializer.Serialize(new
    {
        schemaVersion = 1,
        name = "pg_central_synth",
        upstreamRepository = "example/pg_central_synth",
        description = "Synthetic central-only extension",
        intake = new
        {
            @class = "distributed",
            distributionAllowed = true,
            registrationSource = "first-release-registry",
            expectedUpstreamRepository = "example/pg_central_synth",
            sealedUpstream = true
        },
        distribution = new
        {
            repository = "pgextwin/build",
            centralOnly = true,
            license = "PostgreSQL",
            ledgerPath = "packages/pg_central_synth.json"
        }
    });
    var centralOnlyLedger = JsonSerializer.Serialize(new
    {
        schemaVersion = 1,
        name = "pg_central_synth",
        displayName = "pg_central_synth",
        description = "Synthetic central-only extension",
        repository = "pgextwin/build",
        license = "PostgreSQL",
        architecture = "x64",
        upstream = new { repository = "example/pg_central_synth" },
        repositoryId = 1405931353L,
        latestReleaseId = 303L,
        unavailableMajors = Array.Empty<string>(),
        releases = new[]
        {
            new
            {
                repository = "pgextwin/build",
                repositoryId = 1405931353L,
                releaseTag = "pg_central_synth/v1.0.0-windows.1",
                releaseId = 303L,
                publishedAt = "2026-12-08T15:55:10Z",
                checksumsAsset = "SHA256SUMS.txt",
                packages = new[]
                {
                    new
                    {
                        pgMajor = "17",
                        version = "1.0.0",
                        asset = "pg_central_synth-v1.0.0-pg17-windows-x64.zip",
                        assetId = 170L,
                        sha256 = new string('a', 64),
                        license = new { name = "PostgreSQL", evidenceUrls = new[] { "https://github.com/pgextwin/build/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/extensions/pg_central_synth/licenses/LICENSE" } }
                    }
                }
            }
        }
    });
    File.WriteAllText(Path.Combine(v3Path, "identities", "pg_central_synth.json"), centralOnlyId);
    File.WriteAllText(Path.Combine(v3Path, "packages", "pg_central_synth.json"), centralOnlyLedger);
    var centralIndex = MakeCandidateIndex(
        ["pg_central_synth", "pg_cron", "pg_hint_plan"],
        [
            new { name = "pg_central_synth", path = "identities/pg_central_synth.json", intakeClass = "distributed", ledgerPath = "packages/pg_central_synth.json" },
            new { name = "pg_cron", path = "identities/pg_cron.json", intakeClass = "distributed", ledgerPath = "packages/pg_cron.json" },
            new { name = "pg_hint_plan", path = "identities/pg_hint_plan.json", intakeClass = "distributed", ledgerPath = "packages/pg_hint_plan.json" },
            new { name = "postgis", path = "identities/postgis.json", intakeClass = "research-only" }
        ]);
    File.WriteAllText(Path.Combine(v3Path, "index.json"), centralIndex);
    var withCentral = CatalogReader.LoadLocal(v3Path);
    Check(withCentral.Count == 3 && withCentral.Single(r => r.Name == "pg_central_synth").ReleaseTag == "pg_central_synth/v1.0.0-windows.1",
        "central-only extension accepted when identity declares centralOnly=true");
    File.Delete(Path.Combine(v3Path, "identities", "pg_central_synth.json"));
    Denies(() => CatalogReader.LoadLocal(v3Path),
        "central-only ledger claiming pgextwin/build without centralOnly identity denied");
    File.Delete(Path.Combine(v3Path, "packages", "pg_central_synth.json"));
    File.WriteAllText(Path.Combine(v3Path, "index.json"), v3Index);

    File.Delete(Path.Combine(v3Path, "index.json"));
    File.WriteAllText(Path.Combine(v3Path, "identities", "index.candidate.json"), v3Index);
    Denies(() => CatalogReader.LoadLocal(v3Path), "candidate-only index without root index.json denied");

    var emptyDir = Path.Combine(v3Path, "empty");
    Directory.CreateDirectory(emptyDir);
    Denies(() => CatalogReader.LoadLocal(emptyDir), "neither Catalog layout present denied");
}
finally { Directory.Delete(v3Path, recursive: true); }

// Check the actual checkout in CI (no network/cryptographic trust claims).
if (File.Exists(Path.Combine(Directory.GetCurrentDirectory(), "index.json")))
{
    Check(!File.Exists(Path.Combine(Directory.GetCurrentDirectory(), "identities", "index.candidate.json")),
        "actual local Catalog does not retain identities/index.candidate.json");
    var records = CatalogReader.LoadLocal(Directory.GetCurrentDirectory());
    using var localIndex = StrictJson.Parse(File.ReadAllBytes("index.json"));
    Check(localIndex.RootElement.GetProperty("schemaVersion").GetInt32() == 3,
        "actual local Catalog uses v3 root index.json");
    Check(records.Count == localIndex.RootElement.GetProperty("extensions").GetArrayLength(),
        "actual local Catalog contains exactly its indexed records (untrusted)");
    using var feedCohort = StrictJson.Parse(File.ReadAllBytes("config/cli-feed-majors.json"));
    var feedMajors = feedCohort.RootElement.GetProperty("postgresqlMajors").EnumerateArray()
        .Select(major => major.GetString()).ToArray();
    Check(feedMajors.Length > 0 &&
        records.Where(record => record.Name != "pg_textsearch" && record.Name != "timescaledb").All(record =>
            feedMajors.All(major => record.Versions.Any(version => version.Major == major))) &&
        records.Single(record => record.Name == "pg_textsearch").Versions
            .Select(v => v.Major).SequenceEqual(["17", "18", "19"]) &&
        records.Single(record => record.Name == "timescaledb").Versions
            .Select(v => v.Major).SequenceEqual(["16", "17", "18"]),
        "actual local Catalog covers all configured feed majors for full-cohort extensions, PG17-19 for pg_textsearch, and PG16-18 for timescaledb");
}
await BatchDownloadTests.RunAsync(Check);
await AuthenticatedCatalogHeadTests.RunAsync(Check);
await SignedPublicCatalogFeedTests.RunAsync(Check);
await PinnedBrowserDownloadTests.RunAsync(Check);
await ExternalProviderIsolationTests.RunAsync(Check);
await ExternalProviderAssetTransportTests.RunAsync(Check);
await ExternalDirectGetTests.RunAsync(Check);
await StandaloneDownloadTests.RunAsync(Check);
        await ExternalSignedDirectGetAdmissionTests.RunAsync(Check);
await ExternalOriginalBatchStagerTests.RunAsync(Check);
ExternalOriginalZipIntegrityTests.Run(Check, Denies);
await OsgeoOriginalCandidateTransportTests.RunAsync(Check);
await OsgeoSignedAdmissionTests.RunAsync(Check);
if (Environment.GetEnvironmentVariable("PGEXTWIN_OSGEO_LIVE_ORIGINAL") == "1")
    await OsgeoOriginalCandidateTransportTests.RunLiveOriginalAsync(Check);
ExternalOriginalZipBatchTests.Run(Check);
SyntheticBundleTests.Run(Check);
WindowsSourceSelectorTests.Run(Check, Denies);
if (File.Exists(Path.Combine(Directory.GetCurrentDirectory(), "external", "windows-candidates-v1.json")))
{
    var discovered = WindowsSourceRegistry.LoadLocal(Directory.GetCurrentDirectory());
    Check(discovered.Count(x => x.Provider == "portalcorp/pgvector_compiled") == 6,
        "six additional community Windows ZIPs remain untrusted");
    Check(discovered.All(x => !x.DownloadAuthorized), "metadata-only history never authorizes ZIP download");
    Check(discovered.Any(x => x.PgMajor == "9.5" && x.Lifecycle == "eol"), "legacy PG history retained");
}

P1HandoffTests.Run(Check);
P1ReportCommandTests.Run(Check);
Console.WriteLine($"PASS: {cases} local read-only contract checks. SIGNATURE_VERIFIED=0 PUBLISH=DENY");
