using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using PgExtWin.Releases;

internal static class SignedPublicCatalogFeedTests
{
    private static readonly string[] Required = ["15", "16", "17", "18"];
    private static readonly string[] Names = ["hypopg", "pg_ivm", "wal2json"];
    private const string Repo = "https://github.com/pgextwin/catalog/";
    private const string Latest = Repo + "releases/latest/download/";
    private const string Tagged = Repo + "releases/download/";
    private const string Cdn = "https://release-assets.githubusercontent.com/";

    private static readonly string Commit = new('a', 40);
    private const string LatestHypopg = "hypopg/v1.4.6-windows.1";
    private const string OlderHypopg = "v1.4.4-windows.1";
    private const string CurrentDigest = "595c770f1890f692e8a29e4d411a82e8a5c51e1bdb865f451abd1d2aba32806b";
    private const string OldDigest = "12bba2aec37a46b191f63eba624bbe9ddd168baabaf8d622fb8f5f55fdf88ba9";

    public static async Task RunAsync(Action<bool, string> check)
    {
        var extensions = new JsonArray();
        var feed = new JsonObject
        {
            ["schemaVersion"] = SignedPublicCatalogFeed.Schema,
            ["catalogCommit"] = Commit,
            ["repository"] = "pgextwin/catalog",
            ["verificationLevel"] = "CATALOG_FEED_SIGNED_CLAIM_ONLY",
            ["extensionSignatureVerified"] = false,
            ["publicationAuthorized"] = false,
            ["installAuthorized"] = false,
            ["postgresqlMajors"] = JsonSerializer.SerializeToNode(Required),
            ["extensions"] = extensions
        };
        foreach (var name in Names)
        {
            var hypopg = name == "hypopg";
            var tag = hypopg ? LatestHypopg : "v1";
            var origin = hypopg ? "central" : "legacy";
            var relRepo = hypopg ? PinnedReleaseSelector.CentralRepository : "pgextwin/" + name;
            var relRepoId = hypopg ? PinnedReleaseSelector.CentralRepositoryId : 1L;
            var packages = Required.Select(major => (JsonNode?)Package(name, major,
                hypopg ? "1.4.6" : "1.0",
                hypopg && major == "15" ? 843579445L : 10L + int.Parse(major),
                hypopg && major == "15" ? CurrentDigest : new string('b', 64),
                hypopg ? "62158f77bf1d1f369ca9ad5486833890a7b11003" : Commit,
                origin: origin, repository: relRepo, tag: tag)).ToArray();
            var releases = new JsonArray();
            if (hypopg)
                releases.Add(Release(OlderHypopg, 424739121, "edb355a78558aa0e848861de04ba6dd406117b18",
                    [Package(name, "15", "1.4.4", 679393427, OldDigest, "771ef1c84db382d070b22d03c22be142f24c7fee",
                        origin: "legacy", repository: "pgextwin/hypopg", tag: OlderHypopg)],
                    origin: "legacy", repository: "pgextwin/hypopg", repositoryId: 10L));
            releases.Add(Release(tag, hypopg ? 471749328L : 2L, Commit, packages,
                origin: origin, repository: relRepo, repositoryId: relRepoId));
            extensions.Add(new JsonObject
            {
                ["extension"] = name,
                ["origin"] = origin,
                ["repositoryId"] = hypopg ? PinnedReleaseSelector.CentralRepositoryId : 1L,
                ["latestReleaseTag"] = tag,
                ["releases"] = releases
            });
        }

        IReadOnlyList<ReleasePins> Select(string major, string? name = null, string? version = null,
            string? sourceFilter = null, string? categoryFilter = null, bool allowEmpty = false)
        {
            var root = JsonSerializer.SerializeToElement(feed);
            return SignedPublicCatalogFeed.SelectPins(root, PostgresqlFeedCohort.Parse(root),
                major, name, version, sourceFilter, categoryFilter, allowEmpty);
        }
        void Reject(string description, string major = "15", string? name = null, string? version = null)
        {
            var denied = false;
            try { Select(major, name, version); }
            catch (InvalidDataException) { denied = true; }
            check(denied, description);
        }

        var baseline = Select("all");
        check(baseline.Count == 12 && baseline.All(pin => pin.PgMajor != "14"),
            "signed v4 bulk uses the required-only latest selection");
        var complete = JsonSerializer.SerializeToUtf8Bytes(feed);
        var latest = Select("15", "HyPoPg").Single();
        var exactLatest = Select("15", "hypopg", "1.4.6").Single();
        var exactOld = Select("15", "hypopg", "1.4.4").Single();
        check(Identity(latest) == ("hypopg", "15", LatestHypopg,
            "hypopg-1.4.6-pg15-windows-x64.zip", CurrentDigest, 843579445),
            "HypoPG PG15 latest is 1.4.6, asset 843579445");
        check(Identity(latest) == Identity(exactLatest), "HypoPG PG15 exact 1.4.6 selects the same asset");
        check(Identity(exactOld) == ("hypopg", "15", OlderHypopg,
            "hypopg-1.4.4-pg15-windows-x64.zip", OldDigest, 679393427),
            "HypoPG PG15 exact 1.4.4 selects asset 679393427");
        check(latest.Origin == "central" && exactOld.Origin == "legacy" &&
              latest.ZipProfile == HttpsPinVerifier.StandardZipProfile &&
              latest.UpstreamVerification?.Strength == "sigstore-attested" &&
              exactOld.UpstreamVerification?.Strength == "checksum-verified",
            "v4 pins preserve origin, zipProfile, and upstreamVerification");
        check(latest.Version == "1.4.6" && exactOld.Version == "1.4.4" &&
              latest.License?.Name == "PostgreSQL" && exactOld.License?.Name == "PostgreSQL" &&
              latest.License.EvidenceUrls.Single() != exactOld.License.EvidenceUrls.Single(),
            "each selected HypoPG version reports its own pinned license evidence");
        Reject("HypoPG PG15 1.4.3 is absent", "15", "hypopg", "1.4.3");
        Reject("HypoPG PG16 does not match PG15 history", "16", "hypopg", "1.4.4");
        Reject("partial version rejects instead of matching a prefix", "15", "hypopg", "1.4");
        Reject("release tag rejects as a version", "15", "hypopg", OlderHypopg);
        check(Identity(Select("15").Single(pin => pin.Extension == "hypopg")) == Identity(latest),
            "download-all PG15 selects exactly one HypoPG package, the latest");
        Console.WriteLine("HYPOPG_V4_PG15 latest=1.4.6/843579445 exact=1.4.6/843579445,1.4.4/679393427 absent=1.4.3 bulk=1.4.6/843579445");

        var wal2jsonRows = extensions[2]!["releases"]![0]!["packages"]!.AsArray();
        var pg19 = Package("wal2json", "19", "1.0", 29, new string('b', 64), Commit,
            origin: "legacy", repository: "pgextwin/wal2json", tag: "v1");
        wal2jsonRows.Add(pg19);
        feed["optionalPostgresqlMajor"] = "19";
        await CheckFeedFetchAsync(complete, JsonSerializer.SerializeToUtf8Bytes(feed), check);
        check(Select("all").Where(pin => pin.PgMajor != "19").Select(Identity).SequenceEqual(baseline.Select(Identity)),
            "signed v4 retains required-major latest pins when an optional major is added");
        check(Select("19").Single().Extension == "wal2json", "signed PG19 selection uses the latest subset");
        check(Select("18").Count == Names.Length, "signed PG18 selection retains complete coverage");
        await CheckCliAsync(check);

        // Partial cohort is allowed in v4 (e.g. pg_textsearch PG17-19, timescaledb PG16-18).
        var missing = wal2jsonRows[0]!;
        wal2jsonRows.RemoveAt(0);
        check(Select("all").Count(p => p.Extension == "wal2json") == 4,
            "signed v4 allows partial-cohort latest releases (e.g. PG16-19)");
        wal2jsonRows.Insert(0, missing);

        wal2jsonRows.Remove(pg19);
        Reject("optional PG19 requires a latest row");
        wal2jsonRows.Add(pg19);
        pg19["sha256"] = "invalid";
        Reject("malformed PG19 digest is denied before PG15 selection");
        pg19["sha256"] = new string('b', 64);

        var pg20 = Package("wal2json", "20", "1.0", 30, new string('b', 64), Commit,
            origin: "legacy", repository: "pgextwin/wal2json", tag: "v1");
        wal2jsonRows.Add(pg20);
        Reject("signed v4 consumer rejects a package row for an undeclared PG20 major");
        wal2jsonRows.Remove(pg20);
        Reject("requesting an undeclared PG20 major is denied", "20");

        var hypopgReleases = extensions[0]!["releases"]!.AsArray();
        var latestHypopgRows = hypopgReleases[1]!["packages"]!.AsArray();
        var originalPg16 = latestHypopgRows[1]!;
        latestHypopgRows[1] = Package("hypopg", "16", "1.4.7", 102, CurrentDigest, Commit,
            origin: "central", repository: PinnedReleaseSelector.CentralRepository, tag: LatestHypopg);
        var priorRevision = Release("v1.4.6-windows.1", 3, new string('c', 40),
            [Package("hypopg", "16", "1.4.6", 101, OldDigest, new string('d', 40),
                origin: "legacy", repository: "pgextwin/hypopg", tag: "v1.4.6-windows.1")],
            origin: "legacy", repository: "pgextwin/hypopg", repositoryId: 10L);
        hypopgReleases.Add(priorRevision);
        var retainedPg16 = Select("16", "hypopg", "1.4.6").Single();
        check(Identity(Select("15", "hypopg", "1.4.6").Single()) == Identity(latest) &&
              Identity(retainedPg16) == ("hypopg", "16", "v1.4.6-windows.1",
                  "hypopg-1.4.6-pg16-windows-x64.zip", OldDigest, 101),
            "same-version reissue replaces PG15 while PG16 still selects the prior revision");
        hypopgReleases.Remove(priorRevision);
        latestHypopgRows[1] = originalPg16;

        var history = hypopgReleases[0]!;
        var historyRow = history["packages"]![0]!;
        var origHistoryAsset = historyRow["asset"]!.GetValue<string>();
        var origHistoryUrl = historyRow["downloadUrl"]!.GetValue<string>();
        historyRow["version"] = "1.4.6";
        historyRow["asset"] = "hypopg-1.4.6-pg15-windows-x64.zip";
        historyRow["downloadUrl"] = $"https://github.com/pgextwin/hypopg/releases/download/{OlderHypopg}/hypopg-1.4.6-pg15-windows-x64.zip";
        Reject("duplicate extension, major, version and asset is denied");
        historyRow["version"] = "1.4.4";
        historyRow["asset"] = origHistoryAsset;
        historyRow["downloadUrl"] = origHistoryUrl;
        hypopgReleases.Add(history.DeepClone());
        Reject("duplicate Release tag is denied");
        hypopgReleases.RemoveAt(hypopgReleases.Count - 1);
        hypopgReleases.RemoveAt(0);
        Reject("withdrawn HypoPG 1.4.4 produces a selection error", "15", "hypopg", "1.4.4");
        extensions[0]!["latestReleaseTag"] = OlderHypopg;
        Reject("missing latest pointer target fails closed");

        await CheckZipDigestAsync(exactOld, check);
        CheckCentralSlashTagAndRowRepository(check);
        await CheckUnifiedOriginsAndHttpsPinVerifierAsync(check);
        CheckHybridOfficialPriorityResolution(check);
        CheckBundleAliasResolution(check);
    }

    private static void CheckBundleAliasResolution(Action<bool, string> check)
    {
        var extensionNodes = new List<JsonObject>();
        foreach (var name in Names)
        {
            var pkgs = Required.Select(m =>
            {
                var p = Package(name, m, "1.0", 10 + int.Parse(m), new string('b', 64), Commit);
                p["isLatest"] = true;
                return (JsonNode?)p;
            }).ToArray();
            extensionNodes.Add(new JsonObject
            {
                ["extension"] = name,
                ["origin"] = "legacy",
                ["repositoryId"] = 1L,
                ["latestReleaseTag"] = "v1",
                ["releases"] = new JsonArray(Release("v1", 2L, Commit, pkgs, origin: "legacy", repository: "pgextwin/" + name, repositoryId: 1L))
            });
        }
        extensionNodes.Add(new JsonObject
        {
            ["extension"] = "postgis",
            ["origin"] = "external",
            ["latestReleaseTag"] = "osgeo-current",
            ["releases"] = new JsonArray(new JsonObject
            {
                ["origin"] = "external",
                ["releaseTag"] = "osgeo-current",
                ["admission"] = new JsonObject { ["catalogCommit"] = Commit },
                ["packages"] = new JsonArray(new JsonObject
                {
                    ["origin"] = "external",
                    ["pgMajor"] = "18",
                    ["version"] = "3.7.0",
                    ["asset"] = "postgis-bundle-pg18-3.7.0x64.zip",
                    ["downloadUrl"] = "https://download-cache.osgeo.org/postgis/windows/pg18/postgis-bundle-pg18-3.7.0x64.zip",
                    ["sha256"] = new string('f', 64),
                    ["bytes"] = 123456789,
                    ["zipProfile"] = "large-bundle",
                    ["license"] = new JsonObject
                    {
                        ["name"] = "GPL-2.0-or-later",
                        ["evidenceUrls"] = new JsonArray("https://git.osgeo.org/gitea/postgis/postgis/src/branch/master/LICENSE.TXT")
                    },
                    ["upstreamVerification"] = new JsonObject
                    {
                        ["strength"] = "https-pin-only",
                        ["method"] = "intake-byte-hash-pin"
                    },
                    ["isLatest"] = true,
                    ["aliases"] = new JsonArray(
                        new JsonObject { ["extension"] = "pgrouting", ["version"] = "4.0.3" },
                        new JsonObject { ["extension"] = "pg_sphere", ["version"] = "1.5.2" }
                    )
                })
            })
        });

        var feed = new JsonObject
        {
            ["schemaVersion"] = SignedPublicCatalogFeed.Schema,
            ["repository"] = "pgextwin/catalog",
            ["catalogCommit"] = Commit,
            ["postgresqlMajors"] = new JsonArray(Required.Select(m => (JsonNode?)m).ToArray()),
            ["extensions"] = new JsonArray(
                extensionNodes.OrderBy(n => n["extension"]!.GetValue<string>(), StringComparer.Ordinal)
                    .Select(n => (JsonNode?)n).ToArray()),
            ["verificationLevel"] = "CATALOG_FEED_SIGNED_CLAIM_ONLY",
            ["extensionSignatureVerified"] = false,
            ["publicationAuthorized"] = false,
            ["installAuthorized"] = false
        };

        using var doc = JsonDocument.Parse(feed.ToJsonString());
        var cohort = PostgresqlFeedCohort.Parse(doc.RootElement);

        var bulkExternal = SignedPublicCatalogFeed.SelectPins(doc.RootElement, cohort, "18",
            extension: null, version: null, sourceFilter: "external", includeAliases: false);
        check(bulkExternal.Count == 1 && bulkExternal[0].Extension == "postgis",
            "bulk download-all --source external does not duplicate PostGIS via aliases");

        var listExternal = SignedPublicCatalogFeed.SelectPins(doc.RootElement, cohort, "18",
            extension: null, version: null, sourceFilter: "external", includeAliases: true);
        check(listExternal.Count == 3 &&
              listExternal.Any(p => p.Extension == "postgis" && p.Version == "3.7.0") &&
              listExternal.Any(p => p.Extension == "pgrouting" && p.Version == "4.0.3") &&
              listExternal.Any(p => p.Extension == "pg_sphere" && p.Version == "1.5.2"),
            "list/search with includeAliases=true surfaces postgis, pgrouting, and pg_sphere from v4 feed");

        var pgroutingExact = SignedPublicCatalogFeed.SelectPins(doc.RootElement, cohort, "18",
            extension: "pgrouting", version: "4.0.3", sourceFilter: "external");
        check(pgroutingExact.Count == 1 && pgroutingExact[0].AssetName == "postgis-bundle-pg18-3.7.0x64.zip",
            "targeted download pgrouting --version 4.0.3 resolves from v4 signed feed");

        var pgSphere = SignedPublicCatalogFeed.SelectPins(doc.RootElement, cohort, "18",
            extension: "pg_sphere", version: null, sourceFilter: "external");
        check(pgSphere.Count == 1 && pgSphere[0].Version == "1.5.2" && pgSphere[0].AssetName == "postgis-bundle-pg18-3.7.0x64.zip",
            "targeted download pg_sphere resolves from v4 signed feed");
    }

    private static void CheckHybridOfficialPriorityResolution(Action<bool, string> check)
    {
        var extMajors = new[] { "15", "16", "17", "18" };
        var centralMajors = new[] { "15", "16", "17", "18", "19" };
        var centralTag = "pg_show_plans/v2.1.8-windows.1";
        var externalTag = "cybertec-v2.1.8-1";
        var olderExternalTag = "cybertec-v2.1.7-1";

        JsonObject ExtPkg(string major, string version, string asset, string sha, bool isLatest) => new()
        {
            ["origin"] = "external",
            ["pgMajor"] = major,
            ["version"] = version,
            ["asset"] = asset,
            ["downloadUrl"] = $"https://repository.cybertec.at/windows/public/{major}/extension/{asset}",
            ["sha256"] = sha,
            ["bytes"] = 65536,
            ["zipProfile"] = "standard",
            ["license"] = new JsonObject
            {
                ["name"] = "PostgreSQL",
                ["evidenceUrls"] = new JsonArray("https://github.com/cybertec-postgresql/pg_show_plans/blob/master/LICENSE")
            },
            ["upstreamVerification"] = new JsonObject
            {
                ["strength"] = "https-pin-only",
                ["method"] = "intake-byte-hash-pin"
            },
            ["isLatest"] = isLatest
        };

        var centralPkgs = centralMajors.Select(m =>
        {
            var pkg = Package("pg_show_plans", m, "2.1.8", 800 + int.Parse(m), new string('c', 64), Commit,
                origin: "central", repository: PinnedReleaseSelector.CentralRepository, tag: centralTag);
            pkg["isLatest"] = true;
            return (JsonNode?)pkg;
        }).ToArray();

        var externalPkgs = extMajors.Select(m => (JsonNode?)ExtPkg(
            m, "2.1.8", $"pg_show_plans-{m}-public-v2.1.8-1.zip", new string('e', 64), true)).ToArray();
        var olderExternalPkgs = new JsonNode?[]
        {
            ExtPkg("15", "2.1.7", "pg_show_plans-15-public-v2.1.7-1.zip", new string('d', 64), false)
        };

        var extensionNodes = new List<JsonObject>();
        foreach (var name in Names.Where(n => n != "pg_show_plans"))
        {
            var pkgs = Required.Select(m =>
            {
                var p = Package(name, m, "1.0", 10 + int.Parse(m), new string('b', 64), Commit);
                p["isLatest"] = true;
                return (JsonNode?)p;
            }).ToArray();
            extensionNodes.Add(new JsonObject
            {
                ["extension"] = name,
                ["origin"] = "legacy",
                ["repositoryId"] = 1L,
                ["latestReleaseTag"] = "v1",
                ["releases"] = new JsonArray(Release("v1", 2L, Commit, pkgs, origin: "legacy", repository: "pgextwin/" + name, repositoryId: 1L))
            });
        }
        extensionNodes.Add(new JsonObject
        {
            ["extension"] = "pg_show_plans",
            ["origin"] = "central",
            ["repositoryId"] = PinnedReleaseSelector.CentralRepositoryId,
            ["latestReleaseTag"] = centralTag,
            ["releases"] = new JsonArray(
                Release(centralTag, 901L, Commit, centralPkgs,
                    origin: "central", repository: PinnedReleaseSelector.CentralRepository,
                    repositoryId: PinnedReleaseSelector.CentralRepositoryId),
                new JsonObject
                {
                    ["origin"] = "external",
                    ["releaseTag"] = externalTag,
                    ["admission"] = new JsonObject { ["catalogCommit"] = Commit },
                    ["packages"] = new JsonArray(externalPkgs)
                },
                new JsonObject
                {
                    ["origin"] = "external",
                    ["releaseTag"] = olderExternalTag,
                    ["admission"] = new JsonObject { ["catalogCommit"] = Commit },
                    ["packages"] = new JsonArray(olderExternalPkgs)
                })
        });

        var extensions = new JsonArray(
            extensionNodes
                .OrderBy(n => n["extension"]!.GetValue<string>(), StringComparer.Ordinal)
                .Select(n => (JsonNode?)n)
                .ToArray());

        var hybridFeed = new JsonObject
        {
            ["schemaVersion"] = SignedPublicCatalogFeed.Schema,
            ["catalogCommit"] = Commit,
            ["repository"] = "pgextwin/catalog",
            ["verificationLevel"] = "CATALOG_FEED_SIGNED_CLAIM_ONLY",
            ["extensionSignatureVerified"] = false,
            ["publicationAuthorized"] = false,
            ["installAuthorized"] = false,
            ["postgresqlMajors"] = JsonSerializer.SerializeToNode(Required),
            ["optionalPostgresqlMajor"] = "19",
            ["extensions"] = extensions
        };

        var root = JsonSerializer.SerializeToElement(hybridFeed);
        var cohort = PostgresqlFeedCohort.Parse(root);

        var allPins = SignedPublicCatalogFeed.SelectPins(root, cohort, "all", "pg_show_plans", null, "all")
            .OrderBy(p => int.Parse(p.PgMajor)).ToArray();
        check(allPins.Length == 5 &&
              allPins.Where(p => p.PgMajor != "19").All(p => p.Origin == "external" && p.Tag == externalTag) &&
              allPins.Single(p => p.PgMajor == "19").Origin == "central",
            "hybrid pg_show_plans --source all picks official external for PG15-18 and self-built central for PG19");

        var extPins = SignedPublicCatalogFeed.SelectPins(root, cohort, "all", "pg_show_plans", null, "external")
            .OrderBy(p => int.Parse(p.PgMajor)).ToArray();
        check(extPins.Length == 4 &&
              extPins.Select(p => p.PgMajor).SequenceEqual(extMajors) &&
              extPins.All(p => p.Origin == "external" && p.Version == "2.1.8"),
            "hybrid pg_show_plans --source external selects latest PG15-18 official packages and excludes non-latest history");

        var pgextwinPins = SignedPublicCatalogFeed.SelectPins(root, cohort, "all", "pg_show_plans", null, "pgextwin")
            .OrderBy(p => int.Parse(p.PgMajor)).ToArray();
        check(pgextwinPins.Length == 5 &&
              pgextwinPins.Select(p => p.PgMajor).SequenceEqual(centralMajors) &&
              pgextwinPins.All(p => p.Origin == "central"),
            "hybrid pg_show_plans --source pgextwin selects self-built central packages for PG15-19");

        var exactOldExt = SignedPublicCatalogFeed.SelectPins(root, cohort, "15", "pg_show_plans", "2.1.7", "external")
            .Single();
        check(exactOldExt.Origin == "external" && exactOldExt.Tag == olderExternalTag && !exactOldExt.IsLatest,
            "hybrid pg_show_plans exact --version still selects non-latest external history");

        var bulkExternal = SignedPublicCatalogFeed.SelectPins(root, cohort, "all", null, null, "external");
        check(bulkExternal.Count == 4 &&
              bulkExternal.All(p => p.Extension == "pg_show_plans" && p.Origin == "external" && p.IsLatest),
            "bulk --source external selects latest official packages without dropping hybrid external pins");

        var bulkAll = SignedPublicCatalogFeed.SelectPins(root, cohort, "all", null, null, "all");
        var bulkPsp = bulkAll.Where(p => p.Extension == "pg_show_plans").OrderBy(p => int.Parse(p.PgMajor)).ToArray();
        check(bulkAll.Count == Names.Length * Required.Length + 5 &&
              bulkPsp.Length == 5 &&
              bulkPsp.Where(p => p.PgMajor != "19").All(p => p.Origin == "external" && p.Tag == externalTag) &&
              bulkPsp.Single(p => p.PgMajor == "19").Origin == "central",
            "bulk --source all preserves official external PG15-18 and central PG19 without central replacement");

        var singleExternal = SignedPublicCatalogFeed.SelectPins(root, cohort, "18", "pg_show_plans", null, "external")
            .Single();
        check(singleExternal.Origin == "external" && singleExternal.PgMajor == "18" && singleExternal.Version == "2.1.8",
            "single external download selects official pg_show_plans for PG18");
    }

    private static async Task CheckUnifiedOriginsAndHttpsPinVerifierAsync(Action<bool, string> check)
    {
        using var mem = new MemoryStream();
        using (var zip = new ZipArchive(mem, ZipArchiveMode.Create, leaveOpen: true))
        using (var writer = new StreamWriter(zip.CreateEntry("share/extension/postgis.control").Open(), Encoding.UTF8))
            writer.Write("default_version = '3.7.0'");
        var zipBytes = mem.ToArray();
        var zipSha = Convert.ToHexStringLower(SHA256.HashData(zipBytes));

        var msiBytes = "MZ-synthetic-standalone-msi"u8.ToArray();
        var msiSha = Convert.ToHexStringLower(SHA256.HashData(msiBytes));

        var unified = new JsonObject
        {
            ["schemaVersion"] = SignedPublicCatalogFeed.Schema,
            ["catalogCommit"] = Commit,
            ["repository"] = "pgextwin/catalog",
            ["verificationLevel"] = "CATALOG_FEED_SIGNED_CLAIM_ONLY",
            ["extensionSignatureVerified"] = false,
            ["publicationAuthorized"] = false,
            ["installAuthorized"] = false,
            ["postgresqlMajors"] = JsonSerializer.SerializeToNode(Required),
            ["extensions"] = new JsonArray
            {
                new JsonObject
                {
                    ["extension"] = "hypopg",
                    ["origin"] = "central",
                    ["category"] = "extensions",
                    ["repositoryId"] = PinnedReleaseSelector.CentralRepositoryId,
                    ["latestReleaseTag"] = LatestHypopg,
                    ["releases"] = new JsonArray
                    {
                        Release(LatestHypopg, 471749328L, Commit,
                            [Package("hypopg", "18", "1.4.6", 843579448L, CurrentDigest, Commit,
                                origin: "central", repository: PinnedReleaseSelector.CentralRepository, tag: LatestHypopg)],
                            origin: "central", repository: PinnedReleaseSelector.CentralRepository,
                            repositoryId: PinnedReleaseSelector.CentralRepositoryId)
                    }
                },
                new JsonObject
                {
                    ["extension"] = "postgis",
                    ["origin"] = "external",
                    ["category"] = "spatial",
                    ["latestReleaseTag"] = "3.7.0",
                    ["releases"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["origin"] = "external",
                            ["releaseTag"] = "3.7.0",
                            ["repository"] = "postgis/postgis",
                            ["admission"] = new JsonObject { ["catalogCommit"] = Commit },
                            ["packages"] = new JsonArray
                            {
                                new JsonObject
                                {
                                    ["origin"] = "external",
                                    ["pgMajor"] = "18",
                                    ["version"] = "3.7.0",
                                    ["asset"] = "postgis-bundle-pg18-3.7.0x64.zip",
                                    ["downloadUrl"] = "https://download-cache.osgeo.org/postgis/windows/pg18/postgis-bundle-pg18-3.7.0x64.zip",
                                    ["sha256"] = zipSha,
                                    ["bytes"] = zipBytes.Length,
                                    ["zipProfile"] = "large-bundle",
                                    ["license"] = new JsonObject
                                    {
                                        ["name"] = "GPL-2.0-or-later",
                                        ["evidenceUrls"] = new JsonArray("https://git.osgeo.org/gitea/postgis/postgis/raw/tag/3.7.0/LICENSE.TXT")
                                    },
                                    ["upstreamVerification"] = new JsonObject
                                    {
                                        ["strength"] = "https-pin-only",
                                        ["method"] = "intake-byte-hash-pin",
                                        ["verifiedAt"] = "2026-12-12T00:00:00Z"
                                    }
                                }
                            }
                        }
                    }
                },
                new JsonObject
                {
                    ["extension"] = "psqlodbc",
                    ["origin"] = "standalone",
                    ["category"] = "drivers",
                    ["latestReleaseTag"] = "REL-18_00_0006",
                    ["releases"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["origin"] = "standalone",
                            ["releaseTag"] = "REL-18_00_0006",
                            ["repository"] = "postgresql-interfaces/psqlodbc",
                            ["admission"] = new JsonObject { ["catalogCommit"] = Commit },
                            ["packages"] = new JsonArray
                            {
                                new JsonObject
                                {
                                    ["origin"] = "standalone",
                                    ["pgMajor"] = null,
                                    ["version"] = "18.00.0006",
                                    ["asset"] = "psqlodbc_x64.msi",
                                    ["downloadUrl"] = "https://github.com/postgresql-interfaces/psqlodbc/releases/download/REL-18_00_0006/psqlodbc_x64.msi",
                                    ["sha256"] = msiSha,
                                    ["bytes"] = msiBytes.Length,
                                    ["license"] = new JsonObject
                                    {
                                        ["name"] = "LGPL-2.0-or-later",
                                        ["evidenceUrls"] = new JsonArray("https://github.com/postgresql-interfaces/psqlodbc/blob/REL-18_00_0006/license.txt")
                                    },
                                    ["upstreamVerification"] = new JsonObject
                                    {
                                        ["strength"] = "https-pin-only",
                                        ["method"] = "intake-byte-hash-pin"
                                    }
                                }
                            }
                        }
                    }
                }
            }
        };

        var root = JsonSerializer.SerializeToElement(unified);
        var cohort = PostgresqlFeedCohort.Parse(root);
        var allPins = SignedPublicCatalogFeed.SelectPins(root, cohort, "all", sourceFilter: "all");
        var pgextwinPins = SignedPublicCatalogFeed.SelectPins(root, cohort, "all", sourceFilter: "pgextwin");
        var externalPins = SignedPublicCatalogFeed.SelectPins(root, cohort, "all", sourceFilter: "external");
        var spatialPins = SignedPublicCatalogFeed.SelectPins(root, cohort, "18", categoryFilter: "spatial");
        var driverPins = SignedPublicCatalogFeed.SelectPins(root, cohort, "18", categoryFilter: "drivers");
        check(allPins.Count == 3 && pgextwinPins.Count == 1 && externalPins.Count == 2 &&
              spatialPins.Single().Extension == "postgis" &&
              spatialPins.Single().ZipProfile == "large-bundle" &&
              driverPins.Single().Extension == "psqlodbc" &&
              driverPins.Single().Origin == "standalone" &&
              driverPins.Single().PgMajor == "any",
            "v4 unified feed filters central, external (large-bundle), and standalone origins cleanly");

        // Exercise generic HTTPS pin downloader for both direct-HTTPS (external ZIP) and GitHub CDN (standalone MSI).
        var tempDir = Directory.CreateTempSubdirectory("pgextwin-https-pin-");
        try
        {
            using var handler = new FeedHandler();
            handler.Bytes("https://download-cache.osgeo.org/postgis/windows/pg18/postgis-bundle-pg18-3.7.0x64.zip", zipBytes);
            handler.Redirect(
                "https://github.com/postgresql-interfaces/psqlodbc/releases/download/REL-18_00_0006/psqlodbc_x64.msi",
                Cdn + "psqlodbc_x64.msi");
            handler.Bytes(Cdn + "psqlodbc_x64.msi", msiBytes);

            using var downloader = new PinnedBrowserDownloader(handler);
            var extReceipt = await downloader.DownloadAsync(spatialPins.Single(), tempDir.FullName);
            var msiReceipt = await downloader.DownloadAsync(driverPins.Single(), tempDir.FullName);
            check(extReceipt.Sha256 == zipSha && extReceipt.Size == zipBytes.Length &&
                  msiReceipt.Sha256 == msiSha && msiReceipt.Size == msiBytes.Length &&
                  handler.Remaining == 0,
                "generic HttpsPinVerifier downloads and verifies external large-bundle ZIP and standalone MSI");

            // Disallowed host must fail closed.
            var badHostDenied = false;
            try { HttpsPinVerifier.ValidateUrl("https://evil.example.com/foo.zip", "foo.zip"); }
            catch (InvalidDataException) { badHostDenied = true; }
            check(badHostDenied, "HttpsPinVerifier rejects disallowed host");

            // Invalid zipProfile must fail closed.
            var badProfileDenied = false;
            try { HttpsPinVerifier.ResolveZipProfile("unlimited", "foo.zip"); }
            catch (InvalidDataException) { badProfileDenied = true; }
            check(badProfileDenied, "HttpsPinVerifier rejects unknown zipProfile");
        }
        finally { tempDir.Delete(recursive: true); }
    }

    private static void CheckCentralSlashTagAndRowRepository(Action<bool, string> check)
    {
        const string centralTag = "hypopg/v1.4.6-windows.1";
        const long centralRepoId = PinnedReleaseSelector.CentralRepositoryId;

        JsonObject BuildMixedFeed(string? hypopgLatestTag = centralTag,
            string hypopgReleaseOrigin = "central",
            string? hypopgRowRepo = PinnedReleaseSelector.CentralRepository,
            long? hypopgRowRepoId = centralRepoId,
            bool omitRowRepo = false,
            bool omitRowRepoId = false)
        {
            var tag = hypopgLatestTag ?? centralTag;
            var repoForUrl = hypopgRowRepo ?? "pgextwin/hypopg";
            var hypopgLatest = Release(tag, 500001, Commit,
                Required.Select(major => (JsonNode?)Package("hypopg", major, "1.4.6",
                    500100 + int.Parse(major), CurrentDigest, Commit,
                    origin: hypopgReleaseOrigin, repository: repoForUrl, tag: tag)).ToArray(),
                origin: hypopgReleaseOrigin,
                repository: omitRowRepo ? null : hypopgRowRepo,
                repositoryId: omitRowRepoId ? null : hypopgRowRepoId);

            var hypopgLegacyHistory = Release(OlderHypopg, 424739121,
                "edb355a78558aa0e848861de04ba6dd406117b18",
                [Package("hypopg", "15", "1.4.4", 679393427, OldDigest,
                    "771ef1c84db382d070b22d03c22be142f24c7fee",
                    origin: "legacy", repository: "pgextwin/hypopg", tag: OlderHypopg)],
                origin: "legacy", repository: "pgextwin/hypopg", repositoryId: 10L);

            var extensions = new JsonArray
            {
                new JsonObject
                {
                    ["extension"] = "hypopg",
                    ["origin"] = hypopgReleaseOrigin,
                    ["repositoryId"] = 10L,
                    ["latestReleaseTag"] = tag,
                    ["releases"] = new JsonArray { hypopgLegacyHistory, hypopgLatest }
                },
                new JsonObject
                {
                    ["extension"] = "wal2json",
                    ["origin"] = "legacy",
                    ["repositoryId"] = 20L,
                    ["latestReleaseTag"] = "v1",
                    ["releases"] = new JsonArray
                    {
                        Release("v1", 200001, Commit,
                            Required.Select(major => (JsonNode?)Package("wal2json", major, "1.0",
                                200100 + int.Parse(major), new string('b', 64), Commit,
                                origin: "legacy", repository: "pgextwin/wal2json", tag: "v1")).ToArray(),
                            origin: "legacy", repository: "pgextwin/wal2json", repositoryId: 20L)
                    }
                }
            };
            return new JsonObject
            {
                ["schemaVersion"] = SignedPublicCatalogFeed.Schema,
                ["catalogCommit"] = Commit,
                ["repository"] = "pgextwin/catalog",
                ["verificationLevel"] = "CATALOG_FEED_SIGNED_CLAIM_ONLY",
                ["extensionSignatureVerified"] = false,
                ["publicationAuthorized"] = false,
                ["installAuthorized"] = false,
                ["postgresqlMajors"] = JsonSerializer.SerializeToNode(Required),
                ["extensions"] = extensions
            };
        }

        IReadOnlyList<ReleasePins> SelectFrom(JsonObject obj, string major, string? ext = null, string? ver = null)
        {
            var root = JsonSerializer.SerializeToElement(obj);
            return SignedPublicCatalogFeed.SelectPins(root, PostgresqlFeedCohort.Parse(root), major, ext, ver);
        }

        void RejectFeed(JsonObject obj, string label)
        {
            var denied = false;
            try { SelectFrom(obj, "all"); }
            catch (InvalidDataException) { denied = true; }
            check(denied, label);
        }

        var mixed = BuildMixedFeed();
        var bulk = SelectFrom(mixed, "all");
        var centralPins = bulk.Where(p => p.Extension == "hypopg").ToArray();
        var legacyPins = bulk.Where(p => p.Extension == "wal2json").ToArray();
        check(centralPins.Length == 4 &&
              centralPins.All(p => p.Tag == centralTag &&
                                   p.Repository == PinnedReleaseSelector.CentralRepository &&
                                   p.RepositoryId == centralRepoId),
            "B-1/B-2: mixed feed selects central OD-01 slash tag row from pgextwin/build");
        check(legacyPins.Length == 4 &&
              legacyPins.All(p => p.Tag == "v1" &&
                                  p.Repository == "pgextwin/wal2json" &&
                                  p.RepositoryId == 20L),
            "B-2: mixed feed retains legacy row repository pgextwin/<name>");

        var histPin = SelectFrom(mixed, "15", "hypopg", "1.4.4").Single();
        check(histPin.Tag == OlderHypopg &&
              histPin.Repository == "pgextwin/hypopg" &&
              histPin.RepositoryId == 10L,
            "B-2: legacy historical row on central-migrated extension keeps legacy repository");

        foreach (var badTag in new[]
        {
            "hypopg/../v1.4.6-windows.1",
            "../v1.4.6-windows.1",
            "hypopg/..",
            "hypopg/.",
            "hypopg/a/v1.4.6-windows.1",
            "wal2json/v1.4.6-windows.1",
            "hypopg/CON",
            "hypopg/v1.4.6-windows.0",
            "hypopg/not-od01",
            "v1.4.6-windows.1",
            "/v1.4.6-windows.1",
            "hypopg/"
        })
        {
            RejectFeed(BuildMixedFeed(hypopgLatestTag: badTag),
                "B-1: central row rejects unsafe or non-OD-01 tag: " + badTag);
        }

        RejectFeed(BuildMixedFeed(hypopgLatestTag: centralTag, hypopgReleaseOrigin: "legacy",
            hypopgRowRepo: "pgextwin/hypopg", hypopgRowRepoId: 10L),
            "B-1/B-2: explicit legacy row rejects OD-01 slash tag");
        RejectFeed(BuildMixedFeed(omitRowRepoId: true),
            "B-2: release row with repository but missing repositoryId fails closed");
        RejectFeed(BuildMixedFeed(omitRowRepo: true),
            "B-2: release row with repositoryId but missing repository fails closed");
        RejectFeed(BuildMixedFeed(hypopgRowRepoId: 999999L),
            "B-2: central repository with wrong repositoryId fails closed");
        RejectFeed(BuildMixedFeed(hypopgRowRepo: "evil/build", hypopgRowRepoId: centralRepoId),
            "B-2: unauthorized row repository fails closed");
        RejectFeed(BuildMixedFeed(hypopgRowRepo: "pgextwin/other", hypopgRowRepoId: 10L),
            "B-2: foreign pgextwin/<other> row repository fails closed");
    }

    private static async Task CheckFeedFetchAsync(byte[] complete, byte[] optional,
        Action<bool, string> check)
    {
        var commit = new string('a', 40);
        var tag = "catalog-feed-" + commit;
        const string stem = "catalog-latest";
        var bundle = "{}"u8.ToArray();

        using var handler = new FeedHandler();
        using var http = new HttpClient(handler);
        void QueuePair(byte[] feed)
        {
            var asset = stem + ".json";
            var tagged = Tagged + tag + "/" + asset;
            handler.Redirect(Latest + asset, tagged);
            handler.Redirect(tagged, Cdn + asset);
            handler.Bytes(Cdn + asset, feed);
            var bundleAsset = stem + ".sigstore.json";
            var taggedBundle = Tagged + tag + "/" + bundleAsset;
            handler.Redirect(taggedBundle, Cdn + bundleAsset);
            handler.Bytes(Cdn + bundleAsset, bundle);
        }

        QueuePair(optional);
        var fetched = await SignedPublicCatalogFeed.FetchFeedAsync(http);
        using var fetchedJson = JsonDocument.Parse(fetched.Feed);
        var cohort = PostgresqlFeedCohort.Parse(fetchedJson.RootElement);
        check(fetched.Tag == tag && fetched.Feed.SequenceEqual(optional) &&
              fetched.Bundle.SequenceEqual(bundle) && cohort.Optional == "19" && handler.Remaining == 0,
            "signed reader resolves the single latest v4 feed and pins the bundle to its tag");
        QueuePair(complete);
        fetched = await SignedPublicCatalogFeed.FetchFeedAsync(http);
        using var completeJson = JsonDocument.Parse(fetched.Feed);
        var completeCohort = PostgresqlFeedCohort.Parse(completeJson.RootElement);
        check(fetched.Tag == tag && fetched.Feed.SequenceEqual(complete) &&
              fetched.Bundle.SequenceEqual(bundle) && completeCohort.Optional is null && handler.Remaining == 0,
            "signed reader accepts the required-only v4 feed from latest");

        handler.Status(Latest + stem + ".json", HttpStatusCode.NotFound);
        var denied = false;
        try { await SignedPublicCatalogFeed.FetchFeedAsync(http); }
        catch (HttpRequestException) { denied = true; }
        check(denied && handler.Remaining == 0, "missing latest feed fails closed without searching elsewhere");

        var assetOnly = stem + ".json";
        var taggedOnly = Tagged + tag + "/" + assetOnly;
        handler.Redirect(Latest + assetOnly, taggedOnly);
        handler.Redirect(taggedOnly, Cdn + assetOnly);
        handler.Bytes(Cdn + assetOnly, optional);
        handler.Status(Tagged + tag + "/" + stem + ".sigstore.json", HttpStatusCode.NotFound);
        denied = false;
        try { await SignedPublicCatalogFeed.FetchFeedAsync(http); }
        catch (HttpRequestException) { denied = true; }
        check(denied && handler.Remaining == 0, "missing bundle for the pinned tag fails closed");

        var otherTag = "catalog-feed-" + new string('b', 40);
        handler.Redirect(Latest + assetOnly, taggedOnly);
        handler.Redirect(taggedOnly, Cdn + assetOnly);
        handler.Bytes(Cdn + assetOnly, optional);
        var bundleAssetOnly = stem + ".sigstore.json";
        handler.Redirect(Tagged + tag + "/" + bundleAssetOnly, Tagged + otherTag + "/" + bundleAssetOnly);
        denied = false;
        try { await SignedPublicCatalogFeed.FetchFeedAsync(http); }
        catch (InvalidDataException) { denied = true; }
        check(denied && handler.Remaining == 0, "bundle redirect to a different Release tag is rejected");

        var wrongCommit = JsonNode.Parse(optional)!.AsObject();
        wrongCommit["catalogCommit"] = new string('b', 40);
        QueuePair(JsonSerializer.SerializeToUtf8Bytes(wrongCommit));
        denied = false;
        try { await SignedPublicCatalogFeed.AcquireAsync("19", handler: handler); }
        catch (InvalidDataException ex) when (ex.Message.Contains("identity", StringComparison.Ordinal)) { denied = true; }
        check(denied && handler.Remaining == 0, "feed tag must match the claimed Catalog commit");

        var legacyV3Schema = JsonNode.Parse(complete)!.AsObject();
        legacyV3Schema["schemaVersion"] = "pgextwin-signed-catalog-zip-feed/v3";
        QueuePair(JsonSerializer.SerializeToUtf8Bytes(legacyV3Schema));
        denied = false;
        try { await SignedPublicCatalogFeed.AcquireAsync("18", handler: handler); }
        catch (InvalidDataException ex) when (ex.Message.Contains("schema", StringComparison.Ordinal)) { denied = true; }
        check(denied && handler.Remaining == 0, "a v3 feed is rejected");

        var unknownFutureSchema = JsonNode.Parse(complete)!.AsObject();
        unknownFutureSchema["schemaVersion"] = "pgextwin-signed-catalog-feed/v5";
        QueuePair(JsonSerializer.SerializeToUtf8Bytes(unknownFutureSchema));
        denied = false;
        try { await SignedPublicCatalogFeed.AcquireAsync("18", handler: handler); }
        catch (InvalidDataException ex) when (ex.Message.Contains("schema", StringComparison.Ordinal)) { denied = true; }
        check(denied && handler.Remaining == 0, "an unknown v5 feed schemaVersion fails closed");

        QueuePair(optional);
        denied = false;
        try { await SignedPublicCatalogFeed.AcquireAsync("15", "hypopg", "1.4.4", handler); }
        catch (InvalidDataException ex) when (ex.Message.Contains("Sigstore verification failed", StringComparison.Ordinal))
        { denied = true; }
        check(denied && handler.Remaining == 0, "invalid signature bundle fails before version selection");

        var tamperedFeed = JsonNode.Parse(optional)!.AsObject();
        var tamperedPackage = tamperedFeed["extensions"]![0]!["releases"]![1]!["packages"]![0]!;
        tamperedPackage["sha256"] = new string('e', 64);
        QueuePair(JsonSerializer.SerializeToUtf8Bytes(tamperedFeed));
        denied = false;
        try { await SignedPublicCatalogFeed.AcquireAsync("15", handler: handler); }
        catch (InvalidDataException ex) when (ex.Message.Contains("Sigstore verification failed", StringComparison.Ordinal))
        { denied = true; }
        check(denied && handler.Remaining == 0, "tampered published feed bytes fail Sigstore verification before selection");

        await CheckRealBundleAsync(check);
    }

    // Real published v4 feed and Sigstore bundle from catalog-feed-40d8e5a8a9ae3251a5ad8bf7fb77445048e4c6e1.
    private static async Task CheckRealBundleAsync(Action<bool, string> check)
    {
        const string realTag = "catalog-feed-40d8e5a8a9ae3251a5ad8bf7fb77445048e4c6e1";
        var fixtureDir = Path.Combine(AppContext.BaseDirectory, "fixtures");
        var realFeed = await File.ReadAllBytesAsync(Path.Combine(fixtureDir, "catalog-latest.json"));
        var realBundle = await File.ReadAllBytesAsync(Path.Combine(fixtureDir, "catalog-latest.sigstore.json"));

        async Task<SignedPublicCatalogFeed.Selection> AcquireRealAsync(
            byte[] feedBytes, byte[] bundleBytes, string pg = "15", string? ext = "hypopg", string? ver = "1.4.6")
        {
            using var handler = new FeedHandler();
            const string asset = "catalog-latest.json";
            var tagged = Tagged + realTag + "/" + asset;
            handler.Redirect(Latest + asset, tagged);
            handler.Redirect(tagged, Cdn + asset);
            handler.Bytes(Cdn + asset, feedBytes);
            const string bundleAsset = "catalog-latest.sigstore.json";
            var taggedBundle = Tagged + realTag + "/" + bundleAsset;
            handler.Redirect(taggedBundle, Cdn + bundleAsset);
            handler.Bytes(Cdn + bundleAsset, bundleBytes);
            var selection = await SignedPublicCatalogFeed.AcquireAsync(pg, ext, ver, handler: handler);
            if (handler.Remaining != 0) throw new InvalidOperationException("unused queued exchanges");
            return selection;
        }

        var selected = await AcquireRealAsync(realFeed, realBundle);
        var pin = selected.Pins.Single();
        check(Identity(pin) == ("hypopg", "15", LatestHypopg,
                "hypopg-1.4.6-pg15-windows-x64.zip", CurrentDigest, 843579445),
            "real signed v4 feed and bundle verify and select the published HypoPG pin");

        var allSelected = await AcquireRealAsync(realFeed, realBundle, pg: "all", ext: null, ver: null);
        var pgTextsearchMajors = allSelected.Pins.Where(p => p.Extension == "pg_textsearch").Select(p => p.PgMajor).Order(StringComparer.Ordinal).ToArray();
        var timescaleMajors = allSelected.Pins.Where(p => p.Extension == "timescaledb").Select(p => p.PgMajor).Order(StringComparer.Ordinal).ToArray();
        check(allSelected.Pins.Select(p => p.Extension).Distinct(StringComparer.Ordinal).Count() == 50 &&
              pgTextsearchMajors.SequenceEqual(["17", "18", "19"]) &&
              timescaleMajors.SequenceEqual(["16", "17", "18"]),
            "real signed v4 feed includes all 50 extensions including partial cohorts pg_textsearch (PG17-19) and timescaledb (PG16-18)");

        var tamperedFeed = realFeed.ToArray();
        var digestAt = Encoding.ASCII.GetString(tamperedFeed).IndexOf(CurrentDigest, StringComparison.Ordinal);
        tamperedFeed[digestAt] = (byte)'6';
        var denied = false;
        try { await AcquireRealAsync(tamperedFeed, realBundle); }
        catch (InvalidDataException ex) when (ex.Message.Contains("Sigstore verification failed", StringComparison.Ordinal))
        { denied = true; }
        check(denied, "one-byte tampering of a really signed v4 feed fails Sigstore verification");

        var tamperedBundle = realBundle.ToArray();
        tamperedBundle[tamperedBundle.Length / 2] ^= 0x01;
        denied = false;
        try { await AcquireRealAsync(realFeed, tamperedBundle); }
        catch (InvalidDataException ex) when (ex.Message.Contains("Sigstore verification failed", StringComparison.Ordinal))
        { denied = true; }
        check(denied, "one-byte tampering of the real v4 Sigstore bundle fails verification");
    }

    private sealed class FeedHandler : HttpMessageHandler
    {
        private readonly Queue<(Uri Request, HttpResponseMessage Response)> exchanges = new();
        internal int Remaining => exchanges.Count;

        internal void Status(string url, HttpStatusCode status) =>
            exchanges.Enqueue((new Uri(url), new HttpResponseMessage(status)));

        internal void Redirect(string url, string target) =>
            exchanges.Enqueue((new Uri(url), new HttpResponseMessage(HttpStatusCode.Redirect)
                { Headers = { Location = new Uri(target) } }));

        internal void Bytes(string url, byte[] bytes) =>
            exchanges.Enqueue((new Uri(url), new HttpResponseMessage(HttpStatusCode.OK)
                { Content = new ByteArrayContent(bytes) }));

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            if (!exchanges.TryDequeue(out var exchange) || request.Method != HttpMethod.Get ||
                request.RequestUri != exchange.Request)
                throw new InvalidOperationException("Unexpected signed feed GET " + request.RequestUri);
            return Task.FromResult(exchange.Response);
        }
    }

    private static (string, string, string, string, string, long) Identity(ReleasePins pin) =>
        (pin.Extension, pin.PgMajor, pin.Tag, pin.AssetName, pin.AssetSha256, pin.AssetIds[pin.AssetName]);

    private static JsonObject Release(string tag, long id, string admission, JsonNode?[] packages,
        string origin = "legacy", string? repository = null, long? repositoryId = null)
    {
        var obj = new JsonObject
        {
            ["origin"] = origin,
            ["releaseTag"] = tag,
            ["releaseId"] = id,
            ["admission"] = new JsonObject { ["catalogCommit"] = admission },
            ["packages"] = new JsonArray(packages)
        };
        if (repository is not null) obj["repository"] = repository;
        if (repositoryId is not null) obj["repositoryId"] = repositoryId.Value;
        return obj;
    }

    private static JsonObject Package(string name, string major, string version, long id, string sha, string source,
        string origin = "legacy", string? repository = null, string? tag = null)
    {
        var asset = name + "-" + version + "-pg" + major + "-windows-x64.zip";
        var repo = repository ?? (origin == "central" ? PinnedReleaseSelector.CentralRepository : "pgextwin/" + name);
        var relTag = tag ?? "v1";
        return new JsonObject
        {
            ["origin"] = origin,
            ["pgMajor"] = major,
            ["version"] = version,
            ["asset"] = asset,
            ["assetId"] = id,
            ["downloadUrl"] = $"https://github.com/{repo}/releases/download/{relTag}/{asset}",
            ["sha256"] = sha,
            ["zipProfile"] = "standard",
            ["license"] = new JsonObject
            {
                ["name"] = "PostgreSQL",
                ["evidenceUrls"] = new JsonArray($"https://github.com/pgextwin/{name}/blob/{source}/LICENSE")
            },
            ["upstreamVerification"] = new JsonObject
            {
                ["strength"] = origin == "central" ? "sigstore-attested" : "checksum-verified",
                ["method"] = origin == "central" ? "pgextwin-central-ci" : "pgextwin-legacy-ci"
            }
        };
    }

    private static async Task CheckZipDigestAsync(ReleasePins pin, Action<bool, string> check)
    {
        var output = Directory.CreateTempSubdirectory("pgextwin-feed-");
        try
        {
            using var handler = new FeedHandler();
            var browserUrl = $"https://github.com/pgextwin/{pin.Extension}/releases/download/{pin.Tag}/{pin.AssetName}";
            handler.Redirect(browserUrl, Cdn + pin.AssetName);
            handler.Bytes(Cdn + pin.AssetName, [0x50, 0x4b, 0x03, 0x04, 0x00]);
            using var browser = new PinnedBrowserDownloader(handler);
            var denied = false;
            try { await browser.DownloadAsync(pin, output.FullName); }
            catch (InvalidDataException ex) when (ex.Message.Contains("SHA256", StringComparison.Ordinal))
            { denied = true; }
            check(denied && handler.Remaining == 0 && !output.EnumerateFileSystemInfos().Any(),
                "historical ZIP digest mismatch leaves no output and never selects a fallback");
        }
        finally { output.Delete(recursive: true); }
    }

    private static async Task CheckCliAsync(Action<bool, string> check)
    {
        var version = await InvokeCliAsync("--version");
        check(version.ExitCode == 0 && version.Output.Trim() == "0.8.2", "CLI reports 0.8.2");
        var help = await InvokeCliAsync("download", "--help");
        check(help.ExitCode == 0 && help.Error.Contains("--source pgextwin --pg MAJOR [--version EXACT]", StringComparison.Ordinal),
            "named internal help documents exact download");
        var bulk = await InvokeCliAsync("download-all", "--pg", "15", "--version", "1.4.4");
        check(bulk.ExitCode == 2 && bulk.Error.Contains("--version requires download ITEM --source pgextwin"),
            "internal bulk exact version is an input error before network");
        var fixedMode = await InvokeCliAsync("download-all", "--fixed", "--pg", "14");
        check(fixedMode.ExitCode == 2 && fixedMode.Error.Contains("Unknown option: --fixed"),
            "fixed PG14 retrieval is no longer accepted");
        var local = await InvokeCliAsync("download", "hypopg", "--source", "pgextwin", "--pg", "15",
            "--catalog-dir", ".", "--policy", "policy.json", "--policy-sha256", new string('a', 64));
        check(local.ExitCode == 2 && local.Error.Contains("Unexpected/duplicate --catalog-dir"),
            "download refuses local catalog policy options");
        var legacyExternal = await InvokeCliAsync("download-all", "--source", "external",
            "--extension", "postgis", "--pg", "15");
        check(legacyExternal.ExitCode == 2 && legacyExternal.Error.Contains("Unknown option: --extension"),
            "external item selection requires download ITEM");
        var all = await InvokeCliAsync("download", "hypopg", "--source", "pgextwin", "--pg", "all", "--version", "1.4.4");
        check(all.ExitCode == 2 && all.Error.Contains("download requires --pg MAJOR"),
            "internal named exact selection requires one major");

        var aka = await InvokeCliAsync("help", "download");
        check(aka.ExitCode == 0 && aka.Error == help.Error && aka.Output == help.Output,
            "help COMMAND matches COMMAND --help");
        var nested = await InvokeCliAsync("help", "verify", "external");
        var nestedFlag = await InvokeCliAsync("verify", "external", "-h");
        check(nested.ExitCode == 0 && nested.Error == nestedFlag.Error &&
            nested.Error.Contains("--ledger FILE", StringComparison.Ordinal),
            "nested verification help aliases match");
        var missing = await InvokeCliAsync("list", "--catalog-dir", "--format", "json");
        check(missing.ExitCode == 2 && missing.Output.Length == 0 &&
            missing.Error.Contains("Missing value for --catalog-dir", StringComparison.Ordinal),
            "a flag cannot become the value of the preceding flag");
        foreach (var shortFlag in new[] { "-h", "-V" })
        {
            var shortValue = await InvokeCliAsync("list", "--catalog-dir", shortFlag);
            check(shortValue.ExitCode == 2 && shortValue.Output.Length == 0 &&
                shortValue.Error.Contains("Missing value for --catalog-dir", StringComparison.Ordinal),
                "a recognized short flag cannot become a catalog path");
        }
        var blank = await InvokeCliAsync("search", "  ", "--catalog-dir", "not-read");
        check(blank.ExitCode == 2 && blank.Output.Length == 0 &&
            blank.Error.Contains("search requires a search term", StringComparison.Ordinal),
            "blank search term is rejected before catalog access");
        var minorDownload = await InvokeCliAsync("download", "wal2json", "--pg", "19.0");
        check(minorDownload.ExitCode == 2 && minorDownload.Output.Length == 0 &&
            minorDownload.Error.Contains("Invalid/duplicate --pg", StringComparison.Ordinal),
            "download still requires a major without a minor");

        var catalog = Directory.CreateTempSubdirectory("pgextwin-feed-list-");
        try
        {
            Directory.CreateDirectory(Path.Combine(catalog.FullName, "extensions"));
            File.WriteAllText(Path.Combine(catalog.FullName, "index.json"),
                JsonSerializer.Serialize(new { schemaVersion = 2, extensions = Names }));
            foreach (var name in Names)
            {
                object? row = name switch
                {
                    "wal2json" => new { available = true, asset = "wal2json-1.0-pg19-windows-x64.zip",
                        sha256 = new string('b', 64), downloadUrl =
                        "https://github.com/pgextwin/wal2json/releases/download/v1/wal2json-1.0-pg19-windows-x64.zip" },
                    "hypopg" => new { available = false },
                    _ => null
                };
                var pg = new Dictionary<string, object> { ["18"] = new { available = false } };
                if (row is not null) pg["19"] = row;
                File.WriteAllText(Path.Combine(catalog.FullName, "extensions", name + ".json"), JsonSerializer.Serialize(new
                {
                    schemaVersion = 2, name, repository = "pgextwin/" + name, architecture = "x64",
                    latest = new { releaseTag = "v1" }, upstream = new { version = "1.0" }, postgresql = pg
                }));
            }
            var listing = await InvokeCliAsync("list", "--catalog-dir", catalog.FullName, "--pg", "19", "--format", "json");
            check(listing.ExitCode == 0, "CLI lists available PG19 metadata: " + listing.Error);
            using var result = JsonDocument.Parse(listing.Output);
            var rows = result.RootElement.GetProperty("records").EnumerateArray().ToArray();
            check(rows.Length == 1 && rows[0].GetProperty("extension").GetString() == "wal2json",
                "CLI PG19 listing omits absent and explicitly unavailable rows");

            var minor = await InvokeCliAsync("list", "--catalog-dir", catalog.FullName, "--pg", "19.0", "--format", "json");
            check(minor.ExitCode == 0 && minor.Output == listing.Output,
                "listing by server version returns the same rows as the corresponding major");
            var search = await InvokeCliAsync("search", "  WAL2JSON  ", "--catalog-dir", catalog.FullName,
                "--pg", "19.0", "--format", "json");
            check(search.ExitCode == 0 && search.Output == listing.Output,
                "search trims the term and normalizes the minor without changing machine-readable output");
            var noMatch = await InvokeCliAsync("search", "does_not_exist", "--catalog-dir", catalog.FullName,
                "--pg", "19.0", "--format", "json");
            using var empty = JsonDocument.Parse(noMatch.Output);
            check(noMatch.ExitCode == 3 && empty.RootElement.GetProperty("records").GetArrayLength() == 0,
                "an empty result is still machine-readable and exits with code 3");

            var dashDir = catalog.CreateSubdirectory("-metadata");
            var dashRecords = dashDir.CreateSubdirectory("extensions");
            File.Copy(Path.Combine(catalog.FullName, "index.json"), Path.Combine(dashDir.FullName, "index.json"));
            foreach (var record in Directory.EnumerateFiles(Path.Combine(catalog.FullName, "extensions")))
                File.Copy(record, Path.Combine(dashRecords.FullName, Path.GetFileName(record)));
            var dashValue = await InvokeCliAtAsync(catalog.FullName, "list", "--catalog-dir", dashDir.Name,
                "--pg", "19", "--format", "json");
            check(dashValue.ExitCode == 0 && dashValue.Output == listing.Output,
                "a legitimate path with a leading dash is not confused with a known flag");
        }
        finally { catalog.Delete(recursive: true); }
    }

    private static Task<(int ExitCode, string Output, string Error)> InvokeCliAsync(params string[] args) =>
        InvokeCliAtAsync(null, args);

    private static async Task<(int ExitCode, string Output, string Error)> InvokeCliAtAsync(
        string? workingDirectory, params string[] args)
    {
        var info = new ProcessStartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        if (workingDirectory is not null) info.WorkingDirectory = workingDirectory;
        info.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "pgextwin.dll"));
        foreach (var arg in args) info.ArgumentList.Add(arg);
        using var process = Process.Start(info)!;
        var output = await process.StandardOutput.ReadToEndAsync();
        var error = await process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        return (process.ExitCode, output, error);
    }
}
