using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using PgExtWin.Cli;
using PgExtWin.Releases;

// TEST ONLY post-authenticated component fixture. The separate Python #1446
// bridge tests actual synthetic cryptography. This manually constructed typed
// Catalog is NOT authenticated and must never enter the production fetch or
// verification route; the actual V1Feed explicitly rejects its fixture marker.
// Every HTTP request here is answered by a closed in-memory handler, not a server.
internal static class FixtureListDownloadVerifyCandidateTests
{
    private const long FixtureCatalogId = 101;
    private const long FixtureBuildId = 102;
    private static string Digest(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));
    private static byte[] Zip(string asset)
    {
        using var memory = new MemoryStream();
        using (var archive = new ZipArchive(memory, ZipArchiveMode.Create, leaveOpen: true))
        {
            var entry = archive.CreateEntry("FIXTURE-ONLY.txt", CompressionLevel.NoCompression);
            using var f = entry.Open();
            f.Write(Encoding.UTF8.GetBytes("TEST ONLY " + asset));
        }
        return memory.ToArray();
    }

    private sealed class FixtureTransport(IReadOnlyDictionary<string, byte[]> payloads) : HttpMessageHandler
    {
        internal List<string> Requests { get; } = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            var uri = request.RequestUri?.AbsoluteUri ?? throw new InvalidDataException("Fixture URI missing");
            Requests.Add(uri);
            if (request.Method != HttpMethod.Get || !payloads.TryGetValue(uri, out var bytes))
                throw new InvalidDataException("Unexpected fixture request; no live transport");
            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) };
            response.Content.Headers.ContentType = new MediaTypeHeaderValue("application/zip");
            return Task.FromResult(response);
        }
    }


    // Test-only closed transport: observe the existing central 503 retry and
    // numeric asset-ID fallback without a live endpoint, token or key.
    private sealed class FixtureCentralFallbackTransport(string browserUrl, string apiUrl, byte[] bytes)
        : HttpMessageHandler
    {
        internal int BrowserRequests { get; private set; }
        internal int ApiRequests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            var uri = request.RequestUri?.AbsoluteUri;
            if (request.Method != HttpMethod.Get || request.Headers.Authorization is not null || request.Content is not null)
                throw new InvalidDataException("Unexpected fallback fixture request; no live transport");
            if (uri == browserUrl && BrowserRequests < 3 && ApiRequests == 0 && request.Headers.Accept.Count == 0)
            {
                BrowserRequests++;
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            }
            if (uri == apiUrl && BrowserRequests == 3 && ApiRequests == 0 &&
                request.Headers.Accept.Count == 1 && request.Headers.Accept.Single().MediaType == "application/octet-stream")
            {
                ApiRequests++;
                var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) };
                response.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
                return Task.FromResult(response);
            }
            throw new InvalidDataException("Unexpected fallback fixture sequence; no live transport");
        }
    }

    private static async Task ObserveCentralFallbackAsync(string parent, V1Catalog catalog,
        V1Item pinned, byte[] bytes, Action<bool,string> check)
    {
        var directory = Path.Combine(parent, "central-fallback");
        Directory.CreateDirectory(directory);
        // Fixture IDs and asset path from CreateFixture, not production IDs.
        var api = "https://api.github.com/repos/" + pinned.Repository + "/releases/assets/" +
            pinned.AssetId!.Value.ToString(CultureInfo.InvariantCulture);
        var transport = new FixtureCentralFallbackTransport(pinned.DownloadUrl, api, bytes);
        using var downloader = new PinnedBrowserDownloader(FixtureBuildId, transport);
        var receipt = await downloader.DownloadAsync(pinned.Pin(catalog.Commit), directory, CancellationToken.None);

        check(transport.BrowserRequests == 3 && transport.ApiRequests == 1,
              "actual central fixture: three 503 responses then one exact pinned numeric API asset request");
        check(receipt.RepositoryId == pinned.RepositoryId && receipt.ReleaseId == pinned.ReleaseId &&
              receipt.AssetId == pinned.AssetId && receipt.Size == pinned.Bytes &&
              receipt.Sha256 == pinned.Sha256 && receipt.VerificationLevel == "INTEGRITY_ONLY",
              "actual fallback fixture receipt retains original pin identities and integrity-only level");
        var original = Path.Combine(directory, pinned.AssetName);
        check(Path.GetFullPath(receipt.FilePath) == Path.GetFullPath(original) &&
              File.ReadAllBytes(original).SequenceEqual(bytes),
              "actual fallback fixture preserves the original bytes at the canonical filename");
        check(Directory.EnumerateFileSystemEntries(directory).SequenceEqual([original]),
              "actual fallback fixture leaves only the original file, not a partial transfer");
        HttpsPinVerifier.VerifyBytes(File.ReadAllBytes(original), pinned.Bytes, pinned.Sha256,
            pinned.AssetName, pinned.ZipProfile);
    }

    // Closed in-memory redirect fixture; no socket, live request or credential.
    private sealed class FixtureCentralRedirectTransport(string browserUrl, string location,
        byte[] bytes, bool allowSecond) : HttpMessageHandler
    {
        internal List<string> Requests { get; } = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            var uri = request.RequestUri?.AbsoluteUri ?? throw new InvalidDataException("Fixture URI missing");
            Requests.Add(uri);
            if (request.Method != HttpMethod.Get || request.Headers.Authorization is not null ||
                request.Content is not null || request.Headers.Accept.Count != 0)
                throw new InvalidDataException("Unexpected redirect fixture request; no live transport");
            if (Requests.Count == 1 && uri == browserUrl)
            {
                var redirect = new HttpResponseMessage(HttpStatusCode.Redirect);
                redirect.Headers.Location = new Uri(location);
                return Task.FromResult(redirect);
            }
            if (allowSecond && Requests.Count == 2 && uri == location)
            {
                var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) };
                response.Content.Headers.ContentType = new MediaTypeHeaderValue("application/zip");
                return Task.FromResult(response);
            }
            throw new InvalidDataException("Unexpected redirect fixture sequence; no live transport");
        }
    }

    private static async Task ObserveCentralRedirectAsync(string parent, V1Catalog catalog,
        V1Item pinned, byte[] bytes, Action<bool,string> check)
    {
        const string allowed = "https://release-assets.githubusercontent.com/fixture-only/asset.zip";
        const string rejected = "https://untrusted.invalid/fixture-only/asset.zip";
        var goodDir = Path.Combine(parent,"central-redirect-allowed");
        var badDir = Path.Combine(parent,"central-redirect-rejected");
        Directory.CreateDirectory(goodDir);
        Directory.CreateDirectory(badDir);
        var good = new FixtureCentralRedirectTransport(pinned.DownloadUrl,allowed,bytes,true);
        using (var downloader = new PinnedBrowserDownloader(FixtureBuildId,good))
        {
            var receipt = await downloader.DownloadAsync(pinned.Pin(catalog.Commit),goodDir,CancellationToken.None);
            check(good.Requests.SequenceEqual([pinned.DownloadUrl,allowed]),
                "actual central redirect fixture follows one allowed CDN hop only");
            var final = Path.Combine(goodDir,pinned.AssetName);
            check(receipt.RepositoryId==pinned.RepositoryId && receipt.ReleaseId==pinned.ReleaseId &&
                receipt.AssetId==pinned.AssetId && receipt.Sha256==pinned.Sha256 &&
                receipt.Size==pinned.Bytes && receipt.VerificationLevel=="INTEGRITY_ONLY" &&
                Path.GetFullPath(receipt.FilePath)==Path.GetFullPath(final) &&
                File.ReadAllBytes(final).SequenceEqual(bytes) &&
                Directory.EnumerateFileSystemEntries(goodDir).SequenceEqual([final]),
                "allowed redirect retains exact pinned bytes and identity, no partial output");
            HttpsPinVerifier.VerifyBytes(File.ReadAllBytes(final),pinned.Bytes,pinned.Sha256,
                pinned.AssetName,pinned.ZipProfile);
        }
        var bad = new FixtureCentralRedirectTransport(pinned.DownloadUrl,rejected,bytes,false);
        using (var downloader = new PinnedBrowserDownloader(FixtureBuildId,bad))
        {
            bool denied=false;
            try { _=await downloader.DownloadAsync(pinned.Pin(catalog.Commit),badDir,CancellationToken.None); }
            catch(InvalidDataException e) when(e.Message=="Untrusted original Release browser redirect")
            { denied=true; }
            check(denied && bad.Requests.SequenceEqual([pinned.DownloadUrl]),
                "actual off-allowlist redirect refused before requesting the redirected URL");
            check(!Directory.EnumerateFileSystemEntries(badDir).Any(),
                "refused redirect leaves no final or partial fixture output");
        }
    }

    private static (V1Catalog Catalog, Dictionary<string, byte[]> Assets) CreateFixture()
    {
        var assets = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        var rows = new List<V1Item>();
        void Add(string name, string origin, int? pg, string version, long? repoId, long? releaseId, long? assetId, string? repo, string host)
        {
            var suffix = pg is int major
                ? "-pg" + major.ToString(CultureInfo.InvariantCulture) + "-windows-x64.zip"
                : "-windows.zip";
            var asset = name + "-v" + version + suffix;
            var tag = origin == "central" ? name + "/v" + version + "-windows.1" : "v" + version;
            var url = repo is null
                ? "https://" + host + "/windows/" + version + "/" + asset
                : "https://github.com/" + repo + "/releases/download/" + tag + "/" + asset;
            var bytes = Zip(asset);
            assets.Add(url, bytes);
            rows.Add(new V1Item(name, "TEST ONLY " + name, "Synthetic fixture", origin == "standalone" ? "tools" : "extensions",
                origin, pg, "x64", "zip", "fixture-provider", [], version, 1, tag, asset, bytes.LongLength,
                Digest(bytes), url, "PostgreSQL", "standard", repo, repoId, releaseId, assetId));
        }
        foreach (var maj in new[] { 15, 16, 17, 18 })
            Add("route_example", "external", maj, "2.2", null, null, null, null, "repository.cybertec.at");
        Add("route_example", "central", 19, "2.3", FixtureBuildId, 13, 69, "pgextwin/build", "github.com");
        Add("tool_example", "standalone", null, "1.0", 103, 14, 50, "example/tools", "github.com");
        var commit = new string('a', 40);
        // Deliberately invalid on the production V1Feed; never save as a real
        // Catalog envelope or use as success evidence for actual pgextwin verify.
        var marker = Encoding.UTF8.GetBytes("""{"fixtureOnly":"NOT AN AUTHENTICATED CATALOG"}""");
        var catalog = new V1Catalog(commit, "catalog-feed-" + commit, Digest(marker), [15,16,17,18,19],
            rows.ToArray(), marker);
        return (catalog, assets);
    }

    private static async Task<string> StageFixtureAsync(string parent, string name, V1Catalog catalog,
        V1Item[] rows, FixtureTransport handler, string? requested, Action<bool,string> check, long fixtureBuildId = FixtureBuildId)
    {
        using var transaction = new AtomicOriginalBatchDirectory(parent, name);
        using var downloader = new PinnedBrowserDownloader(fixtureBuildId, handler);
        var stage = transaction.StageDirectory;
        foreach (var row in rows)
        {
            var folder = Path.Combine(stage, row.Slot, row.Architecture, row.Name);
            AtomicStageGuard.CreateOwnerOnlySubdirectory(stage, folder);
            var got = await downloader.DownloadAsync(row.Pin(catalog.Commit), folder, CancellationToken.None);
            check(got.Sha256 == row.Sha256 && got.Size == row.Bytes &&
                  got.RepositoryId == (row.RepositoryId ?? 0) && got.ReleaseId == (row.ReleaseId ?? 0) &&
                  got.AssetId == (row.AssetId ?? 0) && got.VerificationLevel == "INTEGRITY_ONLY",
                  "fixture actual downloader receipt matches exact typed pin");
            check(Path.GetFullPath(got.FilePath) == Path.GetFullPath(Path.Combine(folder, row.AssetName)),
                  "fixture actual downloader canonical output");
            HttpsPinVerifier.VerifyBytes(File.ReadAllBytes(got.FilePath), row.Bytes, row.Sha256, row.AssetName, row.ZipProfile);
        }
        File.WriteAllBytes(Path.Combine(stage,V1Feed.EnvelopeFile),catalog.Envelope);
        File.WriteAllBytes(Path.Combine(stage,"DOWNLOAD-INFO.json"),V1Program.WriteReceipt(catalog, rows, requested));
        return transaction.Commit();
    }

    private static V1Item[] CheckSavedFixtureComponents(string dir,V1Catalog catalog,Action<bool,string> check)
    {
        check(File.ReadAllBytes(Path.Combine(dir,V1Feed.EnvelopeFile)).SequenceEqual(catalog.Envelope),
              "fixture marker raw bytes preserved; not authenticated");
        using var receipt = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(dir,"DOWNLOAD-INFO.json")));
        var root = receipt.RootElement;
        check(root.GetProperty("schemaVersion").GetString() == "pgextwin.download.receipt/v1" &&
              root.GetProperty("catalogCommit").GetString() == catalog.Commit &&
              root.GetProperty("catalogSha256").GetString() == catalog.Sha256 &&
              root.GetProperty("verificationLevel").GetString() == "INTEGRITY_ONLY" &&
              !root.GetProperty("artifactSignatureVerified").GetBoolean() &&
              !root.GetProperty("executionAuthorized").GetBoolean() &&
              !root.GetProperty("publicationAuthorized").GetBoolean() &&
              !root.GetProperty("installAuthorized").GetBoolean(),
              "actual receipt serialization retains integrity-only authorities off in the fixture");
        var expected = catalog.Items.ToDictionary(x => x.RelativePath, StringComparer.Ordinal);
        var manifest = new HashSet<string>(StringComparer.Ordinal) { "DOWNLOAD-INFO.json", V1Feed.EnvelopeFile };
        var rows = new List<V1Item>();
        foreach (var raw in root.GetProperty("packages").EnumerateArray())
        {
            var relative = raw.GetProperty("relativePath").GetString()!;
            var pinned = V1Program.FindReceiptAsset(relative,expected,manifest);
            V1Program.VerifyReceiptRow(raw,pinned);
            var path = Path.Combine(dir,pinned.Slot,pinned.Architecture,pinned.Name,pinned.AssetName);
            check((File.GetAttributes(path) & FileAttributes.ReparsePoint) == 0,"fixture actual saved ZIP is not a link");
            HttpsPinVerifier.VerifyBytes(File.ReadAllBytes(path),pinned.Bytes,pinned.Sha256,pinned.AssetName,pinned.ZipProfile);
            rows.Add(pinned);
        }
        check(root.GetProperty("assetCount").GetInt32()==rows.Count,
              "fixture actual receipt item count");
        var files = Directory.EnumerateFiles(dir,"*",SearchOption.AllDirectories)
             .Select(path=>Path.GetRelativePath(dir,path).Replace(Path.DirectorySeparatorChar,'/')).ToHashSet(StringComparer.Ordinal);
        check(files.SetEquals(manifest),"fixture actual saved batch contains exactly receipt, marker and original files");
        return rows.ToArray();
    }

    private static void Denies(Action body, string name, Action<bool,string> check)
    {
        try { body(); }
        catch (InvalidDataException) { check(true,name);return; }
        catch (IOException) { check(true,name);return; }
        check(false,name);
    }


#if PGEXTWIN_INSTALL_PLAN
    // TEST ONLY: the existing closed post-authentication fixture path now supplies
    // the exact bytes consumed by the separately guarded Windows native executor.
    // This is not the signed production CLI path; no trust policy is replaced.
    internal static async Task<VerifiedWindowsApplyInput> DownloadForNativeFixtureAsync(
        TargetIdentity target, V1Item item, InstallGrant syntheticGrant, byte[] fixtureZip,
        Action<bool,string> check)
    {
        var marker = Encoding.UTF8.GetBytes("""{"fixtureOnly":"NOT AN AUTHENTICATED CATALOG"}""");
        var commit = new string('b',40);
        var catalog = new V1Catalog(commit,"catalog-feed-"+commit,Digest(marker),[15,16,17,18,19],[item],marker);
        V1Feed.CheckCanonicalMappings(catalog.Items);
        var pg=target.Major.ToString(CultureInfo.InvariantCulture);
        var listed=V1Program.Choose(V1Program.Parse(["list","--pg",pg,"--origin","central"]),catalog);
        var selected=V1Program.Choose(V1Program.Parse(["download",item.Name,"--pg",pg]),catalog);
        check(listed.SequenceEqual([item]) && selected.SequenceEqual(listed),
            "connected native fixture synthetic inventory list and download select identical release asset");
        bool markerDenied=false;
        try { _=await V1Feed.VerifyEnvelopeAsync(marker,(FixtureCatalogId,FixtureBuildId),CancellationToken.None,offline:true); }
        catch(InvalidDataException) { markerDenied=true; }
        catch(V1Error e) when(e.Exit==5) { markerDenied=true; }
        check(markerDenied,"connected native fixture still rejected by production envelope authentication");
        var parent=Directory.CreateTempSubdirectory("pgextwin-native-download-fixture-").FullName;
        try
        {
            var transport=new FixtureTransport(new Dictionary<string,byte[]>(StringComparer.Ordinal)
                { [item.DownloadUrl]=fixtureZip });
            var bundle=await StageFixtureAsync(parent,"original",catalog,selected,transport,item.Name,check,item.RepositoryId ?? FixtureBuildId);
            check(transport.Requests.SequenceEqual([item.DownloadUrl]),
                "connected native fixture uses exactly one local closed download transport response");
            var verified=CheckSavedFixtureComponents(bundle,catalog,check);
            string[] installArgs=["install",item.Name,"--version",item.Version,
                "--revision",item.PackagingRevision.ToString(CultureInfo.InvariantCulture),
                "--pg-config",Path.Combine(target.Root,"bin","pg_config.exe"),"--bundle",bundle,
                "--offline","--apply","--json"];
            if(item.PackagingRevision>1) installArgs=[..installArgs,"--replace"];
            var args=InstallCandidate.Parse(installArgs);
            var installItem=InstallCandidate.Choose(args,target,verified);
            check(args.Apply && args.Offline && args.Replace==(item.PackagingRevision>1) && installItem==item,
                "connected native fixture install parser binds the exact verified download row");
            var originalPath=Path.Combine(bundle,installItem.Slot,installItem.Architecture,installItem.Name,installItem.AssetName);
            var original=await InstallCandidate.ReadFileBounded(originalPath,checked((int)item.Bytes),CancellationToken.None);
            HttpsPinVerifier.VerifyBytes(original,item.Bytes,item.Sha256,item.AssetName,item.ZipProfile);
            check(original.SequenceEqual(fixtureZip),"connected native fixture actual final local ZIP bytes match inventory SHA and size");
            return VerifiedWindowsApplyInput.Prepare(target,installItem,syntheticGrant,original);
        }
        finally
        {
            AtomicStageGuard.RestoreWritablePermissions(parent,writableFiles:true);
            Directory.Delete(parent,recursive:true);
        }
    }
#endif


#if !PGEXTWIN_INSTALL_PLAN
    // Read-only public-safe roster projection from #1581:
    // buildManifests (63 source entries) supplies the input rows;
    // independently frozen #1096 matrixRows supplies expected central slot keys.
    // Version, URL, IDs, ZIP content and hashes below are SYNTHETIC only.
    private const string RosterFixtureBuild = """
anon:15,16,17,18,19
credcheck:15,16,17,18,19
duckdb_fdw:15,16,17,18,19
h3:15,16,17,18,19
http:15,16,17,18,19
hypopg:15,16,17,18,19
index_advisor:15,16,17,18,19
ip4r:15,16,17,18,19
odbc_fdw:15,16,17,18,19
orafce:15,16,17,18,19
pg_background:15,16,17,18,19
pg_bigm:15,16,17,18,19
pg_bulkload:18
pg_cron:15,16,17,18,19
pg_dbms_metadata:15,16,17,18,19
pg_failover_slots:15,16,17,18
pg_hint_plan:15,16,17,18,19
pg_incremental:15,16,17,18,19
pg_ivm:15,16,17,18,19
pg_jobmon:15,16,17,18,19
pg_partman:15,16,17,18,19
pg_permissions:15,16,17,18,19
pg_profile:15,16,17,18,19
pg_qualstats:15,16,17,18,19
pg_repack:15,16,17,18,19
pg_show_plans:15,16,17,18,19
pg_squeeze:15,16,17,18,19
pg_stat_monitor:15,16,17,18,19
pg_statviz:15,16,17,18,19
pg_store_plans:15,16,17,18
pg_textsearch:17,18,19
pg_tle:15,16,17,18,19
pg_track_settings:15,16,17,18,19
pg_variables:15,16,17,18
pg_wait_sampling:15,16,17,18,19
pgaudit:15,16,17,18,19
pgbouncer_fdw:15,16,17,18,19
pgfaceting:15,16,17,18,19
pgfr_analyze:15,16,17,18
pgfr_record:15,16,17,18
pglogical:15,16,17,18,19
pgmq:15,16,17,18,19
pgq:15,16,17,18,19
pgsentinel:15,16,17,18,19
pgtap:15,16,17,18,19
pgtt:15,16,17,18,19
pguint:15,16,17,18,19
plan_filter:15,16,17,18
pldebugger:15,16,17,18,19
pllua:16
plpgsql_check:15,16,17,18,19
powa:15,16,17,18,19
q3c:15,16,17,18,19
roaringbitmap:15,16,17,18,19
rum:15,16,17,18,19
safeupdate:15,16,17,18,19
set_user:15,16,17,18,19
system_stats:15,16,17,18,19
tdigest:15,16,17,18,19
timescaledb:16,17,18
timeseries:15,16,17,18
vector:15,16,17,18,19
wal2json:15,16,17,18,19
""";
    private const string RosterFixtureExpected = """
anon|15
anon|16
anon|17
anon|18
anon|19
credcheck|15
credcheck|16
credcheck|17
credcheck|18
credcheck|19
duckdb_fdw|15
duckdb_fdw|16
duckdb_fdw|17
duckdb_fdw|18
duckdb_fdw|19
h3|15
h3|16
h3|17
h3|18
h3|19
http|15
http|16
http|17
http|18
http|19
hypopg|15
hypopg|16
hypopg|17
hypopg|18
hypopg|19
index_advisor|15
index_advisor|16
index_advisor|17
index_advisor|18
index_advisor|19
ip4r|15
ip4r|16
ip4r|17
ip4r|18
ip4r|19
odbc_fdw|15
odbc_fdw|16
odbc_fdw|17
odbc_fdw|18
odbc_fdw|19
orafce|15
orafce|16
orafce|17
orafce|18
orafce|19
pg_background|15
pg_background|16
pg_background|17
pg_background|18
pg_background|19
pg_bigm|15
pg_bigm|16
pg_bigm|17
pg_bigm|18
pg_bigm|19
pg_bulkload|18
pg_cron|15
pg_cron|16
pg_cron|17
pg_cron|18
pg_cron|19
pg_dbms_metadata|15
pg_dbms_metadata|16
pg_dbms_metadata|17
pg_dbms_metadata|18
pg_dbms_metadata|19
pg_failover_slots|15
pg_failover_slots|16
pg_failover_slots|17
pg_failover_slots|18
pg_hint_plan|15
pg_hint_plan|16
pg_hint_plan|17
pg_hint_plan|18
pg_hint_plan|19
pg_incremental|15
pg_incremental|16
pg_incremental|17
pg_incremental|18
pg_incremental|19
pg_ivm|15
pg_ivm|16
pg_ivm|17
pg_ivm|18
pg_ivm|19
pg_jobmon|15
pg_jobmon|16
pg_jobmon|17
pg_jobmon|18
pg_jobmon|19
pg_partman|15
pg_partman|16
pg_partman|17
pg_partman|18
pg_partman|19
pg_permissions|15
pg_permissions|16
pg_permissions|17
pg_permissions|18
pg_permissions|19
pg_profile|15
pg_profile|16
pg_profile|17
pg_profile|18
pg_profile|19
pg_qualstats|15
pg_qualstats|16
pg_qualstats|17
pg_qualstats|18
pg_qualstats|19
pg_repack|15
pg_repack|16
pg_repack|17
pg_repack|18
pg_repack|19
pg_show_plans|15
pg_show_plans|16
pg_show_plans|17
pg_show_plans|18
pg_show_plans|19
pg_squeeze|15
pg_squeeze|16
pg_squeeze|17
pg_squeeze|18
pg_squeeze|19
pg_stat_monitor|15
pg_stat_monitor|16
pg_stat_monitor|17
pg_stat_monitor|18
pg_stat_monitor|19
pg_statviz|15
pg_statviz|16
pg_statviz|17
pg_statviz|18
pg_statviz|19
pg_store_plans|15
pg_store_plans|16
pg_store_plans|17
pg_store_plans|18
pg_textsearch|17
pg_textsearch|18
pg_textsearch|19
pg_tle|15
pg_tle|16
pg_tle|17
pg_tle|18
pg_tle|19
pg_track_settings|15
pg_track_settings|16
pg_track_settings|17
pg_track_settings|18
pg_track_settings|19
pg_variables|15
pg_variables|16
pg_variables|17
pg_variables|18
pg_wait_sampling|15
pg_wait_sampling|16
pg_wait_sampling|17
pg_wait_sampling|18
pg_wait_sampling|19
pgaudit|15
pgaudit|16
pgaudit|17
pgaudit|18
pgaudit|19
pgbouncer_fdw|15
pgbouncer_fdw|16
pgbouncer_fdw|17
pgbouncer_fdw|18
pgbouncer_fdw|19
pgfaceting|15
pgfaceting|16
pgfaceting|17
pgfaceting|18
pgfaceting|19
pgfr_analyze|15
pgfr_analyze|16
pgfr_analyze|17
pgfr_analyze|18
pgfr_record|15
pgfr_record|16
pgfr_record|17
pgfr_record|18
pglogical|15
pglogical|16
pglogical|17
pglogical|18
pglogical|19
pgmq|15
pgmq|16
pgmq|17
pgmq|18
pgmq|19
pgq|15
pgq|16
pgq|17
pgq|18
pgq|19
pgsentinel|15
pgsentinel|16
pgsentinel|17
pgsentinel|18
pgsentinel|19
pgtap|15
pgtap|16
pgtap|17
pgtap|18
pgtap|19
pgtt|15
pgtt|16
pgtt|17
pgtt|18
pgtt|19
pguint|15
pguint|16
pguint|17
pguint|18
pguint|19
plan_filter|15
plan_filter|16
plan_filter|17
plan_filter|18
pldebugger|15
pldebugger|16
pldebugger|17
pldebugger|18
pldebugger|19
pllua|16
plpgsql_check|15
plpgsql_check|16
plpgsql_check|17
plpgsql_check|18
plpgsql_check|19
powa|15
powa|16
powa|17
powa|18
powa|19
q3c|15
q3c|16
q3c|17
q3c|18
q3c|19
roaringbitmap|15
roaringbitmap|16
roaringbitmap|17
roaringbitmap|18
roaringbitmap|19
rum|15
rum|16
rum|17
rum|18
rum|19
safeupdate|15
safeupdate|16
safeupdate|17
safeupdate|18
safeupdate|19
set_user|15
set_user|16
set_user|17
set_user|18
set_user|19
system_stats|15
system_stats|16
system_stats|17
system_stats|18
system_stats|19
tdigest|15
tdigest|16
tdigest|17
tdigest|18
tdigest|19
timescaledb|16
timescaledb|17
timescaledb|18
timeseries|15
timeseries|16
timeseries|17
timeseries|18
vector|15
vector|16
vector|17
vector|18
vector|19
wal2json|15
wal2json|16
wal2json|17
wal2json|18
wal2json|19
""";

    private static async Task RunRosterHybridAsync(Action<bool,string> check)
    {
        var (seed, assets) = CreateFixture();
        var rows = seed.Items.ToList();
        int ordinal=0;
        foreach(var line in RosterFixtureBuild.Split('\n',StringSplitOptions.RemoveEmptyEntries))
        {
            var fields=line.Split(':');
            var name=fields[0];
            foreach(var majorText in fields[1].Split(','))
            {
                var pg=int.Parse(majorText,CultureInfo.InvariantCulture);
                const string version="0.0.1";
                var tag=name+"/v"+version+"-windows.1";
                var asset=name+"-v"+version+"-pg"+majorText+"-windows-x64.zip";
                var url="https://github.com/pgextwin/build/releases/download/"+tag+"/"+asset;
                var zip=Zip(asset);
                assets.Add(url,zip);
                rows.Add(new V1Item(name,"TEST ONLY "+name,"Synthetic roster",
                    "extensions","central",pg,"x64","zip","fixture-provider",[],version,1,tag,asset,
                    zip.LongLength,Digest(zip),url,"PostgreSQL","standard","pgextwin/build",
                    FixtureBuildId,10000+ordinal,20000+ordinal));
                ordinal++;
            }
        }
        var catalog=new V1Catalog(seed.Commit,seed.Tag,seed.Sha256,seed.Majors,rows.ToArray(),seed.Envelope);
        V1Feed.CheckCanonicalMappings(catalog.Items);
        static string SlotKey(V1Item r) => r.Name+"|"+r.PgMajor!.Value.ToString(CultureInfo.InvariantCulture);
        var expected=RosterFixtureExpected.Split('\n',StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.Ordinal);
        var central=V1Program.Choose(V1Program.Parse(["list","--origin","central","--pg","all"]),catalog)
            .Where(r=>r.Name!="route_example").ToArray();
        check(central.Length==296 && expected.Count==296 && central.Select(SlotKey).ToHashSet(StringComparer.Ordinal).SetEquals(expected) &&
            central.Select(r=>r.Name).Distinct(StringComparer.Ordinal).Count()==63,
            "production selector all 296 synthetic central roster keys match independent frozen matrix");
        foreach(var row in central)
        {
            var selected=V1Program.Choose(V1Program.Parse(["download",row.Name,"--pg",row.PgMajor!.Value.ToString(CultureInfo.InvariantCulture)]),catalog);
            if(selected.Length!=1 || selected[0]!=row) throw new InvalidDataException("Roster fixture ordinary select disagrees.");
        }
        check(true,"ordinary specified PostgreSQL major selection matches each frozen roster slot");
        foreach(var pg in new[]{15,16,17,18,19})
        {
            var suffix="|"+pg.ToString(CultureInfo.InvariantCulture);
            var selected=V1Program.Choose(V1Program.Parse(["list","--pg",pg.ToString(CultureInfo.InvariantCulture),"--origin","central"]),catalog)
                .Where(r=>r.Name!="route_example").Select(SlotKey).ToHashSet(StringComparer.Ordinal);
            if(!selected.SetEquals(expected.Where(k=>k.EndsWith(suffix,StringComparison.Ordinal)))) throw new InvalidDataException("Roster fixture PG selector disagrees.");
        }
        check(true,"all five PG-specific list selections equal independent roster subsets");
        var bulk=V1Program.Choose(V1Program.Parse(["download","--all","--origin","all","--pg","all","--arch","all"]),catalog);
        check(bulk.Length==302 && bulk.Count(r=>r.Origin=="central")==297 &&
            bulk.Count(r=>r.Origin=="external")==4 && bulk.Count(r=>r.Origin=="standalone")==1 &&
            bulk.Where(r=>r.Origin=="central" && r.Name!="route_example").Select(SlotKey).ToHashSet(StringComparer.Ordinal).SetEquals(expected),
            "bulk 296 central roster plus six explicitly synthetic hybrid routing rows");
        bool markerDenied=false;
        try { _=await V1Feed.VerifyEnvelopeAsync(catalog.Envelope,(FixtureCatalogId,FixtureBuildId),CancellationToken.None,offline:true); }
        catch(InvalidDataException){markerDenied=true;}
        catch(V1Error e) when(e.Exit==5){markerDenied=true;}
        check(markerDenied,"296 roster fixture is not an authenticated production feed");
        var parent=Directory.CreateTempSubdirectory("pgextwin-hybrid-roster-fixture-").FullName;
        try
        {
            var transport=new FixtureTransport(assets);
            var dir=await StageFixtureAsync(parent,"all-closed-fixtures",catalog,bulk,transport,null,check);
            check(transport.Requests.SequenceEqual(bulk.Select(r=>r.DownloadUrl)),
                "bulk local fixture fetched exact signed-shape URLs once each, no other transport");
            var saved=CheckSavedFixtureComponents(dir,catalog,check);
            check(saved.SequenceEqual(bulk),"bulk saved receipt canonical paths, origins, IDs and SHA match all selected synthetic rows");
            check(saved.Where(r=>r.Origin=="central" && r.Name!="route_example").Select(SlotKey).ToHashSet(StringComparer.Ordinal).SetEquals(expected),
                "saved central fixture slots match independent matrix (not actual Release assets)");
            var ordinary=V1Program.Choose(V1Program.Parse(["download","route_example","--pg","18"]),catalog);
            check(ordinary.Length==1 && ordinary[0].Origin=="external","ordinary hybrid selects external for fixture PG18");
            var ordinaryTransport=new FixtureTransport(assets);
            var single=await StageFixtureAsync(parent,"ordinary-external",catalog,ordinary,ordinaryTransport,"route_example",check);
            check(ordinaryTransport.Requests.SequenceEqual(ordinary.Select(r=>r.DownloadUrl)) &&
                CheckSavedFixtureComponents(single,catalog,check).SequenceEqual(ordinary),
                "ordinary external fixture route and saved original match exactly");
        }
        finally
        {
            AtomicStageGuard.RestoreWritablePermissions(parent,writableFiles:true);
            Directory.Delete(parent,recursive:true);
        }
    }
#endif

    internal static async Task RunExactDownloadAsync(Action<bool,string> check)
    {
        var (catalog, assets) = CreateFixture();
        var parent = Directory.CreateTempSubdirectory("pgextwin-exact-contract-").FullName;
        try
        {
            var transport = new FixtureTransport(assets);
            using var dl = new PinnedBrowserDownloader(FixtureBuildId, transport);
            Task<(V1Item[] Items, string Output)> Fetch(string folder, params string[] args) =>
                V1Program.DownloadSelectedAsync(V1Program.Parse(["download", ..args, "--output", Path.Combine(parent,folder)]),
                    catalog, dl, CancellationToken.None);
            var ext = catalog.Items.Single(r => r.PgMajor == 18);
            var found = await Fetch("exact", ext.Name, "--version", "2.2", "--revision", "1", "--pg", "18", "--arch", "x64");
            check(found.Items.SequenceEqual([ext]) && transport.Requests.SequenceEqual([ext.DownloadUrl]),
                  "named exact external slot fetched only its signed URL");
            check(CheckSavedFixtureComponents(found.Output,catalog,check).SequenceEqual([ext]),
                  "saved exact asset bytes and receipt bind the listed slot");

            var latest = await Fetch("latest",ext.Name,"--pg","19");
            check(latest.Items.SequenceEqual(catalog.Items.Where(r => r.PgMajor == 19)) &&
                  latest.Items.Single().Version == "2.3", "unqualified named latest selection is unchanged");
            var bulk = await Fetch("all", "--all", "--origin","all","--pg","all","--arch","all");
            check(CheckSavedFixtureComponents(bulk.Output,catalog,check).SequenceEqual(catalog.Items) &&
                  bulk.Items.Length == 6, "all published PG majors and standalone survive latest bulk download");

            var before = Directory.GetFileSystemEntries(parent).Order().ToArray();
            var requestCount = transport.Requests.Count;
            foreach (var (pg,arch,version,revision,output) in new[] {
                ("19","x64","2.2","1","wrongpg"), ("18","x64","2.3","1","wrongversion"),
                ("18","x86","2.2","1","wrongarch"), ("18","x64","2.2","2","exact") })
            {
                bool refused=false;
                try { _=await Fetch(output,ext.Name,"--pg",pg,"--arch",arch,"--version",version,"--revision",revision); }
                catch(V1Error e) when(e.Exit==3 && e.Code=="no_match") { refused=true; }
                check(refused && transport.Requests.Count == requestCount &&
                      Directory.GetFileSystemEntries(parent).Order().SequenceEqual(before),
                      "mismatch creates no download, receipt or temporary output and does not overwrite");
            }
            check(CheckSavedFixtureComponents(found.Output,catalog,check).SequenceEqual([ext]),
                  "pre-existing successful output preserved byte-for-byte after mismatch");
            foreach(var tail in new string[][] { ["--version","2.2"], ["--revision","1"],
                    ["--version","2.2","--revision","01"], ["--version","2.2","--revision","0"] })
            {
                bool refused=false;
                try { _=V1Program.Parse(["download",ext.Name,"--pg","18",..tail]); }
                catch(V1Error e) when(e.Exit==2) { refused=true; }
                check(refused,"invalid or incomplete exact selector rejected by public parser");
            }
            var component=ext with { Aliases=[new("example_component","7.1")] };
            var withAlias=catalog with { Items=[component] };
            V1Item[] Alias(string v) => V1Program.Choose(V1Program.Parse(["download","example_component",
                "--pg","18","--version",v,"--revision","1"]),withAlias);
            check(Alias("7.1").SequenceEqual([component]) && Alias(ext.Version).Length==0,
                  "component uses its own signed version, not an inferred bundle version");
            var tool=catalog.Items.Single(r=>r.Origin=="standalone");
            var msiBytes=MsiAndArchitectureTests.MakeSignatureFixture(9);
            var x86=tool with { Architecture="x86", AssetKind="msi", AssetName="tool_example.msi",
                DownloadUrl="https://github.com/example/tools/releases/download/v1.0/tool_example.msi",
                Bytes=msiBytes.Length, Sha256=Digest(msiBytes), ZipProfile=null, PackagingRevision=2 };
            assets.Add(x86.DownloadUrl,msiBytes);
            catalog=catalog with { Items=[..catalog.Items,x86] };
            var msi=await Fetch("msi",x86.Name,"--arch","x86","--version","1.0","--revision","2");
            check(msi.Items.SequenceEqual([x86]) && File.ReadAllBytes(Path.Combine(msi.Output,x86.RelativePath))
                  .SequenceEqual(msiBytes), "exact non-installable standalone x86 MSI is downloaded without execution");
            using var msiReceipt=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(msi.Output,"DOWNLOAD-INFO.json")));
            V1Program.VerifyReceiptRow(msiReceipt.RootElement.GetProperty("packages")[0],x86);
            check(true,"standalone receipt retains canonical signed asset identity and revision");
        }
        finally { Directory.Delete(parent,recursive:true); }
    }

    // Optional, offline selector exercise using compile_feed.py output, not a trusted feed
    // and never used by the executable. No package is requested or saved by this check.
    internal static (int Rows,int Aliases) CheckExactRoster(string path)
    {
        var (seed,_) = CreateFixture();
        using var doc = JsonDocument.Parse(File.ReadAllBytes(path));
        var root=doc.RootElement;
        var items=root.GetProperty("items").EnumerateArray().Select(r=>seed.Items[0] with {
            Name=r.GetProperty("name").GetString()!, Origin=r.GetProperty("origin").GetString()!,
            PgMajor=r.GetProperty("pgMajor").ValueKind==JsonValueKind.Null?null:r.GetProperty("pgMajor").GetInt32(),
            Architecture=r.GetProperty("architecture").GetString()!, Version=r.GetProperty("version").GetString()!,
            PackagingRevision=r.GetProperty("packagingRevision").GetInt32(), AssetName=r.GetProperty("assetName").GetString()!,
            Aliases=r.GetProperty("aliases").EnumerateArray().Select(a=>new V1Alias(a.GetProperty("name").GetString()!,
                a.GetProperty("version").GetString()!)).ToArray()
        }).ToArray();
        var catalog=seed with { Items=items, Majors=root.GetProperty("supportedPgMajors").EnumerateArray().Select(v=>v.GetInt32()).ToArray() };
        if(items.Length==0 || !V1Program.Choose(V1Program.Parse(["download","--all","--origin","all","--pg","all","--arch","all"]),
            catalog).SequenceEqual(items)) throw new InvalidDataException("Latest roster differs");
        int aliases=0;
        foreach(var row in items)
        {
            string[] pg=row.PgMajor is int major ? ["--pg",major.ToString(CultureInfo.InvariantCulture)] : [];
            foreach(var name in row.Aliases.Prepend(new(row.Name,row.Version)))
            {
                var args=new[]{"download",name.Name,"--version",name.Version,"--revision",
                    row.PackagingRevision.ToString(CultureInfo.InvariantCulture),"--arch",row.Architecture}.Concat(pg).ToArray();
                if(!V1Program.Choose(V1Program.Parse(args),catalog).SequenceEqual([row]))
                    throw new InvalidDataException("Exact roster differs");
                args[5]=(row.PackagingRevision+1).ToString(CultureInfo.InvariantCulture);
                if(V1Program.Choose(V1Program.Parse(args),catalog).Length!=0)
                    throw new InvalidDataException("Unlisted revision selected");
                if(name.Name!=row.Name) aliases++;
            }
        }
        return (items.Length,aliases);
    }

    public static async Task RunAsync(Action<bool,string> check)
    {
        await RunExactDownloadAsync(check);
        var (catalog,assets)=CreateFixture();
        V1Feed.CheckCanonicalMappings(catalog.Items);
        var selected=V1Program.Choose(V1Program.Parse(["download","route_example","--pg","19"]),catalog);
        check(selected.Length==1 && selected[0].Origin=="central","actual parser/selector fixture single PG19");
        var filtered=V1Program.Choose(V1Program.Parse(["list","--pg","18","--origin","external"]),catalog);
        check(filtered.Length==1 && filtered[0].Origin=="external","actual parser/selector fixture list PG18 external");
        var all=V1Program.Choose(V1Program.Parse(["download","--all","--pg","all","--arch","all","--origin","all"]),catalog);
        check(all.Length==6,"actual parser/selector fixture explicit bulk");
        var deniedMarker=false;
        try { _ = await V1Feed.VerifyEnvelopeAsync(catalog.Envelope,(FixtureCatalogId, FixtureBuildId),CancellationToken.None,offline:true); }
        catch (InvalidDataException) { deniedMarker=true; }
        catch (V1Error e) when (e.Exit==5) { deniedMarker=true; }
        check(deniedMarker,"production verifier must refuse the fixture-only marker; no bypass");
        var parent=Directory.CreateTempSubdirectory("pgextwin-ldv-contract-fixture-").FullName;
        try
        {
            await ObserveCentralFallbackAsync(parent, catalog, selected[0], assets[selected[0].DownloadUrl], check);
            await ObserveCentralRedirectAsync(parent, catalog, selected[0], assets[selected[0].DownloadUrl], check);
            var singleHandler=new FixtureTransport(assets);
            var dir=await StageFixtureAsync(parent,"single",catalog,selected,singleHandler,"route_example",check);
            check(singleHandler.Requests.SequenceEqual([selected[0].DownloadUrl]),"actual downloader fixture single exact URL only");
            var verified=CheckSavedFixtureComponents(dir,catalog,check);
            check(verified.SequenceEqual(selected),"actual receipt/byte components agree with fixture selection");
            // Actual public verify would still deny the synthetic marker, so
            // the test never labels this as authenticated production CLI output.
            var allHandler=new FixtureTransport(assets);
            var batch=await StageFixtureAsync(parent,"bulk",catalog,all,allHandler,null,check);
            check(allHandler.Requests.SequenceEqual(all.Select(r=>r.DownloadUrl)),"actual downloader fixture all selected URLs only");
            check(CheckSavedFixtureComponents(batch,catalog,check).SequenceEqual(all),"actual receipt/byte component bulk fixture six");
            using var receipt=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(dir,"DOWNLOAD-INFO.json")));
            var changed=JsonNode.Parse(receipt.RootElement.GetProperty("packages")[0].GetRawText())!;
            changed["assetId"]=999;
            using var altered=JsonDocument.Parse(changed.ToJsonString());
            Denies(()=>V1Program.VerifyReceiptRow(altered.RootElement,selected[0]),"actual receipt row rejects altered asset ID",check);
            var expected=all.ToDictionary(x=>x.RelativePath,StringComparer.Ordinal);
            var seen=new HashSet<string>(StringComparer.Ordinal);
            _=V1Program.FindReceiptAsset(selected[0].RelativePath,expected,seen);
            Denies(()=>V1Program.FindReceiptAsset(selected[0].RelativePath,expected,seen),"actual receipt rejects duplicate fixture relative path",check);
            Denies(()=>V1Program.FindReceiptAsset("../outside.zip",expected,new HashSet<string>(StringComparer.Ordinal)),"actual receipt rejects path outside signed fixture",check);
            var original=File.ReadAllBytes(Path.Combine(dir,selected[0].Slot,selected[0].Architecture,selected[0].Name,selected[0].AssetName));
            Denies(()=>HttpsPinVerifier.VerifyBytes(original.Concat(new byte[]{1}).ToArray(),selected[0].Bytes,selected[0].Sha256,selected[0].AssetName,selected[0].ZipProfile),
                   "actual original ZIP verifier rejects altered local byte count",check);
            Denies(()=>{ using var transaction=new AtomicOriginalBatchDirectory(parent,"single"); },"actual atomic fixture refuses overwrite",check);
            var badAssets=new Dictionary<string,byte[]>(assets,StringComparer.Ordinal);
            var bad=badAssets[all[1].DownloadUrl].ToArray();bad[^1]^=1;badAssets[all[1].DownloadUrl]=bad;
            var deniedBadBatch=false;var badHandler=new FixtureTransport(badAssets);
            try { _=await StageFixtureAsync(parent,"failed-bulk",catalog,all,badHandler,null,check); }
            catch (InvalidDataException) { deniedBadBatch=true; }
            check(deniedBadBatch && !Directory.Exists(Path.Combine(parent,"failed-bulk")) &&
                  !Directory.EnumerateFileSystemEntries(parent).Any(x=>Path.GetFileName(x).StartsWith(".pgextwin-batch-",StringComparison.Ordinal)),
                  "actual downloader corrupted fixture byte rejects with no partial promoted batch");
            check(CheckSavedFixtureComponents(dir,catalog,check).SequenceEqual(selected),
                 "successful fixture still unchanged after failed batch");
        }
        finally { Directory.Delete(parent,recursive:true); }
#if !PGEXTWIN_INSTALL_PLAN
        await RunRosterHybridAsync(check);
#endif
    }
}
