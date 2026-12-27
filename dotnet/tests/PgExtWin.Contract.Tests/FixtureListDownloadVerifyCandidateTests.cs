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
        V1Item[] rows, FixtureTransport handler, string? requested, Action<bool,string> check)
    {
        using var transaction = new AtomicOriginalBatchDirectory(parent, name);
        using var downloader = new PinnedBrowserDownloader(FixtureBuildId, handler);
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
        var listed=V1Program.Choose(V1Program.Parse(["list","--pg","15","--origin","central"]),catalog);
        var selected=V1Program.Choose(V1Program.Parse(["download",item.Name,"--pg","15"]),catalog);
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
            var bundle=await StageFixtureAsync(parent,"original",catalog,selected,transport,item.Name,check);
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

    public static async Task RunAsync(Action<bool,string> check)
    {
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
    }
}
