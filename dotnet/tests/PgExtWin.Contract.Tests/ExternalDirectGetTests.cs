using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using PgExtWin.Releases;

internal static class ExternalDirectGetTests
{
    private sealed class Network(Func<HttpRequestMessage, HttpResponseMessage> reply)
        : HttpMessageHandler
    {
        internal List<string> Requests { get; } = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Requests.Add(request.RequestUri!.AbsoluteUri);
            if (request.Headers.Authorization is not null)
                throw new Exception("Provider GET must not carry a GitHub credential");
            return Task.FromResult(reply(request));
        }
    }

    private static IReadOnlyList<ExternalOriginalPin> Select(byte[] records, string major,
        string? item = null, string? version = null) =>
        ExternalSignedCatalogCohort.SelectDownloads(
            ExternalSignedCatalogCohort.ParseDownloads(records, standalone: false), major, item, version);

    public static async Task RunAsync(Action<bool, string> check)
    {
        using var memory = new MemoryStream();
        using (var zip = new ZipArchive(memory, ZipArchiveMode.Create, leaveOpen: true))
        using (var writer = new StreamWriter(zip.CreateEntry("lib/pg_crash.dll").Open()))
            writer.Write("synthetic DLL fixture");
        var original = memory.ToArray();
        var hash = Convert.ToHexStringLower(SHA256.HashData(original));
        JsonObject Row(string major, string version, bool latest) => new()
        {
            ["extension"] = "pg_crash", ["pgMajor"] = major,
            ["upstreamVersion"] = version, ["latest"] = latest,
            ["sourceRepo"] = "cybertec-postgresql/pg_crash", ["repositoryId"] = 0,
            ["releaseTag"] = "v" + version, ["releaseId"] = 0,
            ["assetName"] = $"pg_crash-{major}-public-v{version}-1.zip", ["assetId"] = 0,
            ["originalBytes"] = original.Length, ["originalSha256"] = hash,
            ["originalProviderUrl"] = $"https://repository.cybertec.at/windows/public/{major}/extension/pg_crash-{major}-public-v{version}-1.zip",
            ["license"] = "BSD-3-Clause",
            ["licenseEvidence"] = new JsonArray("https://example.invalid/exact/v" + version + "/LICENSE")
        };
        var rows = new JsonArray(Row("15", "0.3", true), Row("18", "0.3", true),
            Row("18", "0.2", false));
        var doc = new JsonObject
        {
            ["schemaVersion"] = "pgextwin-external-direct-get/v1", ["records"] = rows
        };
        byte[] Bytes() => Encoding.UTF8.GetBytes(doc.ToJsonString());
        var latestPins = Select(Bytes(), "all");
        check(latestPins.Count == 2, "Relaxed bulk fetch selects latest on all recorded PG majors");
        check(Select(Bytes(), "18", "pg_crash", "0.2")
            .Single().Tag == "v0.2", "Exact historical version selection does not use filename guessing");
        foreach (var selection in new[] { ("18", "0.3.0"), ("14", "0.3"), ("19", "0.3") })
        {
            var denied = false;
            try { Select(Bytes(), selection.Item1, "pg_crash", selection.Item2); }
            catch (InvalidDataException) { denied = true; }
            check(denied, "Absent exact version or unsupported major fails before provider GET");
        }
        var license = rows[0]!["licenseEvidence"]!.DeepClone();
        rows[0]!["licenseEvidence"] = new JsonArray();
        var missingLicenseDenied = false;
        try { Select(Bytes(), "all"); }
        catch (InvalidDataException) { missingLicenseDenied = true; }
        check(missingLicenseDenied, "Missing exact-version license bookkeeping is rejected");
        rows[0]!["licenseEvidence"] = license;

        var parent = Path.Combine(Path.GetTempPath(), "pgextwin-direct-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(parent);
        try
        {
            foreach (var fault in new[] { "none", "hash", "redirect" })
            {
                using var network = new Network(request =>
                {
                    var url = request.RequestUri!.AbsoluteUri;
                    if (url == "https://raw.githubusercontent.com/pgextwin/catalog/main/external/direct-get.json")
                        return new(HttpStatusCode.OK) { Content = new ByteArrayContent(Bytes()) };
                    if (!latestPins.Any(pin => pin.OriginalProviderUrl == url))
                        throw new Exception("Unexpected admission, signature, issuer or metadata request: " + url);
                    if (url.Contains("/18/") && fault == "redirect")
                    {
                        var response = new HttpResponseMessage(HttpStatusCode.Redirect);
                        response.Headers.Location = new Uri("https://example.invalid/other.zip");
                        return response;
                    }
                    return new(HttpStatusCode.OK)
                    {
                        Content = new ByteArrayContent(url.Contains("/18/") && fault == "hash"
                            ? new byte[original.Length] : original)
                    };
                });
                var denied = false;
                try
                {
                    var result = await ExternalSignedCatalogCohort.DownloadAsync("all", parent,
                        category: "extensions", item: "pg_crash", handler: network);
                    check(result.Count == 2 && result.Bytes == 2 * original.Length,
                        "Two unsigned provider originals commit in one existing atomic batch");
                    foreach (var pin in latestPins)
                        check(File.ReadAllBytes(Path.Combine(result.Directory, "pg" + pin.PgMajor,
                            pin.Extension, pin.AssetName)).SequenceEqual(original),
                            "Committed provider bytes are unmodified");
                    Directory.Delete(result.Directory, recursive: true);
                }
                catch (Exception e) when (e is InvalidDataException or HttpRequestException)
                { denied = true; }
                check(denied == (fault != "none"), "Hash/HTTP failure rejects entire relaxed batch");
                check(!Directory.EnumerateFileSystemEntries(parent).Any(), "Failed batch leaves no partial output");
                check(network.Requests.Count == 3, "Only Catalog records and two direct GETs; no issuer/admission");
            }
        }
        finally { Directory.Delete(parent, recursive: true); }

        rows.Clear();
        foreach (var pg in new[] { "15", "18" })
        {
            var version = pg == "15" ? "3.6.2" : "3.7.0";
            var row = Row(pg, version, true);
            var name = $"postgis-bundle-pg{pg}-{version}x64.zip";
            row["provider"] = "osgeo";
            row["extension"] = "postgis";
            row["pgroutingVersion"] = "4.0.1";
            row["sourceRepo"] = "postgis/postgis";
            row["releaseTag"] = version;
            row["assetName"] = name;
            row["originalProviderUrl"] = pg == "15"
                ? $"https://download-cache.osgeo.org/postgis/windows/pg{pg}/archive/{name}"
                : $"https://download-cache.osgeo.org/postgis/windows/pg{pg}/{name}";
            rows.Add(row);
        }
        var bundles = Select(Bytes(), "all");
        check(bundles.Count == 2 &&
            bundles.SequenceEqual(Select(Bytes(), "all", "postgis")) &&
            bundles.SequenceEqual(Select(Bytes(), "all", "pgrouting", "4.0.1")) &&
            Select(Bytes(), "all", "postgis", "3.6.2")
                .Single() == bundles[0],
            "PostGIS, pgRouting and bulk select the same bundles using their own versions");
        foreach (var badUrl in new[]
        {
            "https://download-cache.osgeo.org/postgis/windows/pg15/archive/../postgis-bundle-pg15-3.6.2x64.zip",
            "https://download-cache.osgeo.org/postgis/windows/pg15/other/postgis-bundle-pg15-3.6.2x64.zip",
            "https://download-cache.osgeo.org/postgis/windows/pg16/archive/postgis-bundle-pg15-3.6.2x64.zip",
        })
        {
            var savedUrl = rows[0]!["originalProviderUrl"]!.DeepClone();
            rows[0]!["originalProviderUrl"] = badUrl;
            var badUrlDenied = false;
            try { Select(Bytes(), "15", "postgis"); }
            catch (InvalidDataException) { badUrlDenied = true; }
            check(badUrlDenied, "OSGeo selection rejects non-canonical archive URL: " + badUrl);
            rows[0]!["originalProviderUrl"] = savedUrl;
        }
        foreach (var extension in new[] { "postgis", "pgrouting" })
        {
            var denied = false;
            try { Select(Bytes(), "18", extension, "4.0.2"); }
            catch (InvalidDataException) { denied = true; }
            check(denied, "OSGeo selection rejects an unregistered extension version");
        }

        Directory.CreateDirectory(parent);
        try
        {
            foreach (var redirect in new[] { false, true })
            {
                using var network = new Network(request =>
                {
                    var url = request.RequestUri!.AbsoluteUri;
                    if (url == "https://raw.githubusercontent.com/pgextwin/catalog/main/external/direct-get.json")
                        return new(HttpStatusCode.OK) { Content = new ByteArrayContent(Bytes()) };
                    if (url == "https://raw.githubusercontent.com/pgextwin/catalog/main/external/standalone-get.json")
                        return new(HttpStatusCode.OK) { Content = new StringContent(
                            """{"schemaVersion":"pgextwin-standalone-get/v1","records":[]}""") };
                    if (!bundles.Any(pin => pin.OriginalProviderUrl == url))
                        throw new Exception("Unexpected OSGeo provider request: " + url);
                    if (redirect && url == bundles[1].OriginalProviderUrl)
                    {
                        var response = new HttpResponseMessage(HttpStatusCode.Redirect);
                        response.Headers.Location = new Uri("https://download.osgeo.org/other.zip");
                        return response;
                    }
                    return new(HttpStatusCode.OK) { Content = new ByteArrayContent(original) };
                });
                var denied = false;
                try
                {
                    var result = await ExternalSignedCatalogCohort.DownloadAsync("all", parent,
                        handler: network);
                    check(result.Count == 2 && result.Bytes == 2 * original.Length &&
                        Directory.EnumerateFiles(result.Directory, "*.zip", SearchOption.AllDirectories).Count() == 2,
                        "Bulk stages one OSGeo ZIP per registered major");
                    Directory.Delete(result.Directory, recursive: true);
                }
                catch (HttpRequestException) { denied = true; }
                check(denied == redirect && !Directory.EnumerateFileSystemEntries(parent).Any(),
                    "OSGeo redirect rejects the whole batch and leaves no output");
                check(network.Requests.Skip(2).SequenceEqual(bundles.Select(pin => pin.OriginalProviderUrl)),
                    "OSGeo sends one GET per original, without a redirect or metadata request");
            }
        }
        finally { Directory.Delete(parent, recursive: true); }

        if (File.Exists("external/direct-get.json"))
        {
            var actual = File.ReadAllBytes("external/direct-get.json");
            var pins = Select(actual, "all");
            foreach (var extension in new[] { "pglogical", "pg_crash" })
                check(pins.Count(pin => pin.Extension == extension) == 4,
                    "Catalog latest external support covers PG15–18: " + extension);
            var pg14 = Select(actual, "14");
            check(pg14.Select(pin => pin.Extension).Order(StringComparer.Ordinal)
                .SequenceEqual(new[] { "oracle_fdw", "pgvector" }) && pg14.All(pins.Contains),
                "Previously available PG14 originals are included in both PG14 and all");
            check(Select(actual, "14", "oracle_fdw", "2.9.0")
                .Single().AssetId == 442625883 &&
                Select(actual, "14", "pgvector", "0.8.7")
                .Single().AssetId == 661612126,
                "PG14 exact-version selection preserves both previously published asset pins");
            var postgis = Select(actual, "all", "postgis");
            var pgrouting401 = Select(actual, "all", "pgrouting", "4.0.1");
            var pgrouting403 = Select(actual, "all", "pgrouting", "4.0.3");
            check(postgis.Count == 5 &&
                pgrouting401.SequenceEqual(postgis.Where(pin => pin.PgMajor == "15")) &&
                pgrouting403.SequenceEqual(postgis.Where(pin => pin.PgMajor != "15")) &&
                postgis.SequenceEqual(pins.Where(pin => pin.Provider == ExternalProviderAssetTransport.OsgeoProvider)) &&
                postgis.Single(pin => pin.PgMajor == "15").OriginalBytes == 123_986_945 &&
                postgis.Single(pin => pin.PgMajor == "19").OriginalBytes == 83_588_096,
                "Catalog contains five shared, size-validated OSGeo pins including 118.2 MiB PG15");
        }
    }
}
