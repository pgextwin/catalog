using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using PgExtWin.Core;

namespace PgExtWin.Releases;

/// <summary>
/// External Catalog selection and bulk staging for pre-Phase-3 direct-get /
/// standalone-get records using the generic HTTPS pin verifier.
/// </summary>
public static class ExternalSignedCatalogCohort
{
    private const string DirectPath = "external/direct-get.json";
    private static readonly Uri DirectUrl = new(
        "https://raw.githubusercontent.com/pgextwin/catalog/main/" + DirectPath);

    private static readonly Uri StandaloneUrl = new(
        "https://raw.githubusercontent.com/pgextwin/catalog/main/external/standalone-get.json");

    private const int MaxMetadataBytes = 2 * 1024 * 1024;

    private static async Task<byte[]> ReadAsync(HttpClient http, Uri url,
        CancellationToken token)
    {
        if (url.Scheme != Uri.UriSchemeHttps || url.Port != 443 ||
            !string.IsNullOrEmpty(url.UserInfo) || !string.IsNullOrEmpty(url.Fragment) ||
            url.Host != "raw.githubusercontent.com" ||
            (url != DirectUrl && url != StandaloneUrl))
            throw new InvalidDataException("Unapproved Catalog external HTTPS request");
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Accept.ParseAdd("application/vnd.github+json");
        using var response = await http.SendAsync(
            request, HttpCompletionOption.ResponseHeadersRead, token);
        if (response.StatusCode != HttpStatusCode.OK)
            throw new HttpRequestException(
                "Catalog external records unavailable (HTTP " +
                (int)response.StatusCode + ")");
        if (response.Content.Headers.ContentLength is long size &&
            size is <= 0 or > MaxMetadataBytes)
            throw new InvalidDataException("Oversized or empty Catalog external proof");
        if (response.Content.Headers.ContentType?.MediaType == "text/html")
            throw new InvalidDataException("Catalog returned HTML instead of external records");
        await using var stream = await response.Content.ReadAsStreamAsync(token);
        using var output = new MemoryStream();
        var block = new byte[16384];
        while (true)
        {
            var count = await stream.ReadAsync(block, token);
            if (count == 0) break;
            if (output.Length + count > MaxMetadataBytes)
                throw new InvalidDataException("Catalog external proof exceeds size bound");
            output.Write(block, 0, count);
        }
        if (output.Length == 0)
            throw new InvalidDataException("Empty Catalog external proof");
        return output.ToArray();
    }

    public static async Task<IReadOnlyList<ExternalDownloadItem>> ListDownloadsAsync(
        string pgSelection, string? category, string? query, CancellationToken token = default,
        HttpMessageHandler? handler = null)
    {
        using var http = CreateDirectClient(handler);
        var records = await LoadDownloadsAsync(http, category, token);
        return records.Where(x => x.Item.Latest && x.Item.MatchesMajor(pgSelection))
            .Select(x => x.Item)
            .Where(x => query is null ||
                x.Name.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                x.Version.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                x.AssetName.Contains(query, StringComparison.OrdinalIgnoreCase))
            .OrderBy(x => x.Category, StringComparer.Ordinal)
            .ThenBy(x => x.Name, StringComparer.Ordinal)
            .ThenBy(x => x.PgMajor, StringComparer.Ordinal)
            .ToArray();
    }

    public static async Task<BatchReleaseDownloader.BatchResult> DownloadAsync(
        string pgSelection, string outputParent, string? category = null, string? item = null,
        string? version = null, CancellationToken token = default, HttpMessageHandler? handler = null)
    {
        if (!Directory.Exists(outputParent))
            throw new DirectoryNotFoundException("External batch output directory missing");
        using var http = CreateDirectClient(handler);
        var records = await LoadDownloadsAsync(http, category, token);
        var pins = SelectDownloads(records, pgSelection, item, version);
        var label = item is not null ? pins[0].Extension.Replace('_', '-') : category;
        using var transport = new ExternalProviderAssetTransport(handler);
        return await ExternalOriginalBatchStager.StageAsync(pins, pgSelection, outputParent,
            transport.DownloadAsync, token, outputLabel: label, standaloneSelection: true);
    }

    private static HttpClient CreateDirectClient(HttpMessageHandler? handler)
    {
        var http = new HttpClient(handler ?? new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None
        }, disposeHandler: handler is null) { Timeout = TimeSpan.FromMinutes(3) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("pgextwin-external-direct-get/1");
        return http;
    }

    private static async Task<IReadOnlyList<DownloadRecord>> LoadDownloadsAsync(
        HttpClient http, string? category, CancellationToken token)
    {
        var records = new List<DownloadRecord>();
        if (category is null or "extensions" or "spatial")
            records.AddRange(ParseDownloads(await ReadAsync(http, DirectUrl, token), standalone: false));
        if (category is not "extensions")
            records.AddRange(ParseDownloads(await ReadAsync(http, StandaloneUrl, token), standalone: true));
        return records.Where(x => category is null || x.Item.Category == category).ToArray();
    }

    internal static IReadOnlyList<ExternalOriginalPin> SelectDownloads(
        IReadOnlyList<DownloadRecord> records, string pgSelection, string? item, string? version)
    {
        if (version is not null && item is null)
            throw new InvalidDataException("--version requires an item name");
        var pins = records
            .Where(x => x.Item.MatchesMajor(pgSelection) &&
                (item is null || x.Item.Name.Equals(item, StringComparison.OrdinalIgnoreCase)) &&
                (version is null ? x.Item.Latest : x.Item.Version == version))
            .Select(x => x.Pin).Distinct().ToArray();
        if (pins.Length == 0)
            throw new InvalidDataException("No external download matches the item, category, version or PostgreSQL major");
        return pins;
    }

    internal static IReadOnlyList<DownloadRecord> ParseDownloads(byte[] bytes, bool standalone)
    {
        using var doc = StrictJson.Parse(bytes);
        var root = doc.RootElement;
        var schema = standalone ? "pgextwin-standalone-get/v1" : "pgextwin-external-direct-get/v1";
        if (root.GetProperty("schemaVersion").GetString() != schema)
            throw new InvalidDataException("Invalid external direct GET records");
        var records = new List<DownloadRecord>();
        var identities = new HashSet<(string, string?, string, string)>();
        foreach (var row in root.GetProperty("records").EnumerateArray())
        {
            string Text(string key) => row.GetProperty(key).GetString()
                ?? throw new InvalidDataException("Missing external record " + key);
            var name = Text(standalone ? "item" : "extension");
            var version = Text("upstreamVersion");
            var license = Text("license");
            var evidence = row.GetProperty("licenseEvidence");
            if (string.IsNullOrWhiteSpace(version) || string.IsNullOrWhiteSpace(license) ||
                evidence.GetArrayLength() == 0)
                throw new InvalidDataException("Missing exact-version license evidence");
            if (standalone)
                foreach (var proof in evidence.EnumerateArray())
                    if (!Uri.TryCreate(proof.GetProperty("url").GetString(), UriKind.Absolute, out var url) ||
                        url.Scheme != Uri.UriSchemeHttps ||
                        string.IsNullOrWhiteSpace(proof.GetProperty("file").GetString()) ||
                        !Regex.IsMatch(proof.GetProperty("sha256").GetString() ?? "", @"\A[0-9a-f]{64}\z"))
                        throw new InvalidDataException("Invalid exact-version license evidence");

            var major = row.GetProperty("pgMajor").GetString();
            var asset = Text("assetName");
            var size = row.GetProperty("originalBytes").GetInt64();
            var sha = Text("originalSha256");
            var providerUrl = Text("originalProviderUrl");
            var provider = standalone
                ? ExternalProviderAssetTransport.StandaloneProvider
                : row.TryGetProperty("provider", out _) ? Text("provider") : null;
            var osgeo = provider == ExternalProviderAssetTransport.OsgeoProvider;
            var zipProfile = row.TryGetProperty("zipProfile", out _)
                ? Text("zipProfile")
                : asset.EndsWith(".zip", StringComparison.OrdinalIgnoreCase)
                    ? (osgeo ? HttpsPinVerifier.LargeBundleZipProfile : HttpsPinVerifier.StandardZipProfile)
                    : null;
            var pin = standalone
                ? new ExternalOriginalPin(name, major ?? "any", "", 0, version, 0, asset, 0,
                    size, sha, providerUrl, ExternalProviderAssetTransport.StandaloneProvider, zipProfile)
                : new ExternalOriginalPin(name, major!, Text("sourceRepo"),
                    row.GetProperty("repositoryId").GetInt64(), Text("releaseTag"),
                    row.GetProperty("releaseId").GetInt64(), asset, row.GetProperty("assetId").GetInt64(),
                    size, sha, providerUrl, provider, zipProfile);
            ExternalProviderAssetTransport.ValidatePin(pin);
            var category = standalone ? Text("category") : osgeo ? "spatial" : "extensions";
            if (standalone && category is not ("spatial" or "tools" or "drivers"))
                throw new InvalidDataException("Invalid standalone download category");
            var latest = row.GetProperty("latest").GetBoolean();

            void Add(string item, string itemVersion)
            {
                if (string.IsNullOrWhiteSpace(itemVersion) || !identities.Add((item, major, itemVersion, asset)))
                    throw new InvalidDataException("Invalid or duplicate external download record");
                records.Add(new DownloadRecord(new ExternalDownloadItem(item, category, major, itemVersion,
                    asset, license, size, sha, latest), pin));
            }

            Add(name, version);
            if (osgeo && pin.Tag != version)
                throw new InvalidDataException("Invalid OSGeo extension version");
            if (osgeo || standalone && category == "spatial" && name == "postgis" &&
                row.TryGetProperty("pgroutingVersion", out _))
                Add("pgrouting", Text("pgroutingVersion"));
            if ((osgeo || standalone && category == "spatial" && name == "postgis") &&
                row.TryGetProperty("pgSphereVersion", out _))
                Add("pg_sphere", Text("pgSphereVersion"));
        }
        return records;
    }

    internal sealed record DownloadRecord(ExternalDownloadItem Item, ExternalOriginalPin Pin);
}
