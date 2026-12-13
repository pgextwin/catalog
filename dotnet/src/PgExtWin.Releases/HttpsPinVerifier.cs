using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace PgExtWin.Releases;

/// <summary>
/// Generic HTTPS pin verifier for signed catalog feed v4 and external/standalone
/// assets. Validates signed HTTPS URL, allowed host, exact byte size, SHA-256,
/// and ZIP structural/resource bounds via zipProfile (standard or large-bundle).
/// Never verifies upstream signatures or grants publish/install authorization.
/// </summary>
public static class HttpsPinVerifier
{
    public const string StandardZipProfile = "standard";
    public const string LargeBundleZipProfile = "large-bundle";
    public const long MaxStandaloneBytes = 2L * 1024 * 1024 * 1024;

    private static readonly Regex Hex64 = new(@"\A[0-9a-f]{64}\z", RegexOptions.CultureInvariant);

    private static readonly HashSet<string> AllowedHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "github.com",
        "download-cache.osgeo.org",
        "repository.cybertec.at",
        "packages.groonga.org",
        "ftp.postgresql.org"
    };

    internal static readonly HashSet<string> GitHubReleaseCdnHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "release-assets.githubusercontent.com",
        "objects.githubusercontent.com",
        "github-releases.githubusercontent.com"
    };

    public static bool IsAllowedHost(string host) =>
        !string.IsNullOrWhiteSpace(host) && AllowedHosts.Contains(host);

    public static bool IsValidZipProfile(string? zipProfile) =>
        zipProfile is StandardZipProfile or LargeBundleZipProfile;

    public static OriginalZipResourceProfile ResolveZipProfile(string? zipProfile, string assetName)
    {
        if (zipProfile is null)
            return ExternalOriginalZipIntegrity.StandardProfile;
        return ExternalOriginalZipIntegrity.ProfileFor(zipProfile);
    }

    public static Uri ValidateUrl(string url, string? expectedAssetName = null)
    {
        if (string.IsNullOrWhiteSpace(url) || url.Length is < 10 or > 1024)
            throw new InvalidDataException("Invalid HTTPS pin URL length");
        foreach (var ch in url)
        {
            if (char.IsWhiteSpace(ch) || ch < 0x20)
                throw new InvalidDataException("HTTPS pin URL contains whitespace or control characters");
        }
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            uri.Scheme != Uri.UriSchemeHttps ||
            !uri.IsDefaultPort ||
            string.IsNullOrWhiteSpace(uri.Host) ||
            uri.UserInfo.Length != 0 ||
            uri.Fragment.Length != 0)
            throw new InvalidDataException("HTTPS pin URL must be a clean https:// URL without userinfo or fragment");
        if (!IsAllowedHost(uri.Host))
            throw new InvalidDataException("HTTPS pin URL host is not in the allowed host list: " + uri.Host);
        var segments = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0 || segments.Any(seg => seg is "." or ".."))
            throw new InvalidDataException("HTTPS pin URL path must not be empty or contain traversal segments");
        if (expectedAssetName is not null)
        {
            var lastSegment = Uri.UnescapeDataString(segments[^1]);
            if (!string.Equals(lastSegment, expectedAssetName, StringComparison.Ordinal))
                throw new InvalidDataException("HTTPS pin URL filename does not match asset " + expectedAssetName);
        }
        return uri;
    }

    public static void VerifyBytes(byte[] bytes, long expectedBytes, string expectedSha256,
        string assetName, string? zipProfile)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        if (expectedBytes < 1 || expectedBytes > MaxStandaloneBytes ||
            bytes.LongLength != expectedBytes ||
            string.IsNullOrEmpty(expectedSha256) || !Hex64.IsMatch(expectedSha256))
            throw new InvalidDataException("HTTPS pin byte size or SHA-256 invalid");

        if (assetName.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
        {
            var profile = ResolveZipProfile(zipProfile, assetName);
            ExternalOriginalZipIntegrity.VerifyWithProfile(bytes, expectedBytes, expectedSha256, profile);
            return;
        }

        var actual = Convert.ToHexStringLower(SHA256.HashData(bytes));
        if (!string.Equals(actual, expectedSha256, StringComparison.Ordinal))
            throw new InvalidDataException("HTTPS pin SHA-256 differs from expected digest");
    }

    public static async Task<DownloadReceipt> DownloadAsync(
        ReleasePins pin, string outputDirectory, HttpClient http,
        CancellationToken cancellationToken = default, Action<string>? progress = null)
    {
        if (pin.DownloadUrl is null || pin.Bytes is null or <= 0 ||
            !PinnedReleaseSelector.SafeAssetName(pin.AssetName) ||
            !Hex64.IsMatch(pin.AssetSha256))
            throw new InvalidDataException("Incomplete HTTPS pin for external/standalone download");

        var uri = ValidateUrl(pin.DownloadUrl, pin.AssetName);
        var expectedBytes = pin.Bytes.Value;
        var isZip = pin.AssetName.EndsWith(".zip", StringComparison.OrdinalIgnoreCase);
        var maxBytes = isZip
            ? ResolveZipProfile(pin.ZipProfile, pin.AssetName).MaxCompressedOriginalBytes
            : MaxStandaloneBytes;
        if (expectedBytes > maxBytes || (isZip && expectedBytes < 4))
            throw new InvalidDataException("HTTPS pin byte size exceeds allowed profile bound");

        var directory = Path.GetFullPath(outputDirectory);
        if (!Directory.Exists(directory))
            throw new DirectoryNotFoundException("Output directory missing");
        for (DirectoryInfo? d = new(directory); d is not null; d = d.Parent)
            if ((d.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("Output path contains a link");
        var finalPath = Path.Combine(directory, pin.AssetName);
        RequireAbsent(directory, pin.AssetName);

        using var response = await SendPinnedGetAsync(http, uri, cancellationToken);
        if (response.Content.Headers.ContentLength is long declared && declared != expectedBytes)
            throw new InvalidDataException("HTTPS pin Content-Length mismatch");
        if (isZip && response.Content.Headers.ContentType?.MediaType is
            "application/json" or "text/html" or "text/plain")
            throw new InvalidDataException("HTTPS pin provider returned metadata instead of ZIP");

        var tempPath = Path.Combine(directory, "." + pin.AssetName + "." +
            Guid.NewGuid().ToString("N") + ".part");
        try
        {
            if (isZip)
            {
                await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
                var bytes = new byte[(int)expectedBytes];
                try { await stream.ReadExactlyAsync(bytes, cancellationToken); }
                catch (EndOfStreamException ex)
                { throw new InvalidDataException("HTTPS pin payload shorter than expected size", ex); }
                if (await stream.ReadAsync(new byte[1], cancellationToken) != 0)
                    throw new InvalidDataException("HTTPS pin payload exceeds expected size");

                VerifyBytes(bytes, expectedBytes, pin.AssetSha256, pin.AssetName, pin.ZipProfile);
                await using (var file = new FileStream(tempPath, FileMode.CreateNew,
                    FileAccess.Write, FileShare.None, 81920, FileOptions.Asynchronous))
                    await file.WriteAsync(bytes, cancellationToken);
            }
            else
            {
                await using var input = await response.Content.ReadAsStreamAsync(cancellationToken);
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                var buffer = new byte[81920];
                long written = 0;
                await using (var output = new FileStream(tempPath, FileMode.CreateNew,
                    FileAccess.Write, FileShare.None, buffer.Length, FileOptions.Asynchronous))
                {
                    int read;
                    while ((read = await input.ReadAsync(buffer, cancellationToken)) != 0)
                    {
                        if (read > expectedBytes - written)
                            throw new InvalidDataException("HTTPS pin payload exceeds expected size");
                        written += read;
                        hash.AppendData(buffer.AsSpan(0, read));
                        await output.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                    }
                }
                if (written != expectedBytes ||
                    Convert.ToHexStringLower(hash.GetHashAndReset()) != pin.AssetSha256)
                    throw new InvalidDataException("HTTPS pin SHA-256 or size mismatch");
            }

            RequireAbsent(directory, pin.AssetName);
            File.Move(tempPath, finalPath, overwrite: false);
            progress?.Invoke($"HTTPS_PIN_VERIFIED asset={pin.AssetName} bytes={expectedBytes} sha256={pin.AssetSha256}");
            var assetId = pin.AssetIds.TryGetValue(pin.AssetName, out var id) ? id : 0L;
            return new DownloadReceipt(finalPath, pin.AssetSha256, expectedBytes,
                pin.RepositoryId, pin.ReleaseId, assetId);
        }
        finally
        {
            if (File.Exists(tempPath)) File.Delete(tempPath);
        }
    }

    internal static async Task<HttpResponseMessage> SendPinnedGetAsync(
        HttpClient http, Uri initial, CancellationToken cancellationToken)
    {
        var isGitHub = string.Equals(initial.Host, "github.com", StringComparison.OrdinalIgnoreCase);
        if (!isGitHub)
        {
            var direct = await http.GetAsync(initial, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            if (direct.StatusCode != HttpStatusCode.OK)
            {
                var status = (int)direct.StatusCode;
                direct.Dispose();
                throw new HttpRequestException("External original HTTP " + status);
            }
            return direct;
        }

        var url = initial;
        var visited = new HashSet<string>(StringComparer.Ordinal);
        for (var hop = 0; hop < 5; hop++)
        {
            if (url.Scheme != Uri.UriSchemeHttps || !url.IsDefaultPort ||
                url.UserInfo.Length != 0 || url.Fragment.Length != 0 ||
                (hop == 0 ? url != initial : !GitHubReleaseCdnHosts.Contains(url.Host)) ||
                !visited.Add(url.AbsoluteUri))
                throw new InvalidDataException("Untrusted HTTPS pin redirect");
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/octet-stream"));
            var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            if (response.StatusCode is HttpStatusCode.MovedPermanently or HttpStatusCode.Redirect
                or HttpStatusCode.RedirectMethod or HttpStatusCode.TemporaryRedirect
                or HttpStatusCode.PermanentRedirect)
            {
                var next = response.Headers.Location;
                response.Dispose();
                if (next is null || !next.IsAbsoluteUri)
                    throw new InvalidDataException("Relative HTTPS pin redirect rejected");
                url = next;
                continue;
            }
            if (response.StatusCode != HttpStatusCode.OK)
            {
                var status = (int)response.StatusCode;
                response.Dispose();
                throw new HttpRequestException("External original HTTP " + status);
            }
            return response;
        }
        throw new InvalidDataException("HTTPS pin redirect limit reached");
    }

    private static void RequireAbsent(string parent, string name)
    {
        if (Directory.EnumerateFileSystemEntries(parent).Any(x =>
                string.Equals(Path.GetFileName(x), name, StringComparison.OrdinalIgnoreCase)))
            throw new IOException("Destination already exists; no overwrite");
    }
}
