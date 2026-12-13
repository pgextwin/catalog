using System.Text.Json.Serialization;
using PgExtWin.Releases;

namespace PgExtWin.Cli;

// Explicit System.Text.Json metadata is trim-safe and preserves exact
// listing contracts (including explicit authenticity/authorization flags).
internal sealed record CliCatalogRow(
    string Extension, string PgMajor, string UpstreamVersion,
    string ReleaseTag, string AssetName, string Preload, string Trust);

internal sealed record CliListEnvelope(
    string SchemaVersion, string Source, string Trust,
    bool CatalogAuthenticated, bool SignatureVerified,
    bool PublicationAuthorized, bool DistributionAuthorized,
    int Count, List<CliCatalogRow> Records);

internal sealed record CliExternalSourceRow(
    string Extension, string PgMajor, string UpstreamVersion, string Provider,
    string ProviderType, string ReleaseTag, string AssetName, string Lifecycle,
    bool Historical, string Trust, bool DownloadAuthorized);

internal sealed record CliSourceListEnvelope(
    string SchemaVersion, string Source, string Trust,
    bool CatalogAuthenticated, bool SignatureVerified,
    bool PublicationAuthorized, bool DistributionAuthorized,
    int Count, List<CliCatalogRow> PgextwinRecords,
    List<CliExternalSourceRow> ExternalCandidates);

internal sealed record CliUnifiedFeedItem(
    string Name, string Origin, string? Category, string? PgMajor,
    string Version, string AssetName, string License,
    string? DownloadUrl, string Sha256, long? Bytes,
    string? ZipProfile, string? UpstreamVerificationStrength,
    string? UpstreamVerificationMethod, bool Latest);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(ExternalDownloadItem[]))]
[JsonSerializable(typeof(CliUnifiedFeedItem[]))]
[JsonSerializable(typeof(CliListEnvelope))]
[JsonSerializable(typeof(CliSourceListEnvelope))]
internal partial class CliJsonContext : JsonSerializerContext
{
}
