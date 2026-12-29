using System.Collections.Generic;
using System.IO;
using System.Text.Json;

namespace PgExtWin.Cli;

// Serializer only. The command verifies the grant and original file bytes before calling it.
internal static class InstallPlanResult
{
    internal static byte[] Encode(int pgMajor, string architecture, string package, string version,
        int packagingRevision, string assetSha256, string catalogSha256, IEnumerable<KeyValuePair<string, string>> files, string origin, string provenanceKind)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WriteString("schemaVersion", "pgextwin.cli.result/v1");
            writer.WriteString("command", "install");
            writer.WriteString("status", "ok");
            writer.WriteString("phase", "plan");
            writer.WriteBoolean("dryRun", true);
            writer.WriteBoolean("authorizedSubjectVerified", true);
            writer.WriteString("origin", origin);
            writer.WriteBoolean("artifactSignatureVerified", provenanceKind is "legacy-slsa" or "current-slsa");
            writer.WriteBoolean("applied", false);
            writer.WriteNumber("pgMajor", pgMajor);
            writer.WriteString("architecture", architecture);
            writer.WriteString("package", package);
            writer.WriteString("version", version);
            writer.WriteNumber("packagingRevision", packagingRevision);
            writer.WriteString("assetSha256", assetSha256);
            writer.WriteString("catalogSha256", catalogSha256);
            writer.WriteStartArray("files");
            foreach (var file in files)
            {
                writer.WriteStartObject();
                writer.WriteString("path", file.Key);
                writer.WriteString("sha256", file.Value);
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
            writer.WriteEndObject();
        }
        stream.WriteByte((byte)'\n');
        return stream.ToArray();
    }

    internal static byte[] EncodeApply(int pgMajor, string architecture, string package, string version,
        int packagingRevision, string assetSha256, string catalogSha256, int appliedFileCount,
        IEnumerable<KeyValuePair<string, string>> files, string origin, string provenanceKind)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WriteString("schemaVersion", "pgextwin.cli.result/v1");
            writer.WriteString("command", "install");
            writer.WriteString("status", "ok");
            writer.WriteString("phase", "apply");
            writer.WriteBoolean("dryRun", false);
            writer.WriteBoolean("authorizedSubjectVerified", true);
            writer.WriteString("origin", origin);
            writer.WriteBoolean("artifactSignatureVerified", provenanceKind is "legacy-slsa" or "current-slsa");
            writer.WriteBoolean("applied", true);
            writer.WriteNumber("appliedFileCount", appliedFileCount);
            writer.WriteNumber("pgMajor", pgMajor);
            writer.WriteString("architecture", architecture);
            writer.WriteString("package", package);
            writer.WriteString("version", version);
            writer.WriteNumber("packagingRevision", packagingRevision);
            writer.WriteString("assetSha256", assetSha256);
            writer.WriteString("catalogSha256", catalogSha256);
            writer.WriteStartArray("files");
            foreach (var file in files)
            {
                writer.WriteStartObject();
                writer.WriteString("path", file.Key);
                writer.WriteString("sha256", file.Value);
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
            writer.WriteEndObject();
        }
        stream.WriteByte((byte)'\n');
        return stream.ToArray();
    }
}
