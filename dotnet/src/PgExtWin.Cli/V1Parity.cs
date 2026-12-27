using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;

namespace PgExtWin.Cli;

// Slot metadata, not an authorization or a report of actual Windows execution.
internal sealed class V1Parity
{
    private static readonly HashSet<string> Parities = new(StringComparer.Ordinal)
        { "upstream", "noted", "custom-port", "limited" };
    private static readonly HashSet<string> SourcePatches = new(StringComparer.Ordinal)
        { "none", "build_compat", "runtime_patch", "custom_port" };
    private static readonly HashSet<string> ReasonCodes = new(StringComparer.Ordinal)
        { "os_behavior", "edition_scope", "build_option", "package_scope", "external_dependency",
          "runtime_patch_unverified", "custom_port", "feature_limited" };

    private V1Parity(string parity, string sourcePatch, string[] reasons)
    {
        Parity = parity;
        SourcePatch = sourcePatch;
        Reasons = Array.AsReadOnly(reasons);
    }

    public string Parity { get; }
    public string SourcePatch { get; }
    public IReadOnlyList<string> Reasons { get; }

    // In the CLI, only the signed-feed reader constructs these for real slots.
    internal static V1Parity? Read(JsonElement row)
    {
        if (row.ValueKind == JsonValueKind.Object && !row.TryGetProperty("parity", out _) &&
            !row.TryGetProperty("sourcePatch", out _) && !row.TryGetProperty("parityReasons", out _))
            return null; // existing signed v1 rows remain valid and unclassified
        if (row.ValueKind != JsonValueKind.Object ||
            !row.TryGetProperty("parity", out var parityNode) || parityNode.ValueKind != JsonValueKind.String ||
            !row.TryGetProperty("sourcePatch", out var patchNode) || patchNode.ValueKind != JsonValueKind.String ||
            !row.TryGetProperty("parityReasons", out var reasonNode) || reasonNode.ValueKind != JsonValueKind.Array)
            throw new InvalidDataException("Signed slot lacks compatibility fields.");
        var parity = parityNode.GetString()!;
        var patch = patchNode.GetString()!;
        var count = reasonNode.GetArrayLength();
        if (!Parities.Contains(parity) || !SourcePatches.Contains(patch) ||
            count > ReasonCodes.Count || (parity == "upstream" ? count != 0 : count == 0))
            throw new InvalidDataException("Invalid signed slot compatibility classification.");
        var reasons = new string[count];
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var i = 0;
        foreach (var item in reasonNode.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String || item.GetString() is not string code ||
                !ReasonCodes.Contains(code) || !seen.Add(code))
                throw new InvalidDataException("Invalid or repeated signed slot compatibility reason.");
            reasons[i++] = code;
        }
        return new(parity, patch, reasons);
    }

    internal static bool TryParseSelector(string text, out string[] selection)
    {
        // Only the literal "all" represents no filter; whitespace itself is not syntax.
        selection = [];
        if (text == "all")
            return true;
        var values = text.Split(',', StringSplitOptions.None);
        if (values.Length > Parities.Count)
            return false;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var value in values)
            if (!Parities.Contains(value) || !seen.Add(value))
                return false;
        selection = values;
        return true;
    }

    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteString("parity", Parity);
        writer.WriteString("sourcePatch", SourcePatch);
        writer.WriteStartArray("parityReasons");
        foreach (var reason in Reasons)
            writer.WriteStringValue(reason);
        writer.WriteEndArray();
    }
}
