using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace PgExtWin.Core;

/// <summary>
/// Deterministic UTF-8 JSON and duplicate-property validation.
/// Does not validate signatures, provenance, authorization or JSON Schema.
/// </summary>
public static class StrictJson
{
    public static JsonDocument Parse(ReadOnlySpan<byte> utf8)
    {
        var document = JsonDocument.Parse(utf8.ToArray(), new JsonDocumentOptions
        {
            AllowTrailingCommas = false, CommentHandling = JsonCommentHandling.Disallow, MaxDepth = 64
        });
        try
        {
            CheckDuplicateKeys(document.RootElement);
            return document;
        }
        catch
        {
            document.Dispose();
            throw;
        }
    }

    private static void CheckDuplicateKeys(JsonElement node)
    {
        if (node.ValueKind == JsonValueKind.Object)
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in node.EnumerateObject())
            {
                if (!seen.Add(property.Name))
                    throw new InvalidDataException($"Duplicate JSON key: {property.Name}");
                CheckDuplicateKeys(property.Value);
            }
        }
        else if (node.ValueKind == JsonValueKind.Array)
        {
            foreach (var child in node.EnumerateArray()) CheckDuplicateKeys(child);
        }
    }

    public static byte[] CanonicalBytes(JsonElement element, string? omitTopLevelKey = null)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream, new JsonWriterOptions
        {
            Indented = false,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
            SkipValidation = false
        }))
        {
            CanonicalWrite(writer, element, omitTopLevelKey);
            writer.Flush();
        }
        stream.WriteByte((byte)'\n'); // One LF terminates canonical JSON.
        return stream.ToArray();
    }

    public static string Sha256(ReadOnlySpan<byte> bytes) =>
        Convert.ToHexStringLower(SHA256.HashData(bytes));

    private static void CanonicalWrite(Utf8JsonWriter writer, JsonElement node, string? omitKey = null)
    {
        switch (node.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var p in node.EnumerateObject().OrderBy(p => p.Name, PythonKeyComparer.Instance))
                {
                    if (p.Name == omitKey) continue;
                    writer.WritePropertyName(p.Name);
                    CanonicalWrite(writer, p.Value);
                }
                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var child in node.EnumerateArray()) CanonicalWrite(writer, child);
                writer.WriteEndArray();
                break;
            case JsonValueKind.String:
                writer.WriteStringValue(node.GetString());
                break;
            case JsonValueKind.Number:
                // Only integer JSON numbers are canonicalized by this implementation.
                var text = node.GetRawText();
                if (!System.Text.RegularExpressions.Regex.IsMatch(text, @"\A(?:0|-?[1-9][0-9]*)\z") ||
                    !long.TryParse(text, System.Globalization.NumberStyles.Integer,
                        System.Globalization.CultureInfo.InvariantCulture, out var number))
                    throw new InvalidDataException("Non-integer/out-of-range JSON number is not canonicalized");
                writer.WriteNumberValue(number);
                break;
            case JsonValueKind.True: writer.WriteBooleanValue(true); break;
            case JsonValueKind.False: writer.WriteBooleanValue(false); break;
            case JsonValueKind.Null: writer.WriteNullValue(); break;
            default: throw new InvalidDataException("Unsupported JSON node");
        }
    }

    // Python sort_keys uses Unicode scalar values, rather than UTF-16 ordinal code units.
    private sealed class PythonKeyComparer : IComparer<string>
    {
        public static readonly PythonKeyComparer Instance = new();
        public int Compare(string? x, string? y)
        {
            if (x is null) return y is null ? 0 : -1;
            if (y is null) return 1;
            var a = x.EnumerateRunes().GetEnumerator();
            var b = y.EnumerateRunes().GetEnumerator();
            while (true)
            {
                var am = a.MoveNext(); var bm = b.MoveNext();
                if (!am || !bm) return am == bm ? 0 : am ? 1 : -1;
                var c = a.Current.Value.CompareTo(b.Current.Value);
                if (c != 0) return c;
            }
        }
    }
}
