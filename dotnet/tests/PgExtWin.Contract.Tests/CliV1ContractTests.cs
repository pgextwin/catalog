using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using PgExtWin.Cli;

internal static class CliV1ContractTests
{
    internal static V1Parity Classification(string parity, string patch, params string[] reasons)
    {
        using var doc = JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(new
        {
            parity, sourcePatch = patch, parityReasons = reasons
        }));
        return V1Parity.Read(doc.RootElement)!;
    }

    public static async Task RunAsync(Action<bool, string> check)
    {
        static V1Item Item(string name, string origin, int? major, string version = "1.0") =>
            new(name, name.ToUpperInvariant(), "summary " + name, "extensions", origin, major, "x64", "zip", "test-provider", [],
                version, 1, "v" + version, name + ".zip", 123, new string('a', 64),
                "https://github.com/example/project/releases/download/v1.0/" + name + ".zip",
                "PostgreSQL", "standard", "example/project", 1, 2, 3, Classification("upstream", "none"));

        var fixtures = new V1Catalog(new string('c', 40), "catalog-feed-fixture", new string('b', 64),
            [15, 16, 17, 18, 19],
            [Item("sample", "external", 18), Item("sample", "central", 19, "2.0"),
             Item("tool", "standalone", null)], []);
        var parityFixtures = fixtures with { Items = [
            fixtures.Items[0],
            fixtures.Items[1] with { Compatibility = Classification("noted", "runtime_patch",
                "build_option", "runtime_patch_unverified") },
            fixtures.Items[2] with { Compatibility = Classification("custom-port", "custom_port", "custom_port") }
        ] };
        TestParity(check, parityFixtures);
        var list = V1Program.Parse(["list", "--query", "SAMPLE", "--pg", "18", "--json"]);
        check(list.Json && V1Program.Choose(list, fixtures).Single().Origin == "external",
            "list applies literal ordinal substring and exact major");
        check(V1Program.Choose(V1Program.Parse(["list", "--pg", "19"]), fixtures).Single().Version == "2.0",
            "list exact major does not silently select standalone");
        check(V1Program.Choose(V1Program.Parse(["list", "--pg", "all"]), fixtures).Length == 3,
            "all majors deliberately includes standalone artifacts");
        check(V1Program.Choose(V1Program.Parse(["download", "SAMPLE", "--pg", "19"]), fixtures).Single().Origin == "central",
            "single package is selected by full slug and requested major");
        check(V1Program.Choose(V1Program.Parse(["download", "tool"]), fixtures).Single().PgMajor == null,
            "major-independent packages require no major parameter");
        check(V1Program.Choose(V1Program.Parse(["download", "--all", "--pg", "all", "--origin", "external", "--arch", "all"]),
            fixtures).Single().PgMajor == 18, "bulk scope is explicit and never gains central/standalone rows");
        check(V1Program.Choose(V1Program.Parse(["list", "--query", "not-present"]), fixtures).Length == 0,
            "not-found is distinct from bad input");
        check(V1Program.Parse(["verify", "downloads", "--json"]).Target == "downloads",
            "verify has exactly one local directory");

        foreach (var invalid in new[]
        {
            new[] { "unknown-command", "x" }, ["unknown-batch"], ["verify", "directory", "--unrecognized", "a"],
            ["list", "--root-path", "a"], ["list", "--pg", "18.7"], ["list", "--pg", "018"],
            ["download", "--all", "--origin", "all"], ["download", "--all", "--pg", "all"],
            ["download", "sample", "--pg", "all"], ["list", "--json", "--verbose"],
            ["list", "--origin", "unknown"], ["verify", "a", "b"], ["download", "x", "--unknown-release"],
            ["list", "--category", "extensions", "--category", "tools"],
            ["list", "--arch", "arm64"], ["verify", "a", "--arch", "x64"],
            ["download", "--all", "--origin", "all", "--pg", "all"], ["download", "sample", "--arch", "all"]
        })
        {
            try { V1Program.Parse(invalid); }
            catch (V1Error e) when (e.Exit == 2)
            {
                check(true, "invalid usage: " + string.Join(' ', invalid));
                continue;
            }
            check(false, "invalid usage unexpectedly accepted");
        }
        var requiresMajor = false;
        try { V1Program.Choose(V1Program.Parse(["download", "sample"]), fixtures); }
        catch (V1Error e) when (e.Exit == 2) { requiresMajor = true; }
        check(requiresMajor, "versioned ZIP requires a major");
        var external = new[] { "oracle_fdw", "pg_trickle", "pg_crash", "pg_show_plans", "pg_jis" }
            .Select(name => Item(name, "external", 18)).ToArray();
        var spatial = Item("postgis", "external", 18, "3.7.0") with
        {
            Category = "spatial",
            Aliases = [new("pgrouting", "4.0.3"), new("pg_sphere", "1.5.2")]
        };
        var all = fixtures with { Items = [.. external, spatial, Item("pg_show_plans", "central", 19)] };
        V1Feed.CheckCanonicalMappings(all.Items);
        check(V1Program.Choose(V1Program.Parse(["list", "--origin", "external", "--pg", "18",
                "--category", "extensions"]), all).Length == 5, "PG18 external extension routes are all categorized");
        var route = V1Program.Choose(V1Program.Parse(["list", "--origin", "external", "--pg", "18",
                "--category", "spatial"]), all).Single();
        check(route.Name == "postgis" && route.Aliases.Length == 2,
              "one spatial asset exposes three canonical/component names, not three downloads");
        foreach (var alias in new[] { "postgis", "pgrouting", "pg_sphere" })
            check(V1Program.Choose(V1Program.Parse(["download", alias, "--pg", "18"]), all)
                    .Single().RelativePath == spatial.RelativePath, "aliases resolve to one canonical asset: " + alias);
        check(V1Program.Choose(V1Program.Parse(["list", "--query", "PGROUTING"]), all)
                .Single().Name == "postgis", "alias query exposes its canonical package");
        check(V1Program.Choose(V1Program.Parse(["download", "pg_sphere", "--pg", "19"]), all).Length == 0,
              "an alias is never guessed on a PG major where there is no signed alias row");
        check(V1Program.Choose(V1Program.Parse(["download", "pg_show_plans", "--pg", "19"]), all)
                .Single().Origin == "central", "PG19 retains the admitted central route");
        var clashRejected = false;
        try { V1Feed.CheckCanonicalMappings([spatial, Item("pgrouting", "external", 18)]); }
        catch (InvalidDataException) { clashRejected = true; }
        check(clashRejected, "an alias cannot mask a canonical name");
        var reclassificationRejected = false;
        try { V1Feed.CheckCanonicalMappings([spatial, spatial with { PgMajor = 19, Category = "extensions" }]); }
        catch (InvalidDataException) { reclassificationRejected = true; }
        check(reclassificationRejected, "a package cannot change canonical category between asset routes");
        try
        {
            await V1Feed.VerifyEnvelopeAsync(Encoding.UTF8.GetBytes(
                """{"schemaVersion":"pgextwin.catalog.envelope/v1","feedBytesBase64":"","bundle":{}}"""),
                (101, 102), CancellationToken.None);
            check(false, "empty feed must never reach deployment");
        }
        catch (InvalidDataException) { check(true, "empty feed rejected"); }
        await RunEnvelopeIntakeRejectionFixtureAsync(check);
        await FixtureListDownloadVerifyCandidateTests.RunAsync(check);
    }

    // Existing envelope canonicalization before signature parsing. No network,
    // key, trust-root material or actual signed payload is supplied.
    internal static async Task RunEnvelopeIntakeRejectionFixtureAsync(Action<bool,string> check)
    {
        static byte[] Wrapper(string schema, string payload) =>
            JsonSerializer.SerializeToUtf8Bytes(new
            {
                schemaVersion = schema, feedBytesBase64 = payload,
                bundle = new Dictionary<string,string>()
            });

        async Task Reject(byte[] envelope, string expected, string label)
        {
            bool rejected = false;
            try { _ = await V1Feed.VerifyEnvelopeAsync(envelope, (101,102), CancellationToken.None, offline:true); }
            catch (InvalidDataException e) when (e.Message == expected) { rejected = true; }
            check(rejected,label);
        }

        const string canonical = "e30="; // synthetic "{}" bytes, never authentic
        await Reject(Wrapper("pgextwin.catalog.envelope/unknown",canonical),
            "Unsupported signed envelope schema.","unknown envelope schema rejected before signature");
        await Reject(Wrapper(V1Feed.EnvelopeSchema,canonical+" "),
            "Invalid feed payload serialization.","noncanonical Base64 whitespace rejected before signature");
        // Fixed source declares a private 2 MiB decoded-feed cap; keep that production member private.
        const int reviewedMaxFeedBytes = 2 * 1024 * 1024;
        var oversized = Convert.ToBase64String(new byte[reviewedMaxFeedBytes+1]);
        await Reject(Wrapper(V1Feed.EnvelopeSchema,oversized),
            "Invalid feed payload serialization.","decoded feed one byte above existing cap rejected before signature");
        await Reject(Encoding.UTF8.GetBytes(
            """{"schemaVersion":"pgextwin.catalog.envelope/v1","feedBytesBase64":"e30=","bundle":{},"extra":false}"""),
            "Unexpected schema fields.","unexpected envelope field rejected before signature");
    }

    // Existing input size limit; synthetic memory streams only, no HTTP or signature.
    internal static async Task RunBoundedReadFixtureAsync(Action<bool,string> check)
    {
        var limit = V1Feed.MaxEnvelope;
        var exact = new byte[limit];
        exact[0] = 1; exact[65536] = 2; exact[^1] = 3;
        using (var stream = new MemoryStream(exact, writable:false))
        {
            var got = await V1Feed.ReadBoundedAsync(stream, limit, CancellationToken.None);
            check(got.AsSpan().SequenceEqual(exact), "exact envelope limit across read chunks is not truncated");
        }
        using (var stream = new MemoryStream(new byte[limit+1], writable:false))
        {
            bool rejected = false;
            try { _ = await V1Feed.ReadBoundedAsync(stream, limit, CancellationToken.None); }
            catch (InvalidDataException) { rejected = true; }
            check(rejected, "one byte above existing envelope limit is refused");
        }
        using (var stream = new MemoryStream(Array.Empty<byte>(), writable:false))
        {
            var got = await V1Feed.ReadBoundedAsync(stream, limit, CancellationToken.None);
            check(got.Length == 0, "empty stream is not expanded or fabricated");
        }
        using (var stream = new MemoryStream(new byte[]{ 1 }, writable:false))
        using (var cts = new CancellationTokenSource())
        {
            cts.Cancel();
            bool cancelled = false;
            try { _ = await V1Feed.ReadBoundedAsync(stream, limit, cts.Token); }
            catch (OperationCanceledException) { cancelled = true; }
            check(cancelled, "pre-cancelled bounded read propagates cancellation");
        }
    }

    internal static void TestParity(Action<bool, string> check, V1Catalog feed)
    {
        V1Item[] Pick(params string[] args) => V1Program.Choose(V1Program.Parse(args), feed);
        check(Pick("list").SequenceEqual(Pick("list", "--parity", "all")), "parity omitted is all");
        using var empty = JsonDocument.Parse("{}");
        check(V1Parity.Read(empty.RootElement) is null, "unclassified signed v1 row remains unclassified");
        var unclassified = feed with { Items = [feed.Items[0] with { Compatibility = null }, .. feed.Items.Skip(1)] };
        check(V1Program.Choose(V1Program.Parse(["list", "--parity", "all"]), unclassified).Length == feed.Items.Length,
            "unfiltered old signed rows remain available");
        var unavailable = false;
        try { _ = V1Program.Choose(V1Program.Parse(["list", "--parity", "upstream"]), unclassified); }
        catch (V1Error e) when (e.Exit == 5 && e.Code == "parity_not_available") { unavailable = true; }
        check(unavailable, "unclassified rows cannot be mistaken for no matches");
        var oldReceipt = JsonNode.Parse(V1Program.WriteReceipt(unclassified, [unclassified.Items[0]], "sample"))!["packages"]![0]!;
        check(oldReceipt["parity"] is null && oldReceipt["sourcePatch"] is null && oldReceipt["parityReasons"] is null,
            "unclassified receipt retains existing wire shape");
        check(Pick("list", "--parity", "upstream,noted").Length == 2, "list parity union excludes custom ports");
        check(Pick("list", "--origin", "central", "--parity", "upstream,noted").Single().PgMajor == 19,
            "parity selection is applied to the signed route and ANDs with origin");
        check(Pick("download", "sample", "--pg", "19", "--parity", "upstream").Length == 0,
            "single incompatible selection is empty");
        check(Pick("download", "--all", "--origin", "all", "--pg", "all", "--arch", "all", "--parity", "noted").Single().PgMajor == 19,
            "bulk parity restricts slots without broadening origin, major or architecture");
        check(Pick("list", "--parity", "limited").Length == 0, "a reserved parity value can match no signed rows");
        foreach (var invalid in new[]
        {
            new[] { "list", "--parity", "upstream,upstream" }, ["list", "--parity", "all,noted"],
            ["list", "--parity", "upstream,,limited"], ["list", "--parity", ",noted"], ["list", "--parity", "noted,"],
            ["list", "--parity", "noted, upstream"], ["list", "--parity", "NOTED"],
            ["list", "--parity", "unknown"], ["list", "--parity", "upstream", "--parity", "noted"],
            ["verify", "downloads", "--parity", "all"], ["list", "--source-patch", "none"]
        })
        {
            try { _ = V1Program.Parse(invalid); }
            catch (V1Error e) when (e.Exit == 2 && e.Code == "invalid_argument")
            { check(true, "invalid parity option: " + string.Join(' ', invalid)); continue; }
            check(false, "invalid parity option unexpectedly accepted");
        }
        var rejectsMissingMajor = false;
        try { _ = Pick("download", "sample", "--parity", "limited"); }
        catch (V1Error e) when (e.Exit == 2 && e.Code == "invalid_argument") { rejectsMissingMajor = true; }
        check(rejectsMissingMajor, "parity cannot bypass the required major");
        var pinned = feed.Items[1];
        var receipt = JsonNode.Parse(V1Program.WriteReceipt(feed, [pinned], "sample"))!;
        var row = receipt["packages"]![0]!;
        JsonElement Element(JsonNode node)
        {
            using var doc = JsonDocument.Parse(node.ToJsonString());
            return doc.RootElement.Clone();
        }
        V1Program.VerifyReceiptRow(Element(row), pinned);
        check(row["parity"]!.GetValue<string>() == "noted" &&
              row["sourcePatch"]!.GetValue<string>() == "runtime_patch" &&
              row["parityReasons"]![1]!.GetValue<string>() == "runtime_patch_unverified",
              "receipt projects both axes and preserves signed reason order");
        foreach (var alter in new Action<JsonObject>[]
        {
            x => x["parity"] = "custom-port", x => x["sourcePatch"] = "none",
            x => x["parityReasons"] = new JsonArray("runtime_patch_unverified", "build_option"),
            x => x.Remove("parityReasons"), x => x["extra"] = "not-in-signed-row"
        })
        {
            var changed = (JsonObject)row.DeepClone();
            alter(changed);
            try { V1Program.VerifyReceiptRow(Element(changed), pinned); }
            catch (InvalidDataException)
            { check(true, "altered receipt row denied"); continue; }
            check(false, "altered receipt row unexpectedly verified");
        }
        foreach (var bad in new[] {
            """{"sourcePatch":"none","parityReasons":[]}""",
            """{"parity":"upstream","sourcePatch":"none","parityReasons":["os_behavior"]}""",
            """{"parity":"noted","sourcePatch":"none","parityReasons":[]}""",
            """{"parity":"limited","sourcePatch":"none","parityReasons":["other"]}""",
            """{"parity":"noted","sourcePatch":"build-compat","parityReasons":["os_behavior"]}""",
            """{"parity":"noted","sourcePatch":"none","parityReasons":["os_behavior","os_behavior"]}""",
            """{"parity":"unknown","sourcePatch":"none","parityReasons":[]}"""
        })
        {
            using var doc = JsonDocument.Parse(bad);
            try { _ = V1Parity.Read(doc.RootElement); }
            catch (InvalidDataException)
            { check(true, "invalid signed-field shape denied"); continue; }
            check(false, "invalid signed-field shape unexpectedly accepted");
        }
    }
}
