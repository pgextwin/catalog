using System.Text;
using PgExtWin.Cli;

internal static class CliV1ContractTests
{
    public static async Task RunAsync(Action<bool, string> check)
    {
        static V1Item Item(string name, string origin, int? major, string version = "1.0") =>
            new(name, name.ToUpperInvariant(), "summary " + name, "extensions", origin, major, "x64", "zip", "test-provider", [],
                version, 1, "v" + version, name + ".zip", 123, new string('a', 64),
                "https://github.com/example/project/releases/download/v1.0/" + name + ".zip",
                "PostgreSQL", "standard", "example/project", 1, 2, 3);

        var fixtures = new V1Catalog(new string('c', 40), "catalog-feed-fixture", new string('b', 64),
            [15, 16, 17, 18, 19],
            [Item("sample", "external", 18), Item("sample", "central", 19, "2.0"),
             Item("tool", "standalone", null)], []);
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
    }
}
