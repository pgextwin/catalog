namespace PgExtWin.Cli;

internal static class CommandHelp
{
    public static void WriteOverview() => Console.Error.WriteLine("""
        pgextwin — browse and download Windows x64 PostgreSQL packages

          pgextwin list                  List available packages from the signed Catalog feed.
          pgextwin search TERM           Search available packages in the signed Catalog feed.
          pgextwin download ITEM         Download one named item.
          pgextwin download-all          Download a selection in bulk.
          pgextwin verify external       Check local provider ZIPs against a review ledger.
          pgextwin verify report         Authenticate a signed report for one extension.
          pgextwin --version             Show the CLI version.
          pgextwin --help                Show this overview.

        Run pgextwin COMMAND --help or pgextwin help COMMAND for command usage.
        Add --verbose for timestamped diagnostics on stderr.
        """);

    public static bool TryWriteForCommand(string[] args)
    {
        var command = args switch
        {
            [var name, "--help" or "-h"] => name,
            ["help", var name] => name,
            ["help", "verify", var subcommand] => "verify " + subcommand,
            ["verify", var subcommand, "--help" or "-h"] => "verify " + subcommand,
            _ => null
        };
        var help = command switch
        {
            "list" => """
                List available packages from the signed unified Catalog feed (v4) or a local Catalog.

                  pgextwin list [--source pgextwin|external|all] [--category CATEGORY] [--pg MAJOR[.MINOR]|all] [--format text|json]
                  pgextwin list --catalog-dir DIR [--source pgextwin|external|all] [--pg MAJOR[.MINOR]|all] [--format text|json]

                --source filters origins (pgextwin=central/legacy, external=external/standalone, all=all origins).
                Categories are extensions, spatial, tools, and drivers.
                Omit --pg to include all recorded majors. For list and search, 18.7 selects packages for major 18.
                Major-independent packages match any major. Exit code 3 means no matching packages.
                """,
            "search" => """
                Search available packages in the signed unified Catalog feed (v4) or a local Catalog for TERM.
                TERM must not be blank; leading and trailing whitespace is ignored.

                  pgextwin search TERM [--source pgextwin|external|all] [--category CATEGORY] [--pg MAJOR[.MINOR]|all] [--format text|json]
                  pgextwin search TERM --catalog-dir DIR [--source pgextwin|external|all] [--pg MAJOR[.MINOR]|all] [--format text|json]

                --source filters origins (pgextwin=central/legacy, external=external/standalone, all=all origins).
                Categories are extensions, spatial, tools, and drivers.
                Omit --pg to include all recorded majors. For list and search, 18.7 selects packages for major 18.
                Major-independent packages match any major. Exit code 3 means no matching packages.
                """,
            "download" => """
                Download one named item for the selected PostgreSQL target from the signed unified Catalog feed (v4).

                  pgextwin download ITEM [--source pgextwin|external|all] [--version EXACT] [--pg MAJOR|all] [--category CATEGORY] [--output DIR]
                  pgextwin download ITEM --source pgextwin --pg MAJOR [--version EXACT] [--output DIR]

                --source filters origins in the signed Catalog feed (pgextwin=central/legacy, external=external/standalone, all=all).
                --version selects an exact recorded version. The default is the version marked latest in the Catalog.
                Categories are extensions, spatial, tools, and drivers.
                Use an existing output directory. The default is the current directory.
                """,
            "download-all" => """
                Download a selection of packages in bulk from the signed unified Catalog feed (v4).

                  pgextwin download-all [--source pgextwin|external|all] --pg MAJOR|all [--category CATEGORY] [--output DIR] [--latest]

                With no source or category specified, bulk downloads select pgextwin (central/legacy) packages from the signed Catalog feed.
                --source filters origins (pgextwin, external, all). Categories are extensions, spatial, tools, and drivers.
                Use download ITEM [--version EXACT] to select one recorded version.
                Use an existing output directory. The default is the current directory.
                """,
            "verify" => """
                Verify local inputs.

                  pgextwin verify external --help    Check local provider ZIPs against a review ledger.
                  pgextwin verify report --help      Authenticate a signed report for one extension.
                """,
            "verify external" or "verify-external-all" => """
                Check the size, SHA-256, and structure of local provider ZIPs against a review ledger.

                  pgextwin verify external --ledger FILE --input-dir DIR --pg MAJOR|all

                The input directory contains pgMAJOR/EXTENSION/ASSET_NAME paths.
                """,
            "verify report" or "verify-report" => """
                Authenticate a signed report for one extension against independently pinned local inputs.

                  pgextwin verify report ITEM --pg MAJOR --catalog-dir DIR --policy FILE --policy-sha256 HEX
                    --trusted-root-sha256 HEX --p1-verifier-sha256 HEX --report FILE --signature FILE
                    --authority-key PEM --authority-key-sha256 HEX
                """,
            _ => null
        };
        if (help is null)
            return false;

        Console.Error.WriteLine(help);
        return true;
    }
}
