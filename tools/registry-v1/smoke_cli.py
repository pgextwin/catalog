"""Smoke the real pgextwin entry point, never enabling signing bypasses."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

SCHEMA = "pgextwin.cli.result/v1"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("entry", nargs=argparse.REMAINDER,
                        help="full command, e.g. dotnet /path/pgextwin.dll")
    args = parser.parse_args()
    assert args.entry, "CLI executable/command is required"

    def run(*argv):
        return subprocess.run(args.entry + list(argv), capture_output=True, timeout=15)

    help_output = run("--help")
    assert help_output.returncode == 0 and help_output.stderr == b""
    assert all(x in help_output.stdout for x in (b"pgextwin list", b"pgextwin download", b"pgextwin verify"))
    assert b"unknown-batch" not in help_output.stdout
    version = run("--version")
    assert version.returncode == 0 and version.stdout.strip() == b"1.0.0" and version.stderr == b""

    def expect_error(exit_code, error_code, *arguments):
        result = run(*arguments)
        assert result.returncode == exit_code and result.stdout == b"", (arguments, result.stderr)
        assert not result.stderr.startswith(b"\xef\xbb\xbf")
        report = json.loads(result.stderr)
        assert report["schemaVersion"] == SCHEMA and report["status"] == "error", report
        assert report["error"]["code"] == error_code, report

    for invalid in [("--pg", "18.7"), ("--provider-group", "external"), ("--emit-as", "json"),
                    ("--root-path", "."), ("--json", "--verbose")]:
        extra = invalid if invalid[0] == "--json" else invalid + ("--json",)
        expect_error(2, "invalid_argument", "list", *extra)
    expect_error(2, "invalid_argument", "download", "--all", "--pg", "all", "--json")
    expect_error(2, "invalid_argument", "download", "--all", "--origin", "all", "--json")
    expect_error(2, "invalid_argument", "unknown-batch", "--json")
    expect_error(2, "invalid_argument", "download", "--all", "--pg", "all", "--origin", "all", "--json")
    expect_error(2, "invalid_argument", "download", "tool", "--arch", "all", "--json")
    expect_error(2, "invalid_argument", "list", "--arch", "unknown", "--json")
    expect_error(2, "invalid_argument", "verify", ".", "--arch", "x64", "--json")
    with tempfile.TemporaryDirectory() as d:
        expect_error(6, "local_io_error", "verify", str(Path(d) / "absent"), "--json")
        Path(d, "CATALOG-ENVELOPE.json").write_text(
            '{"schemaVersion":"pgextwin.catalog.envelope/v1","feedBytesBase64":"","bundle":{}}',
            encoding="utf-8")
        expect_error(5, "verification_failed", "verify", d, "--json")
    print("16 CLI process checks passed: help/version, flag/filter guards, JSON failures and unsigned envelope rejection.")


if __name__ == "__main__":
    main()
