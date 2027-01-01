using System.Buffers.Binary;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using PgExtWin.Cli;
using PgExtWin.Releases;

internal static class MsiAndArchitectureTests
{
    public static void Run(Action<bool, string> check)
    {
        foreach (var shift in new[] { 9, 12 })
        {
            var synthetic = MakeSignatureFixture(shift);
            MsiArtifactIntegrity.VerifyBytes(synthetic, synthetic.Length, Digest(synthetic));
            check(true, "bounded MSI type check accepts CFB fixtures v" + (shift == 9 ? "3" : "4"));
            Denies(() => MsiArtifactIntegrity.VerifyBytes(synthetic, synthetic.Length - 1, Digest(synthetic)),
                "incorrect MSI size", check);
            Denies(() => MsiArtifactIntegrity.VerifyBytes(synthetic, synthetic.Length, new string('a', 64)),
                "incorrect MSI SHA-256", check);
            Denies(() => MsiArtifactIntegrity.VerifyBytes(synthetic[..^1], synthetic.Length - 1, Digest(synthetic[..^1])),
                "truncated MSI with recomputed SHA-256", check);

            var generic = synthetic.ToArray();
            generic[((1 << shift) * 2) + 80] = 0;
            Denies(() => MsiArtifactIntegrity.VerifyBytes(generic, generic.Length, Digest(generic)),
                "generic or wrong CLSID Compound File is not an MSI", check);
            var pointer = synthetic.ToArray();
            BinaryPrimitives.WriteUInt32LittleEndian(pointer.AsSpan(48), uint.MaxValue);
            Denies(() => MsiArtifactIntegrity.VerifyBytes(pointer, pointer.Length, Digest(pointer)),
                "MSI directory arithmetic is bounded under corrupted pointer", check);
        }

        byte[] MakeZip(string member)
        {
            using var memory = new MemoryStream();
            using (var zip = new ZipArchive(memory, ZipArchiveMode.Create, true))
            {
                var entry = zip.CreateEntry(member);
                using var file = entry.Open();
                file.Write("archive-contents"u8);
            }
            return memory.ToArray();
        }
        var zipBytes = MakeZip("README.txt");
        HttpsPinVerifier.VerifyBytes(zipBytes, zipBytes.Length, Digest(zipBytes), "test.zip", "standard");
        check(true, "original ZIP verifier still accepts a bounded ZIP fixture");
        var badZip = MakeZip("../outside.txt");
        Denies(() => HttpsPinVerifier.VerifyBytes(badZip, badZip.Length, Digest(badZip), "test.zip", "standard"),
            "original ZIP verifier still rejects a traversal entry", check);

        var baseRow = new V1Item("driver_test", "driver", "driver tests", "drivers", "standalone", null,
            "x64", "msi", "test-provider", [], "1.0", 1, "v1.0", "driver.msi", 2048, new string('a', 64),
            "https://github.com/example/repo/releases/download/v1.0/driver.msi", "MIT", null,
            "example/repo", 3, 4, 5);
        var x86 = baseRow with { Architecture = "x86", ReleaseId = 6, AssetId = 7 };
        var entries = new V1Catalog(new string('a', 40), "test", new string('b', 64), [15, 16, 17, 18, 19],
            [baseRow, x86], []);
        check(baseRow.RelativePath == "standalone/x64/driver_test/driver.msi" &&
              x86.RelativePath == "standalone/x86/driver_test/driver.msi",
            "identical asset basenames are isolated in architecture directories");
        check(V1Program.Choose(V1Program.Parse(["download", "driver_test", "--arch", "x86"]), entries)
                .Single().Architecture == "x86", "specific standalone selector chooses the requested architecture");
        check(V1Program.Choose(V1Program.Parse(["list", "--arch", "x64"]), entries)
                .Single().Architecture == "x64", "list architecture selector is independent of PG");
        check(V1Program.Choose(V1Program.Parse(["download", "--all", "--pg", "all", "--origin", "standalone",
                "--arch", "all"]), entries).Length == 2, "bulk selecting all architectures is explicit");
        check(V1Program.Choose(V1Program.Parse(["list", "--pg", "18", "--arch", "x86"]), entries).Length == 0,
            "selecting a PG major never accidentally admits a standalone installer");
        var ambiguous = false;
        try { V1Program.Choose(V1Program.Parse(["download", "driver_test"]), entries); }
        catch (V1Error ex) when (ex.Exit == 2 && ex.Code == "ambiguous_target") { ambiguous = true; }
        check(ambiguous, "two architecture variants cannot be silently selected");

        var signedPaths = entries.Items.ToDictionary(row => row.RelativePath, StringComparer.Ordinal);
        var received = new HashSet<string>(StringComparer.Ordinal);
        check(V1Program.FindReceiptAsset(baseRow.RelativePath, signedPaths, received) == baseRow &&
              V1Program.FindReceiptAsset(x86.RelativePath, signedPaths, received) == x86,
            "receipt reopens only exact canonical architecture-relative paths");
        foreach (var invalid in new[] { baseRow.RelativePath, "/" + baseRow.RelativePath,
                                          @"C:\standalone\x64\driver_test\driver.msi",
                                          "standalone/x64/../x86/driver_test/driver.msi",
                                          baseRow.RelativePath.ToUpperInvariant() })
        {
            Denies(() => V1Program.FindReceiptAsset(invalid, signedPaths, received),
                "receipt rejects duplicate, rooted, traversal or noncanonical path: " + invalid, check);
        }

        var dir = Path.Combine(Path.GetTempPath(), "pgextwin-output-arch-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            Directory.CreateDirectory(Path.Combine(dir, "out-X64"));
            var refused = false;
            try { using var scope = new AtomicOriginalBatchDirectory(dir, "out-x64"); }
            catch (IOException) { refused = true; }
            check(refused, "stage refuses an existing case-insensitive destination");
            check(Directory.EnumerateFileSystemEntries(dir).Count() == 1,
                "refusing existing output does not create files or overwrite it");
        }
        finally { Directory.Delete(dir, true); }
    }

    public static void VerifyPinnedUpstream(string path, string expectedSize, string expectedSha)
    {
        var info = new FileInfo(path);
        if (info.Length is < MsiArtifactIntegrity.MinimumBytes or > MsiArtifactIntegrity.MaxBytes)
            throw new InvalidDataException("Expected a bounded MSI.");
        var original = File.ReadAllBytes(path);
        MsiArtifactIntegrity.VerifyBytes(original, long.Parse(expectedSize, NumberStyles.None,
            CultureInfo.InvariantCulture), expectedSha);
        Console.WriteLine($"{info.Name}: PASS MSI TYPE, {info.Length} bytes, SHA-256={Digest(original)}; NOT EXECUTED");
    }

    internal static byte[] MakeSignatureFixture(int shift)
    {
        var sector = 1 << shift;
        var bytes = new byte[sector * 3];
        new byte[] { 0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1 }.CopyTo(bytes, 0);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(24), 0x3e);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(26), (ushort)(shift == 9 ? 3 : 4));
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(28), 0xfffe);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(30), (ushort)shift);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(32), 6);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(40), (uint)(shift == 9 ? 0 : 1));
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(44), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(48), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(56), 4096);
        var entry = bytes.AsSpan(sector * 2, 128);
        "R\0o\0o\0t\0 \0E\0n\0t\0r\0y\0\0\0"u8.CopyTo(entry);
        BinaryPrimitives.WriteUInt16LittleEndian(entry[64..], 22);
        entry[66] = 5;
        new Guid("000c1084-0000-0000-c000-000000000046").TryWriteBytes(entry[80..]);
        return bytes;
    }

    private static string Digest(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    private static void Denies(Action action, string name, Action<bool,string> check)
    {
        try { action(); }
        catch (InvalidDataException) { check(true, name); return; }
        check(false, name);
    }
}
