using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace PgExtWin.Releases;

/// <summary>
/// Non-executing format and byte verification of an original .msi package.
/// Reads the MS-CFB header and root directory entry only; never opens file
/// streams inside the installer, invokes Windows Installer, or asserts safety
/// or the executable architecture of code within the package.
/// </summary>
internal static class MsiArtifactIntegrity
{
    internal const int MaxBytes = 64 * 1024 * 1024;
    internal const int MinimumBytes = 3 * 512;
    private static readonly byte[] CompoundMagic = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
    private static readonly Guid InstallerPackage = new("000c1084-0000-0000-c000-000000000046");
    private static readonly Regex ShaHex = new(@"\A[0-9a-f]{64}\z", RegexOptions.CultureInvariant);

    internal static void VerifyBytes(ReadOnlySpan<byte> bytes, long expectedBytes, string expectedSha256)
    {
        if (expectedBytes is < MinimumBytes or > MaxBytes || bytes.Length != expectedBytes ||
            !ShaHex.IsMatch(expectedSha256) ||
            Convert.ToHexStringLower(SHA256.HashData(bytes)) != expectedSha256)
            throw new InvalidDataException("MSI length or digest differs from the signed asset pin.");
        if (!bytes[..8].SequenceEqual(CompoundMagic) || HasAnyNonZero(bytes.Slice(8, 16)) ||
            Read16(bytes, 28) != 0xfffe || Read16(bytes, 32) != 6 ||
            HasAnyNonZero(bytes.Slice(34, 6)) || Read32(bytes, 56) != 4096)
            throw new InvalidDataException("MSI does not have a valid Compound File Binary header.");

        var major = Read16(bytes, 26);
        var shift = Read16(bytes, 30);
        if (major is not (3 or 4) || shift != (major == 3 ? 9 : 12))
            throw new InvalidDataException("MSI Compound File sector parameters are invalid.");
        var sector = 1 << shift;
        if (bytes.Length < 3 * sector || bytes.Length % sector != 0 ||
            (major == 4 && HasAnyNonZero(bytes.Slice(512, sector - 512))))
            throw new InvalidDataException("MSI Compound File boundaries are invalid.");
        var sectors = (uint)(bytes.Length / sector - 1);
        var directories = Read32(bytes, 40);
        var fat = Read32(bytes, 44);
        var directorySector = Read32(bytes, 48);
        if ((major == 3 ? directories != 0 : directories < 1 || directories >= sectors) ||
            fat < 1 || fat >= sectors || directorySector >= sectors)
            throw new InvalidDataException("MSI Compound File directory pointer is invalid.");

        // The File Format specification reserves directory entry 0 for the
        // root storage object. The Installer Package CLSID distinguishes .msi
        // from generic OLE documents, transforms, merge modules, and patches.
        var root = bytes.Slice(checked(((int)directorySector + 1) * sector), 128);
        if (root[66] != 5 || Read16(root, 64) != 22 ||
            !root[..22].SequenceEqual("R\0o\0o\0t\0 \0E\0n\0t\0r\0y\0\0\0"u8) ||
            new Guid(root.Slice(80, 16)) != InstallerPackage)
            throw new InvalidDataException("Compound File root does not identify a Windows Installer package.");
    }

    private static bool HasAnyNonZero(ReadOnlySpan<byte> bytes)
    {
        foreach (var b in bytes)
            if (b != 0)
                return true;
        return false;
    }

    private static ushort Read16(ReadOnlySpan<byte> b, int offset) =>
        BinaryPrimitives.ReadUInt16LittleEndian(b.Slice(offset, 2));

    private static uint Read32(ReadOnlySpan<byte> b, int offset) =>
        BinaryPrimitives.ReadUInt32LittleEndian(b.Slice(offset, 4));
}
