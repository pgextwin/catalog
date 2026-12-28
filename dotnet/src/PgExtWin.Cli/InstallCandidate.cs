using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Text.Json;
using System.Text.RegularExpressions;
using PgExtWin.Core;
using PgExtWin.Releases;

namespace PgExtWin.Cli;

internal sealed record InstallArguments(string Name, string Version, int Revision, string PgConfig,
    string? Bundle, string? Cache, string? ProofDirectory, bool Offline, bool Apply, bool Replace, bool Json);

internal sealed record TargetIdentity(string Root, int Major, string Architecture);
internal sealed record InstallFile(string RelativePath, string Sha256, byte[] Bytes);
internal sealed record InstallGrant(string Name, string Version, int Revision, string AssetSha256,
    long Sequence, IReadOnlyDictionary<string,string> Files);

internal static class InstallCandidate
{
    internal const int MaxAsset = 128 * 1024 * 1024;
    private const int MaxExpandedInstall = 192 * 1024 * 1024;
    private const int MaxSingleFile = 96 * 1024 * 1024;
    private static readonly Regex SafeVersion = new(@"\A[0-9A-Za-z][0-9A-Za-z._+-]{0,79}\z");
    private static readonly Regex Component = new(@"\A[A-Za-z0-9][A-Za-z0-9_.+-]{0,119}\z");
    private static readonly Regex Device = new(@"\A(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])\z", RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);

    public static InstallArguments Parse(string[] args)
    {
        V1Error usage(string s) => new(2, "invalid_argument", s);
        if (args.Length < 2 || args[0] != "install" ||
            !V1Feed.NamePattern.IsMatch(args[1].ToLowerInvariant()))
            throw usage("install requires one package name; see install --help.");
        var values = new Dictionary<string,string>(StringComparer.Ordinal);
        var flags = new HashSet<string>(StringComparer.Ordinal);
        for (var i=2; i<args.Length; i++)
        {
            var a=args[i];
            if (a is "--offline" or "--apply" or "--replace" or "--json")
            {
                if (!flags.Add(a)) throw usage("Duplicate option.");
            }
            else if (a is "--version" or "--revision" or "--pg-config" or "--bundle" or "--cache" or "--proof-dir")
            {
                if (++i >= args.Length || string.IsNullOrWhiteSpace(args[i]) || args[i].StartsWith("--",StringComparison.Ordinal) ||
                    args[i].Any(char.IsControl) || !values.TryAdd(a,args[i]))
                    throw usage("Missing, invalid or duplicate option value.");
            }
            else throw usage("Unknown install option.");
        }
        var version=values.GetValueOrDefault("--version");
        var r=values.GetValueOrDefault("--revision");
        var pg=values.GetValueOrDefault("--pg-config");
        if (version is null || !SafeVersion.IsMatch(version) || r is null ||
            !int.TryParse(r,NumberStyles.None,CultureInfo.InvariantCulture,out var revision) ||
            revision <= 0 || r != revision.ToString(CultureInfo.InvariantCulture) ||
            pg is null || !Path.IsPathFullyQualified(pg))
            throw usage("Use an exact --version, exact --revision and a fully qualified --pg-config.");
        var b=values.GetValueOrDefault("--bundle");
        var c=values.GetValueOrDefault("--cache");
        var proof=values.GetValueOrDefault("--proof-dir");
        if ((b is not null && c is not null) || (flags.Contains("--offline") && b is null && c is null) ||
            (flags.Contains("--replace") && !flags.Contains("--apply")))
            throw usage("Choose one of --bundle or --cache; offline needs one. --replace requires --apply.");
        foreach (var p in new[]{b,c,proof})
            if(p is not null && !Path.IsPathFullyQualified(p)) throw usage("Local input paths must be fully qualified.");
        return new(args[1].ToLowerInvariant(),version,revision,pg,b,c,proof,
            flags.Contains("--offline") || b is not null || c is not null,
            flags.Contains("--apply"),flags.Contains("--replace"),flags.Contains("--json"));
    }

    // This deliberately refuses to run pg_config supplied on the command line.
    // Only a regular, local, standard Windows prefix is eligible.
    public static TargetIdentity ReadWindowsTarget(string pgConfig)
    {
        if (!OperatingSystem.IsWindows())
            throw new V1Error(6, "unsupported_install_target", "Install requires a supported local Windows PostgreSQL prefix.");
        var full=Path.GetFullPath(pgConfig);
        if (full.Length < 4 || full[1]!=':' || full[2]!=Path.DirectorySeparatorChar ||
            Path.GetFileName(full)!="pg_config.exe" || !string.Equals(Path.GetFileName(Path.GetDirectoryName(full)),
                "bin",StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Use a local drive with PostgreSQL bin/pg_config.exe.");
        var bin=Path.GetDirectoryName(full)!;
        var root=Path.GetDirectoryName(bin)!;
        if (new DriveInfo(Path.GetPathRoot(root)!).DriveType != DriveType.Fixed ||
            !string.Equals(new DriveInfo(Path.GetPathRoot(root)!).DriveFormat,"NTFS",StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("A fixed local NTFS PostgreSQL root is required.");
        foreach (var path in new[]{root,bin,Path.Combine(root,"lib"),Path.Combine(root,"share","extension")})
            AtomicStageGuard.RequireNoReparsePointsInAncestors(path);
        var server=Path.Combine(bin,"postgres.exe");
        var confMachine=ReadPeFile(full);
        var serverMachine=ReadPeFile(server);
        if (confMachine!=serverMachine) throw new InvalidDataException("PostgreSQL executables disagree on architecture.");
        var pgv=FileVersionInfo.GetVersionInfo(full);
        var sev=FileVersionInfo.GetVersionInfo(server);
        var major=pgv.FileMajorPart;
        if (major is <15 or >32 || major!=sev.FileMajorPart || sev.FileMinorPart!=pgv.FileMinorPart)
            throw new InvalidDataException("Could not independently identify matching PostgreSQL version resources.");
        return new(root,major,confMachine);
    }

    private static string ReadPeFile(string path)
    {
        using var r=OpenRegular(path);
        var n=r.Length;
        if(n is <512 or >256*1024*1024) throw new InvalidDataException("Unexpected PostgreSQL executable size.");
        Span<byte> b=stackalloc byte[64];r.ReadExactly(b);
        if(b[0]!=0x4d || b[1]!=0x5a) throw new InvalidDataException("Not a PostgreSQL PE executable.");
        var pe=BinaryPrimitives.ReadInt32LittleEndian(b[60..]);
        if(pe<64 || pe>n-64) throw new InvalidDataException("Invalid PE header offset.");
        r.Position=pe;r.ReadExactly(b);
        return ReadPeHeader(b, mustBeDll:false);
    }

    internal static FileStream OpenRegular(string path)
    {
        AtomicStageGuard.RequireNoReparsePointsInAncestors(Path.GetDirectoryName(path)!);
        var a=File.GetAttributes(path);
        if((a&(FileAttributes.ReparsePoint|FileAttributes.Directory|FileAttributes.Device))!=0)
            throw new InvalidDataException("Only regular local input files are permitted.");
        return new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
    }

    internal static string ReadPeHeader(ReadOnlySpan<byte> h,bool mustBeDll)
    {
        if(h.Length<26 || !h[..4].SequenceEqual("PE\0\0"u8))
            throw new InvalidDataException("Invalid portable executable header.");
        var machine=BinaryPrimitives.ReadUInt16LittleEndian(h[4..]);
        var characteristics=BinaryPrimitives.ReadUInt16LittleEndian(h[22..]);
        var type=BinaryPrimitives.ReadUInt16LittleEndian(h[24..]);
        if((characteristics&2)==0 || ((characteristics&0x2000)!=0)!=mustBeDll)
            throw new InvalidDataException("Executable kind is not eligible.");
        return (machine,type) switch
        {
            (0x8664,0x20b)=>"x64",
            (0x14c,0x10b)=>"x86",
            _=>throw new InvalidDataException("Unexpected architecture.")
        };
    }

    internal static string ReadDllArchitecture(ReadOnlySpan<byte> payload) => ReadNativeArchitecture(payload,true);

    internal static string ReadExeArchitecture(ReadOnlySpan<byte> payload) => ReadNativeArchitecture(payload,false);

    private static string ReadNativeArchitecture(ReadOnlySpan<byte> payload,bool mustBeDll)
    {
        if(payload.Length<512 || payload[0]!=0x4d || payload[1]!=0x5a)
            throw new InvalidDataException("Invalid native extension.");
        var offset=BinaryPrimitives.ReadInt32LittleEndian(payload[60..]);
        if(offset<64 || offset>payload.Length-26) throw new InvalidDataException("Invalid native extension header.");
        return ReadPeHeader(payload[offset..],mustBeDll);
    }

    internal static bool SafePart(string s) => Component.IsMatch(s) &&
        !s.EndsWith('.') && !Device.IsMatch(s.Split('.')[0]);

    private static readonly HashSet<string> StatsinfoPaths = new(StringComparer.Ordinal)
    {
        "lib/pg_statsinfo.dll", "bin/pg_statsinfod.exe", "bin/pg_statsinfo.exe",
        "share/contrib/pg_statsinfo.sql", "share/contrib/pg_statsrepo.sql",
        "share/contrib/pg_statsrepo_alert.sql"
    };
    internal static bool IsStatsinfo(string name) => name == "pg_statsinfo";
    internal static bool IsStatsinfoReservedPath(string p) => StatsinfoPaths.Contains(p,StringComparer.OrdinalIgnoreCase);

    // Retain the existing general layout policy. The monitoring set has no
    // extension control/extension SQL install route, only these six exact paths.
    internal static bool InstallPath(string p) => InstallPath("",p);

    internal static bool InstallPath(string name,string p)
    {
        if(p.Length>220) return false;
        var c=p.Split('/');
        if(c.Any(s=>!SafePart(s))) return false;
        if(IsStatsinfo(name)) return StatsinfoPaths.Contains(p);
        if(IsStatsinfoReservedPath(p)) return false;
        return c is ["lib",_] && c[^1].EndsWith(".dll",StringComparison.Ordinal) ||
            c is ["share","extension",_] &&
            (c[^1].EndsWith(".control",StringComparison.Ordinal)||c[^1].EndsWith(".sql",StringComparison.Ordinal)) ||
            c is ["share","extension",_,_] && c[^1].EndsWith(".csv",StringComparison.Ordinal);
    }

    internal static void RequireStatsinfoLayout(string name,IEnumerable<string> paths)
    {
        if(!IsStatsinfo(name)) return;
        var actual=paths.ToArray();
        if(actual.Length!=StatsinfoPaths.Count || !StatsinfoPaths.SetEquals(actual))
            throw new InvalidDataException("pg_statsinfo requires exactly six monitoring-set paths.");
    }

    public static V1Item Choose(InstallArguments a,TargetIdentity target,IEnumerable<V1Item> entries)
    {
        var matches=entries.Where(x=>(x.Name==a.Name||x.Aliases.Any(y=>y.Name==a.Name)) &&
            x.PgMajor==target.Major && x.Architecture==target.Architecture && x.Version==a.Version &&
            x.PackagingRevision==a.Revision).ToArray();
        if(matches.Length!=1) throw new V1Error(matches.Length==0?3:2,
            matches.Length==0?"no_match":"ambiguous_target","Exact package, revision, PG and architecture must match once.");
        var p=matches[0];
        if(p is not {Origin:"central",AssetKind:"zip",Category:"extensions",Repository:"pgextwin/build"})
            throw new V1Error(5,"install_route_not_approved",
                "Only individually approved central extension ZIPs are in the first install scope; MSI, external and standalone routes remain downloads.");
        return p;
    }

    public static InstallFile[] BuildPlan(byte[] bytes,V1Item target,InstallGrant grant)
    {
        if(bytes.Length<1 || bytes.Length>MaxAsset || bytes.LongLength!=target.Bytes ||
            StrictJson.Sha256(bytes)!=target.Sha256 || target.Sha256!=grant.AssetSha256 ||
            target.Name!=grant.Name || target.Version!=grant.Version || target.PackagingRevision!=grant.Revision)
            throw new InvalidDataException("Installation grant does not cover the original asset bytes.");
        HttpsPinVerifier.VerifyBytes(bytes,target.Bytes,target.Sha256,target.AssetName,target.ZipProfile);
        // DLL-only extensions (no control/SQL), alias control files and empty
        // SQL members are part of the signed grant roster; the grant file list
        // itself is the placement authority.
        if(grant.Files.Count is <1 or >768)
            throw new InvalidDataException("Signed installation manifest size is outside the approved profile.");
        RequireStatsinfoLayout(grant.Name,grant.Files.Keys);
        using var z=new ZipArchive(new MemoryStream(bytes,false),ZipArchiveMode.Read);
        var seen=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var result=new List<InstallFile>();
        long expanded=0;
        foreach(var e in z.Entries)
        {
            var p=e.FullName;
            if(p.Length>220 || !seen.Add(p) || (e.ExternalAttributes&0x400)!=0 ||
                ((e.ExternalAttributes>>16)&0xf000) is not (0 or 0x8000 or 0x4000))
                throw new InvalidDataException("Unsafe or colliding archive member.");
            if(!grant.Files.TryGetValue(p,out var pin))
            {
                // Existing integrity verifier still checks the complete original ZIP.
                // Do not place excluded documentation, metadata or vendor binaries.
                if(IsStatsinfoReservedPath(p) || InstallPath(grant.Name,p) ||
                    p.StartsWith("lib/",StringComparison.OrdinalIgnoreCase) ||
                    p.StartsWith("share/extension/",StringComparison.OrdinalIgnoreCase) && !p.EndsWith('/') ||
                    IsStatsinfo(grant.Name) && !p.EndsWith('/') &&
                    (p.StartsWith("bin/",StringComparison.OrdinalIgnoreCase) || p.StartsWith("share/",StringComparison.OrdinalIgnoreCase)))
                    throw new InvalidDataException("Unexpected file under a target install directory.");
                continue;
            }
            if(!InstallPath(grant.Name,p) || e.Length is <0 or >MaxSingleFile ||
                (expanded+=e.Length)>MaxExpandedInstall || !V1Feed.Hex64.IsMatch(pin))
                throw new InvalidDataException("File is outside the approved installation layout or bounds.");
            using var s=e.Open();var data=new byte[checked((int)e.Length)];s.ReadExactly(data);
            if(s.ReadByte()!=-1 || StrictJson.Sha256(data)!=pin)
                throw new InvalidDataException("Installed member does not match signed SHA-256.");
            if(p.StartsWith("lib/",StringComparison.Ordinal) && ReadDllArchitecture(data)!=target.Architecture)
                throw new InvalidDataException("Native extension architecture does not match the PostgreSQL server.");
            if(IsStatsinfo(grant.Name) && p.StartsWith("bin/",StringComparison.Ordinal) &&
                ReadExeArchitecture(data)!=target.Architecture)
                throw new InvalidDataException("Monitoring executable architecture does not match the PostgreSQL server.");
            result.Add(new(p,pin,data));
        }
        if(result.Count!=grant.Files.Count || !seen.All(x=>!x.Contains('\\') && !x.StartsWith('/')))
            throw new InvalidDataException("Incomplete manifest or unsupported archive structure.");
        RequireStatsinfoLayout(grant.Name,result.Select(x=>x.RelativePath));
        return [.. result.OrderBy(x=>x.RelativePath,StringComparer.Ordinal)];
    }

    internal static async Task<byte[]> ReadFileBounded(string path,int max,CancellationToken cancel)
    {
        await using var f=OpenRegular(path);
        if(f.Length<1 || f.Length>max) throw new InvalidDataException("Invalid input size.");
        return await V1Feed.ReadBoundedAsync(f,max,cancel);
    }
}
