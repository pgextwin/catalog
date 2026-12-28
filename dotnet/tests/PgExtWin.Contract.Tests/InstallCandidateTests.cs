using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Text;
using System.Text.Json;
using PgExtWin.Cli;
using PgExtWin.Core;
using PgExtWin.Releases;

internal static class InstallCandidateTests
{
    public static async Task RunAsync(Action<bool,string> check)
    {
        check(typeof(InstallTransactionCandidate).Assembly == typeof(InstallCandidateTests).Assembly &&
            typeof(InstallCandidate).Assembly.GetType("PgExtWin.Cli.InstallTransactionCandidate", throwOnError: false) is null,
            "scratch transaction writer is compiled into the contract test assembly only");
        var d=Directory.CreateTempSubdirectory("pgextwin-install-fixtures-").FullName;
        try
        {
            AtomicStageGuard.InitializeStageDirectory(d);
            var cfg=Path.Combine(d,"bin","pg_config.exe");
            var a=InstallCandidate.Parse(["install","Vector","--version","1.2.3","--revision","2","--pg-config",cfg,
                "--offline","--cache",Path.Combine(d,"cache"),"--json"]);
            check(a is {Offline:true,Apply:false,Replace:false,Name:"vector",Revision:2},"install argument mode exact and dry-run default");
            CheckReject<V1Error>(()=>InstallCandidate.Parse(["install","vector","--pg-config",cfg]),check,"version and revision required");
            CheckReject<V1Error>(()=>InstallCandidate.Parse(["install","vector","--version","1","--revision","1",
                "--pg-config",cfg,"--offline"]),check,"offline requires local input");
            CheckReject<V1Error>(()=>InstallCandidate.Parse(["install","vector","--version","1","--revision","1",
                "--pg-config",cfg,"--bundle",d,"--cache",d]),check,"cache and bundle mutually exclusive");
            CheckReject<V1Error>(()=>InstallCandidate.Parse(["install","vector","--version","1","--revision","1",
                "--pg-config",cfg,"--replace"]),check,"replace requires apply");
            var cache=V1Program.Parse(["download","vector","--pg","16","--cache",d]);
            check(cache.Cache==d && cache.Output is null,"download cache retains existing output bundle format");
            CheckReject<V1Error>(()=>V1Program.Parse(["download","vector","--pg","16","--cache",d,"--output","other"]),
                check,"download refuses competing output and cache destinations");
            check(InstallCandidate.InstallPath("lib/vector.dll") &&
                InstallCandidate.InstallPath("share/extension/vector--1.2.3.sql") &&
                InstallCandidate.InstallPath("share/extension/anon/address.csv"),"explicit install path allowlist");
            foreach(var bad in new[]{"share/extension","bin/tool.exe","lib/vector.txt","lib/vector.dll.","lib/aux.dll","share/extension/unknown.ps1","share/extension/schema.sql:stream"})
                check(!InstallCandidate.InstallPath(bad),"path policy excludes unsuitable member: "+bad);
            var pe=new byte[128];"PE\0\0"u8.CopyTo(pe);
            BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(4),0x8664);
            BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(22),0x2002);
            BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(24),0x20b);
            check(InstallCandidate.ReadPeHeader(pe,true)=="x64","AMD64 DLL fixture parses");
            CheckReject<InvalidDataException>(()=>InstallCandidate.ReadPeHeader(pe,false),check,"DLL is not a PostgreSQL server executable");
            CheckReject<V1Error>(()=>InstallTrust.Policy.FromTrustedAssembly(),check,"default build has no unsigned install authority");
            var t=new TargetIdentity(d,16,"x64");
            var item=new V1Item("vector","Vector","Test","extensions","central",16,"x64","zip","build",
                [new("v_alias","1.2.3")],"1.2.3",2,"vector/1.2.3","vector.zip",100,new string('a',64),
                "https://github.com/pgextwin/build/releases/download/vector/1.2.3/vector.zip","PostgreSQL",
                "extension", "pgextwin/build",4242424242,50,60);
            check(InstallCandidate.Choose(a,t,[item])==item,"only exact package/revision/PG/architecture");
            CheckReject<V1Error>(()=>InstallCandidate.Choose(a,t,[item with { PackagingRevision=3 }]),check,"revision mismatch denied");
            CheckReject<V1Error>(()=>InstallCandidate.Choose(a,t,[item with { Origin="external",Repository="other/x" }]),check,"external provenance policy not enrolled");
            var feed=new V1Catalog(new string('b',40),"catalog-feed-"+new string('b',40),new string('c',64),[16],[item],[]);
            var now=DateTimeOffset.Parse("2026-12-21T09:00:00Z");
            using var valid=Manifest(feed,item,30,now.AddDays(-2),now.AddDays(3));
            var parsed=InstallTrust.ParseGrant(valid.RootElement,feed,item,10,now,out var commit);
            check(parsed.Grant.Sequence==30 && parsed.Grant.Files.Count==2 && commit==feed.Commit &&
                parsed.ProvenanceKind=="legacy-slsa",
                "signed-payload contract binds exact immutable metadata before proof application");
            CheckReject<InvalidDataException>(()=>InstallTrust.ParseGrant(valid.RootElement,feed,item,31,now,out _),
                check,"compiled policy minimum defends offline replay");
            CheckReject<InvalidDataException>(()=>InstallTrust.ParseGrant(valid.RootElement,feed,item,1,now.AddDays(4),out _),
                check,"expired local approval denied");
            CheckReject<InvalidDataException>(()=>InstallTrust.ParseGrant(valid.RootElement,feed,item with {PgMajor=17},1,now,out _),
                check,"authorization cannot cross PG major");
            RunStatsinfoLayout(check,now);
            var old=Fixture(30,"old");var newer=Fixture(31,"new");
            var root=NewRoot(d,"normal");
            check(InstallTransactionCandidate.ApplyToProtectedScratch(root,old.Grant,old.Files,false,default)==2,
                "first atomic local install two files");
            check(InstallTransactionCandidate.ApplyToProtectedScratch(root,old.Grant,old.Files,false,default)==0,
                "same signed package is idempotent");
            CheckReject<InvalidDataException>(()=>InstallTransactionCandidate.ApplyToProtectedScratch(root,newer.Grant,newer.Files,false,default),
                check,"existing owned bytes cannot be overwritten without --replace");
            check(InstallTransactionCandidate.ApplyToProtectedScratch(root,newer.Grant,newer.Files,true,default)==2,
                "explicit replace only matching owned bytes");
            check(newer.Files.All(f=>Hash(root,f.RelativePath)==f.Sha256),"new data read back exactly");
            var sameGeneration=Fixture(31,"other approved bytes");
            CheckReject<InvalidDataException>(()=>InstallTransactionCandidate.ApplyToProtectedScratch(root,
                sameGeneration.Grant,sameGeneration.Files,true,default),check,"same generation cannot replace installed asset identity");
            var refresh=newer.Grant with {Sequence=32};
            check(InstallTransactionCandidate.ApplyToProtectedScratch(root,refresh,newer.Files,false,default)==0,
                "fresh authorization for same bytes updates watermark without replacing bytes");
            CheckReject<InvalidDataException>(()=>InstallTransactionCandidate.ApplyToProtectedScratch(root,newer.Grant,newer.Files,false,default),
                check,"same digest cannot bypass refreshed authorization watermark");
            CheckReject<InvalidDataException>(()=>InstallTransactionCandidate.ApplyToProtectedScratch(root,old.Grant,old.Files,true,default),
                check,"previous sequence denied");
            var dirty=NewRoot(d,"unknown");
            File.WriteAllText(Path.Combine(dirty,"lib","vector.dll"),"manual");
            CheckReject<InvalidDataException>(()=>InstallTransactionCandidate.ApplyToProtectedScratch(dirty,old.Grant,old.Files,true,default),
                check,"unknown file not adopted");
            check(File.ReadAllText(Path.Combine(dirty,"lib","vector.dll"))=="manual","manual file preserved");
            File.WriteAllText(Path.Combine(root,"lib","vector.dll"),"outside update");
            var latest=Fixture(33,"latest");
            CheckReject<InvalidDataException>(()=>InstallTransactionCandidate.ApplyToProtectedScratch(root,latest.Grant,latest.Files,true,default),
                check,"locally changed owned file preserved");

            var roll=NewRoot(d,"rollback");
            InstallTransactionCandidate.ApplyToProtectedScratch(roll,old.Grant,old.Files,false,default);
            CheckReject<IOException>(()=>InstallTransactionCandidate.ApplyToProtectedScratch(roll,newer.Grant,newer.Files,true,default,
                _=>throw new IOException("scratch simulated interruption")),
                check,"mid-commit I/O failure rolls back");
            check(old.Files.All(f=>Hash(roll,f.RelativePath)==f.Sha256),"rollback byte parity");
            var killed=NewRoot(d,"abrupt");
            InstallTransactionCandidate.ApplyToProtectedScratch(killed,old.Grant,old.Files,false,default);
            var pi=new ProcessStartInfo(Environment.ProcessPath!){UseShellExecute=false};
            if(Path.GetFileNameWithoutExtension(Environment.ProcessPath!).Equals("dotnet",StringComparison.OrdinalIgnoreCase))
                pi.ArgumentList.Add(Assembly.GetExecutingAssembly().Location);
            pi.ArgumentList.Add("--interrupt-install-fixture");pi.ArgumentList.Add(killed);
            using var child=Process.Start(pi)??throw new InvalidOperationException("Could not start isolated crash fixture.");
            using var c=new CancellationTokenSource(TimeSpan.FromSeconds(15));
            await child.WaitForExitAsync(c.Token);
            check(child.ExitCode==73 && File.Exists(Path.Combine(killed,".pgextwin-install","JOURNAL.json")),
                "actual separate process exit preserves journal");
            check(Hash(killed,newer.Files[0].RelativePath)==newer.Files[0].Sha256,"crash fixture really changed first file");
            CheckReject<InvalidDataException>(()=>InstallTransactionCandidate.RecoverProtectedScratch(killed,old.Grant,old.Files),check,
                "recovery fails without exact original grant");
            InstallTransactionCandidate.RecoverProtectedScratch(killed,newer.Grant,newer.Files);
            check(old.Files.All(f=>Hash(killed,f.RelativePath)==f.Sha256) &&
                !File.Exists(Path.Combine(killed,".pgextwin-install","JOURNAL.json")),
                "subsequent process recovers old bytes and clears journal");
            if(!OperatingSystem.IsWindows())
            {
                var linkRoot=NewRoot(d,"link-root");
                var leaf=Path.Combine(linkRoot,"lib","vector.dll");
                File.CreateSymbolicLink(leaf,Path.Combine(roll,"lib","vector.dll"));
                CheckReject<InvalidDataException>(()=>InstallTransactionCandidate.ApplyToProtectedScratch(linkRoot,old.Grant,old.Files,true,default),
                    check,"linked destinations are rejected");
            }
        }
        finally { Directory.Delete(d,recursive:true); }
    }

    internal static void InterruptChild(string root)
    {
        // Dedicated test executable branch only. Parent created this scratch dir.
        var g=Fixture(31,"new");
        InstallTransactionCandidate.ApplyToProtectedScratch(root,g.Grant,g.Files,true,default,_=>Environment.Exit(73));
    }

    private static void CheckReject<T>(Action a,Action<bool,string> check,string label) where T:Exception
    {
        try{a();check(false,label);}catch(T){check(true,label);}
    }

    // Test-only payload contract fixtures are not signed approvals and do not
    // enter the production Sigstore proof path or any real PostgreSQL prefix.
    private static JsonDocument Manifest(V1Catalog c,V1Item i,long sequence,DateTimeOffset from,DateTimeOffset to,
        IReadOnlyDictionary<string,string>? files=null)
    {
        var x=new Dictionary<string,object?>
        {
            ["schemaVersion"]="pgextwin.install-grant/v1",["catalogDigest"]=c.Sha256,
            ["catalogCommit"]=c.Commit,["sequence"]=sequence,
            ["notBefore"]=from.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"),
            ["notAfter"]=to.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"),
            ["observedEvidenceSha256"]="b5edd8f553102e0f0bfa7171067e2d0ac356129a6a3bb24204068e0f6c2ce4dc",
            ["entries"]=new[] {new Dictionary<string,object?>
            {
                ["name"]=i.Name,["version"]=i.Version,["packagingRevision"]=i.PackagingRevision,
                ["pgMajor"]=i.PgMajor,["architecture"]=i.Architecture,["assetName"]=i.AssetName,
                ["assetSha256"]=i.Sha256,["bytes"]=i.Bytes,["repositoryId"]=i.RepositoryId,
                ["releaseId"]=i.ReleaseId,["assetId"]=i.AssetId,["releaseTag"]=i.ReleaseTag,
                ["provenance"]=new Dictionary<string,object?>
                {
                    ["kind"]="legacy-slsa",
                    ["proofUrl"]=i.DownloadUrl[..^4]+".slsa.sigstore.json",
                    ["proofSha256"]=new string('3',64)
                },
                ["files"]=(files??new Dictionary<string,string> { ["lib/vector.dll"]=new string('1',64),
                    ["share/extension/vector.control"]=new string('2',64) }).Select(f=>new {path=f.Key,sha256=f.Value}).ToArray()
            }}
        };
        return JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(x));
    }
    // Test-only synthetic PE members; they are never executed or signed.
    internal static Dictionary<string,byte[]> StatsinfoPayloads(string label)
    {
        byte[] Pe(bool dll,bool x64=true)
        {
            var b=new byte[512]; b[0]=0x4d; b[1]=0x5a;
            BinaryPrimitives.WriteInt32LittleEndian(b.AsSpan(60),64);
            "PE\0\0"u8.CopyTo(b.AsSpan(64));
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(68),x64?(ushort)0x8664:(ushort)0x14c);
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(86),dll?(ushort)0x2002:(ushort)2);
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(88),x64?(ushort)0x20b:(ushort)0x10b);
            Encoding.UTF8.GetBytes(label).CopyTo(b,256);
            return b;
        }
        return new(StringComparer.Ordinal)
        {
            ["lib/pg_statsinfo.dll"]=Pe(true), ["bin/pg_statsinfod.exe"]=Pe(false),
            ["bin/pg_statsinfo.exe"]=Pe(false), ["share/contrib/pg_statsinfo.sql"]=Encoding.UTF8.GetBytes(label+"1"),
            ["share/contrib/pg_statsrepo.sql"]=Encoding.UTF8.GetBytes(label+"2"),
            ["share/contrib/pg_statsrepo_alert.sql"]=Encoding.UTF8.GetBytes(label+"3")
        };
    }
    internal static (V1Item Item,InstallGrant Grant,byte[] Zip) StatsinfoAsset(int revision,Dictionary<string,byte[]> members,
        string name="pg_statsinfo",Dictionary<string,string>? files=null)
    {
        using var mem=new MemoryStream();
        using(var zip=new ZipArchive(mem,ZipArchiveMode.Create,true))
            foreach(var (path,data) in members) { using var stream=zip.CreateEntry(path).Open();stream.Write(data); }
        var bytes=mem.ToArray();var sha=StrictJson.Sha256(bytes);
        var tag=name+"/v1.2.3-windows."+revision.ToString(System.Globalization.CultureInfo.InvariantCulture);
        var leaf=name+"-v1.2.3-pg15-windows-x64.zip";
        var item=new V1Item(name,name,"Synthetic","extensions","central",15,"x64","zip","build",[],
            "1.2.3",revision,tag,leaf,bytes.LongLength,sha,"https://github.com/pgextwin/build/releases/download/"+tag+"/"+leaf,
            "PostgreSQL","standard","pgextwin/build",102,50,60);
        return (item,new InstallGrant(name,"1.2.3",revision,sha,revision,
            files??members.ToDictionary(kv=>kv.Key,kv=>StrictJson.Sha256(kv.Value),StringComparer.Ordinal)),bytes);
    }
    private static void RunStatsinfoLayout(Action<bool,string> check,DateTimeOffset now)
    {
        var payload=StatsinfoPayloads("first");var a=StatsinfoAsset(1,payload);
        var plan=InstallCandidate.BuildPlan(a.Zip,a.Item,a.Grant);
        check(plan.Length==6 && plan.All(f=>a.Grant.Files[f.RelativePath]==f.Sha256),"monitoring set exact six signed files");
        var feed=new V1Catalog(new string('b',40),"catalog-feed-"+new string('b',40),new string('c',64),[15],[a.Item],[]);
        using var manifest=Manifest(feed,a.Item,10,now.AddDays(-1),now.AddDays(1),a.Grant.Files);
        check(InstallTrust.ParseGrant(manifest.RootElement,feed,a.Item,1,now,out _).Grant.Files.Count==6,
            "monitoring grant exact package bound six SHA members");
        foreach(var path in payload.Keys)
        {
            check(!InstallCandidate.InstallPath("vector",path),"other package cannot claim reserved monitoring path: "+path);
            var foreign=StatsinfoAsset(1,new Dictionary<string,byte[]> {[path]=payload[path]},"vector");
            CheckReject<InvalidDataException>(()=>InstallCandidate.BuildPlan(foreign.Zip,foreign.Item,foreign.Grant),check,"foreign package plan denied: "+path);
            var foreignFeed=new V1Catalog(new string('b',40),"catalog-feed-"+new string('b',40),new string('c',64),[15],[foreign.Item],[]);
            using var otherManifest=Manifest(foreignFeed,foreign.Item,10,now.AddDays(-1),now.AddDays(1),foreign.Grant.Files);
            CheckReject<InvalidDataException>(()=>InstallTrust.ParseGrant(otherManifest.RootElement,foreignFeed,foreign.Item,1,now,out _),check,"foreign package grant denied: "+path);
            var missing=payload.Where(kv=>kv.Key!=path).ToDictionary(kv=>kv.Key,kv=>kv.Value,StringComparer.Ordinal);
            var bad=StatsinfoAsset(1,missing);
            CheckReject<InvalidDataException>(()=>InstallCandidate.BuildPlan(bad.Zip,bad.Item,bad.Grant),check,"monitoring member missing: "+path);
        }
        foreach(var extra in new[]{"bin/extra.exe","share/contrib/extra.sql","lib/extra.dll","share/extension/extra.control"})
        {
            var more=StatsinfoPayloads("extra");more.Add(extra,new byte[1]);var bad=StatsinfoAsset(1,more);
            CheckReject<InvalidDataException>(()=>InstallCandidate.BuildPlan(bad.Zip,bad.Item,bad.Grant),check,"monitoring grant rejects extra member: "+extra);
            var ungranted=StatsinfoAsset(1,more,files:more.Where(kv=>kv.Key!=extra).ToDictionary(kv=>kv.Key,kv=>StrictJson.Sha256(kv.Value),StringComparer.Ordinal));
            CheckReject<InvalidDataException>(()=>InstallCandidate.BuildPlan(ungranted.Zip,ungranted.Item,ungranted.Grant),check,"monitoring ZIP rejects ungranted install member: "+extra);
        }
        var x86=StatsinfoPayloads("x86");var pe=x86["bin/pg_statsinfod.exe"];
        BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(68),0x14c);BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(88),0x10b);
        var wrong=StatsinfoAsset(1,x86);
        CheckReject<InvalidDataException>(()=>InstallCandidate.BuildPlan(wrong.Zip,wrong.Item,wrong.Grant),check,"monitoring executable architecture denied");
        x86=StatsinfoPayloads("dll");BinaryPrimitives.WriteUInt16LittleEndian(x86["bin/pg_statsinfod.exe"].AsSpan(86),0x2002);
        wrong=StatsinfoAsset(1,x86);
        CheckReject<InvalidDataException>(()=>InstallCandidate.BuildPlan(wrong.Zip,wrong.Item,wrong.Grant),check,"DLL masquerading as monitoring executable denied");
    }
    private static (InstallGrant Grant,InstallFile[] Files) Fixture(long n,string label)
    {
        var f=new[]{"lib/vector.dll","share/extension/vector.control"}.Select(p=>{
            var bytes=Encoding.UTF8.GetBytes(label+" "+p);return new InstallFile(p,StrictJson.Sha256(bytes),bytes);
        }).ToArray();
        return (new("vector","1.2.3",2,StrictJson.Sha256(Encoding.UTF8.GetBytes(label)),n,
            f.ToDictionary(x=>x.RelativePath,x=>x.Sha256)),f);
    }
    private static string Hash(string root,string p)=>StrictJson.Sha256(File.ReadAllBytes(Path.Combine(root,p.Replace('/',Path.DirectorySeparatorChar))));
    private static string NewRoot(string origin,string id)
    {
        var root=Path.Combine(origin,id);
        Directory.CreateDirectory(Path.Combine(root,"lib"));
        Directory.CreateDirectory(Path.Combine(root,"share","extension"));
        return root;
    }
}
