using System.Buffers.Binary;
using System.Diagnostics;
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
            InstallArguments ParseOrigin(string value) => InstallCandidate.Parse(["install","pg_show_plans",
                "--version","2.1.8","--revision","1","--pg-config",cfg,"--origin",value]);
            check(ParseOrigin("central").Origin=="central" && ParseOrigin("external").Origin=="external",
                "install accepts both explicit origins");
            try { ParseOrigin("all"); check(false,"invalid install origin accepted"); }
            catch(V1Error error) { check(error.Exit==2,"invalid install origin is usage error"); }
            var cache=V1Program.Parse(["download","vector","--pg","16","--cache",d]);
            check(cache.Cache==d && cache.Output is null,"download cache retains existing output bundle format");
            CheckReject<V1Error>(()=>V1Program.Parse(["download","vector","--pg","16","--cache",d,"--output","other"]),
                check,"download refuses competing output and cache destinations");
            check(InstallCandidate.InstallPath("lib/vector.dll") &&
                InstallCandidate.InstallPath("share/extension/vector--1.2.3.sql") &&
                InstallCandidate.InstallPath("share/extension/anon/address.csv") &&
                InstallCandidate.InstallPath("share/tsearch_data/jieba.dict.utf8") &&
                InstallCandidate.InstallPath("share/contrib/pg_statsrepo.sql"),"explicit install path allowlist");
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
            const long buildId=4242424242;
            var item=new V1Item("vector","Vector","Test","extensions","central",16,"x64","zip","pgextwin-build",
                [new("v_alias","1.2.3")],"1.2.3",2,"vector/v1.2.3-windows.2","vector-v1.2.3-pg16-windows-x64.zip",100,new string('a',64),
                "https://github.com/pgextwin/build/releases/download/vector/v1.2.3-windows.2/vector-v1.2.3-pg16-windows-x64.zip","PostgreSQL",
                "standard", "pgextwin/build",buildId,50,60);
            check(InstallCandidate.Choose(a,t,[item])==item,"only exact package/revision/PG/architecture");
            CheckReject<V1Error>(()=>InstallCandidate.Choose(a,t,[item with { PackagingRevision=3 }]),check,"revision mismatch denied");
            var feed=new V1Catalog(new string('b',40),"catalog-feed-"+new string('b',40),new string('c',64),[16],[item],[]);
            var now=DateTimeOffset.Parse("2026-12-21T09:00:00Z");
            using var valid=Manifest(feed,item,30,now.AddDays(-2),now.AddDays(3));
            var parsed=InstallTrust.ParseGrant(valid.RootElement,feed,item,10,now,out var commit,buildId);
            check(parsed.Grant.Sequence==30 && parsed.Grant.Files.Count==2 && commit==feed.Commit &&
                parsed.ProvenanceKind=="legacy-slsa",
                "signed-payload contract binds exact immutable metadata before proof application");
            CheckReject<InvalidDataException>(()=>InstallTrust.ParseGrant(valid.RootElement,feed,item,31,now,out _,buildId),
                check,"compiled policy minimum defends offline replay");
            CheckReject<InvalidDataException>(()=>InstallTrust.ParseGrant(valid.RootElement,feed,item,1,now.AddDays(4),out _,buildId),
                check,"expired local approval denied");
            CheckReject<InvalidDataException>(()=>InstallTrust.ParseGrant(valid.RootElement,feed,item with {PgMajor=17},1,now,out _,buildId),
                check,"authorization cannot cross PG major");
            var central=item with {Name="pg_show_plans", Version="2.1.8", PackagingRevision=1,
                ReleaseTag="pg_show_plans/v2.1.8-windows.1", AssetName="pg_show_plans-v2.1.8-pg16-windows-x64.zip",
                DownloadUrl="https://github.com/pgextwin/build/releases/download/pg_show_plans/v2.1.8-windows.1/pg_show_plans-v2.1.8-pg16-windows-x64.zip"};
            var external=central with {Origin="external", ProviderId="cybertec", Repository=null,
                RepositoryId=null, ReleaseId=null, AssetId=null, Sha256=new string('f',64),
                ReleaseTag="cybertec-v2.1.8-1", AssetName="pg_show_plans-16-public-v2.1.8-1.zip",
                DownloadUrl="https://repository.cybertec.at/windows/public/16/extension/pg_show_plans-16-public-v2.1.8-1.zip"};
            var preferred=feed with {Items=[external]};
            using var both=Manifest(preferred,external,30,now.AddDays(-1),now.AddDays(1),central);
            foreach(var origin in new string?[]{null,"external","central"})
            {
                var request=ParseOrigin("external") with {Origin=origin};
                var choice=InstallCandidate.Choose(request,t,preferred.Items);
                var entry=InstallTrust.ParseGrant(both.RootElement,preferred,choice,1,now,out _,buildId,origin);
                check(entry.Asset==(origin=="central"?central:external) && entry.Grant.AssetSha256==entry.Asset.Sha256,
                    "grant selects exact default or requested origin");
                check((entry.ProofUrl is null)==(origin!="central"),"only SLSA requires artifact proof");
            }
            try
            {
                InstallCandidate.Choose(ParseOrigin("central") with {Offline=true,Bundle=d},t,[external]);
                check(false,"offline override accepted");
            }
            catch(V1Error error) { check(error.Code=="no_match","offline origin mismatch"); }
            CheckReject<InvalidDataException>(()=>InstallTrust.ParseGrant(valid.RootElement,feed,external,1,now,out _,buildId),
                check,"external asset absent from grant rejected before staging");
            CheckReject<InvalidDataException>(()=>InstallTrust.ParseGrant(both.RootElement,preferred,external,1,now,out _,1,"central"),
                check,"central override requires pinned build repository");
            foreach(var bad in new[]{central with {ZipProfile="unknown"},central with {ReleaseTag="wrong"},
                                     central with {DownloadUrl=external.DownloadUrl}})
            {
                using var invalid=Manifest(preferred,external,30,now.AddDays(-1),now.AddDays(1),bad);
                CheckReject<InvalidDataException>(()=>InstallTrust.ParseGrant(invalid.RootElement,preferred,
                    external,1,now,out _,buildId,"central"),check,"invalid central download pin rejected");
            }
            using var duplicate=Manifest(preferred,external,30,now.AddDays(-1),now.AddDays(1),central,external);
            CheckReject<InvalidDataException>(()=>InstallTrust.ParseGrant(duplicate.RootElement,preferred,external,1,now,out _,buildId),
                check,"duplicate origin slot rejected");
            foreach(var kind in new[]{"legacy-slsa","current-slsa","observed-production","external-original-pin"})
            {
                var source=kind=="external-original-pin"?"external":"central";
                using var result=JsonDocument.Parse(InstallPlanResult.Encode(16,"x64",central.Name,central.Version,
                    1,central.Sha256,feed.Sha256,parsed.Grant.Files,source,kind));
                check(result.RootElement.GetProperty("origin").GetString()==source &&
                    result.RootElement.GetProperty("artifactSignatureVerified").GetBoolean()==(kind is "legacy-slsa" or "current-slsa"),
                    "install plan reports actual source and signature status");
            }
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
    private static JsonDocument Manifest(V1Catalog c,V1Item first,long sequence,DateTimeOffset from,DateTimeOffset to,params V1Item[] rest)
    {
        var x=new Dictionary<string,object?>
        {
            ["schemaVersion"]="pgextwin.install-grant/v2",["catalogDigest"]=c.Sha256,
            ["catalogCommit"]=c.Commit,["sequence"]=sequence,
            ["notBefore"]=from.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"),
            ["notAfter"]=to.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"),
            ["observedEvidenceSha256"]="b5edd8f553102e0f0bfa7171067e2d0ac356129a6a3bb24204068e0f6c2ce4dc",
            ["entries"]=rest.Prepend(first).Select(i=>new Dictionary<string,object?>
            {
                ["origin"]=i.Origin,["providerId"]=i.ProviderId,["downloadUrl"]=i.DownloadUrl,["zipProfile"]=i.ZipProfile,
                ["name"]=i.Name,["version"]=i.Version,["packagingRevision"]=i.PackagingRevision,
                ["pgMajor"]=i.PgMajor,["architecture"]=i.Architecture,["assetName"]=i.AssetName,
                ["assetSha256"]=i.Sha256,["bytes"]=i.Bytes,["repositoryId"]=i.RepositoryId,
                ["releaseId"]=i.ReleaseId,["assetId"]=i.AssetId,["releaseTag"]=i.ReleaseTag,
                ["provenance"]=i.Origin=="external" ? new Dictionary<string,object?>
                {
                    ["kind"]="external-original-pin",["originalGetUrl"]=i.DownloadUrl,["originalGetSha256"]=i.Sha256
                } : new Dictionary<string,object?>
                {
                    ["kind"]="legacy-slsa",
                    ["proofUrl"]=i.DownloadUrl[..^4]+".slsa.sigstore.json",
                    ["proofSha256"]=new string('3',64)
                },
                ["files"]=new[] {new{path="lib/vector.dll",sha256=new string('1',64)},
                    new{path="share/extension/vector.control",sha256=new string('2',64)}}
            }).ToArray()
        };
        return JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(x));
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
