#if PGEXTWIN_INSTALL_PLAN
using System.Globalization;
using System.Reflection;
using System.Text.Json;
using PgExtWin.Cli;
using PgExtWin.Core;
using PgExtWin.Releases;

// Test executable entry only. The Python test-only raw-key envelope is not a
// production Sigstore credential. Existing downloader's marker is rejected by
// production authentication; only a synthetic post-auth fixture reaches Execute.
internal static class FullRosterNativeBridgeTests
{
    internal static async Task RunAsync(string fixtureFile, Action<bool,string> check)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (Path.GetFileName(fixtureFile)!="fixture-native-bridge.json")
            throw new InvalidDataException("Not the named fixture");
        using var doc=StrictJson.Parse(await InstallCandidate.ReadFileBounded(fixtureFile,1024*1024,CancellationToken.None));
        var input=doc.RootElement;
        const string marker="FIXTURE-ONLY-NOT-A-RELEASE";
        check(input.GetProperty("marker").GetString()==marker,"fixture marker");
        var rows=input.GetProperty("records").EnumerateArray().ToArray();
        check(rows.Length==6,"six fixture rows");
        var root=Directory.CreateTempSubdirectory("pgextwin-native-execute-fixture-").FullName;
        try
        {
            AtomicStageGuard.InitializeStageDirectory(root);
            string Local(string path)=>Path.Combine(root,path.Replace('/',Path.DirectorySeparatorChar));
            Directory.CreateDirectory(Local("bin"));
            Directory.CreateDirectory(Local("lib"));
            Directory.CreateDirectory(Local("share/extension"));
            var apphost=Path.ChangeExtension(Assembly.GetExecutingAssembly().Location,".exe")!;
            File.Copy(apphost,Local("bin/pg_config.exe"),false);
            File.Copy(apphost,Local("bin/postgres.exe"),false);
            var target=InstallCandidate.ReadWindowsTarget(Local("bin/pg_config.exe"));
            string name=target.Major switch{15=>"vector",16=>"h3",_=>throw new InvalidDataException("Fixture apphost major must be 15 or 16")};
            check(target.Root==Path.TrimEndingDirectorySeparator(root)&&target.Architecture=="x64","existing native target check");
            string control="share/extension/"+name+".control";
            string ledgerPath=Local(".pgextwin-install/OWNERS.json");
            var records=rows.Where(r=>r.GetProperty("row").GetProperty("name").GetString()==name &&
                r.GetProperty("row").GetProperty("pgMajor").GetInt32()==target.Major).ToArray();
            check(records.Length==3 && records.Select(r=>r.GetProperty("revision").GetInt32()).Order().SequenceEqual([1,2,3]),"exact selected revisions");
            async Task<VerifiedWindowsApplyInput> Make(int revision, bool corrupt=false)
            {
                var rec=records.Single(r=>r.GetProperty("revision").GetInt32()==revision);
                var r=rec.GetProperty("row");
                string S(string key)=>r.GetProperty(key).GetString()!;
                long N(string key)=>r.GetProperty(key).GetInt64();
                var original=rec.GetProperty("zipBase64").GetBytesFromBase64();
                check(S("assetName").Contains("FIXTURE-ONLY",StringComparison.Ordinal)&&
                    S("version")=="0.0.0"&& N("repositoryId")==9000000000000000001L &&
                    S("origin")=="central"&& S("githubRepository")=="pgextwin/build"&&
                    N("packagingRevision")==revision && original.LongLength==N("bytes") &&
                    StrictJson.Sha256(original)==S("sha256"),"exact fixture-compiled data");
                var item=new V1Item(name,S("displayName"),S("summary"),S("category"),S("origin"),
                    target.Major,S("architecture"),S("assetKind"),S("providerId"),[],
                    S("version"),revision,S("releaseTag"),S("assetName"),N("bytes"),S("sha256"),
                    S("downloadUrl"),S("license"),S("zipProfile"),S("githubRepository"),
                    N("repositoryId"),N("releaseId"),N("assetId"));
                var pins=rec.GetProperty("members").EnumerateObject().ToDictionary(x=>x.Name,x=>x.Value.GetString()!,StringComparer.Ordinal);
                var grant=new InstallGrant(name,item.Version,revision,item.Sha256,revision,pins);
                if(corrupt) original[^1]^=1;
                return await FixtureListDownloadVerifyCandidateTests.DownloadForNativeFixtureAsync(target,item,grant,original,check);
            }
            bool Matches(VerifiedWindowsApplyInput x)=>x.Files.All(f=>File.Exists(Local(f.RelativePath))&&
                StrictJson.Sha256(File.ReadAllBytes(Local(f.RelativePath)))==f.Sha256);
            bool Ledger(VerifiedWindowsApplyInput x)
            {
                var l=ProtectedApplyLedger.Parse(File.ReadAllBytes(ledgerPath));
                return l.Sequence==x.Grant.Sequence&&l.LastGrant==ProtectedApplyLedger.GrantKey(x.Grant)&&
                    l.Owners.Count==x.Files.Length&&x.Files.All(f=>l.Owners.TryGetValue(f.RelativePath,out var o)&&
                        o.Extension==x.Grant.Name&&o.Hash==f.Sha256&&o.Sequence==x.Grant.Sequence&&o.Asset==x.Grant.AssetSha256);
            }
            var denied=false;
            try { _=await Make(1,true); }
            catch(InvalidDataException e) when(e.Message=="Original browser ZIP SHA256 or size mismatch"){denied=true;}
            check(denied&&!File.Exists(Local(control))&&!File.Exists(ledgerPath),"SHA mismatch denied before apply");
            var one=await Make(1);
            File.WriteAllText(Local(control),marker+" unowned conflict");
            var originalConflict=File.ReadAllBytes(Local(control));
            denied=false;
            try { _=WindowsProtectedApplyCandidate.Execute(one,true); }
            catch(InvalidDataException){denied=true;}
            check(denied&&File.ReadAllBytes(Local(control)).SequenceEqual(originalConflict)&&
                !File.Exists(ledgerPath),"existing unowned file conflict stays unchanged");
            File.Delete(Local(control)); // only this test's own synthetic conflict
            check(WindowsProtectedApplyCandidate.Execute(one,false)==2&&Matches(one)&&Ledger(one),"native apply and ownership");
            byte[] originalLedger=File.ReadAllBytes(ledgerPath);
            var two=await Make(2);
            denied=false;
            try{_=WindowsProtectedApplyCandidate.Execute(two,false);}
            catch(InvalidDataException){denied=true;}
            check(denied&&Matches(one)&&File.ReadAllBytes(ledgerPath).SequenceEqual(originalLedger),"implicit replacement denied");
            check(WindowsProtectedApplyCandidate.Execute(two,true)==2&&Matches(two)&&Ledger(two),"explicit replacement");
            var before=File.ReadAllBytes(ledgerPath);
            var three=await Make(3);
            bool hit=false;
            try
            {
                _=WindowsProtectedApplyCandidate.ExecuteFixtureOnly(three,true,n=>{
                    if(n==1){hit=true;throw new IOException("synthetic bridge interruption");}
                });
            }
            catch(IOException e) when(e.Message=="synthetic bridge interruption"){}
            check(hit&&Matches(two)&&!Matches(three)&&Ledger(two)&&File.ReadAllBytes(ledgerPath).SequenceEqual(before),
                "interrupted native apply restores exact payload and ownership");
        }
        finally
        {
            AtomicStageGuard.RestoreWritablePermissions(root,writableFiles:true);
            Directory.Delete(root,recursive:true);
        }
    }
}
#endif
