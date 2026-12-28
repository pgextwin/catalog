#if PGEXTWIN_INSTALL_PLAN
using System.Text;
using System.Diagnostics;
using System.Text.Json;
using System.IO.Compression;
using System.Reflection;
using PgExtWin.Releases;
using PgExtWin.Cli;
using PgExtWin.Core;

internal static class WindowsProtectedApplyCandidateTests
{
    internal static void Run(Action<bool,string> check)
    {
        var next = new string('b',64); var old = new string('a',64);
        check(ProtectedApplyDecision.Decide("vector",next,null,null,null,false)==ProtectedApplyDecision.Change.Create,
            "protected candidate new file");
        check(ProtectedApplyDecision.Decide("vector",old,old,"vector",old,false)==ProtectedApplyDecision.Change.NoOp,
            "protected candidate same exact bytes no-op");
        check(ProtectedApplyDecision.Decide("vector",next,old,"vector",old,true)==ProtectedApplyDecision.Change.Replace,
            "protected candidate explicit owned replacement");
        Reject(()=>ProtectedApplyDecision.Decide("vector",next,old,null,null,true),check,"unowned replacement denied");
        Reject(()=>ProtectedApplyDecision.Decide("vector",next,old,"other",old,true),check,"other owner's file denied");
        Reject(()=>ProtectedApplyDecision.Decide("vector",next,old,"vector",next,true),check,"changed owned file denied");
        Reject(()=>ProtectedApplyDecision.Decide("vector",next,old,"vector",old,false),check,"implicit replacement denied");

        // Cross-platform verification of protected apply ledger serialization, replay guard, and apply JSON result.
        var fileBytes = Encoding.UTF8.GetBytes("control bytes");
        var fileHash = StrictJson.Sha256(fileBytes);
        var assetHash = new string('c', 64);
        var grant1 = new InstallGrant("vector", "1.0.0", 1, assetHash, 10,
            new Dictionary<string, string>(StringComparer.Ordinal) { ["share/extension/vector.control"] = fileHash });
        var files1 = new[] { new InstallFile("share/extension/vector.control", fileHash, fileBytes) };
        var ledgerBytes = ProtectedApplyLedger.BuildNextBytes(ProtectedApplyLedger.Empty, grant1, files1);
        var parsedLedger = ProtectedApplyLedger.Parse(ledgerBytes);
        check(parsedLedger.Sequence == 10 && parsedLedger.LastGrant == "vector:" + assetHash &&
            parsedLedger.Owners.Count == 1 && parsedLedger.Owners["share/extension/vector.control"].Hash == fileHash,
            "protected apply ledger round-trip exact");
        Reject(()=>ProtectedApplyLedger.BuildNextBytes(parsedLedger, grant1 with { Sequence = 9 }, files1),
            check, "protected apply ledger rejects lower sequence replay");
        Reject(()=>ProtectedApplyLedger.BuildNextBytes(parsedLedger, grant1 with { AssetSha256 = new string('d', 64) }, files1),
            check, "protected apply ledger rejects same-sequence asset swap");
        var applyJson = Encoding.UTF8.GetString(InstallPlanResult.EncodeApply(18, "x64", "vector", "1.0.0", 1,
            assetHash, new string('e', 64), 1, [new KeyValuePair<string, string>("share/extension/vector.control", fileHash)]));
        check(applyJson.Contains("\"phase\":\"apply\"", StringComparison.Ordinal) &&
            applyJson.Contains("\"dryRun\":false", StringComparison.Ordinal) &&
            applyJson.Contains("\"applied\":true", StringComparison.Ordinal) &&
            applyJson.Contains("\"appliedFileCount\":1", StringComparison.Ordinal),
            "install apply JSON result emits exact apply contract fields");

        if (!OperatingSystem.IsWindows())
        {
            Console.WriteLine("SKIP: native Windows handle/ACL/rollback fixture (not Windows).");
            return;
        }
        RunWindows(check);
        RunNativeExecute(check);
        RunNativeStatsinfo(check);
    }
    private static void Reject(Action f,Action<bool,string> check,string name)
    {
        try { f(); } catch (InvalidDataException) { check(true,name); return; }
        check(false,name);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void RunWindows(Action<bool,string> check)
    {
        var header=WindowsProtectedApplyCandidate.RenameBuffer("fixture.sql");
        check(BitConverter.ToUInt32(header,0)==0,"native rename never uses replace flag");
        int rootOffset=IntPtr.Size==8?8:4, lengthOffset=IntPtr.Size==8?16:8;
        int nameOffset=lengthOffset+sizeof(uint), structBytes=IntPtr.Size==8?24:16;
        var leafBytes=Encoding.Unicode.GetBytes("fixture.sql");
        check(header.AsSpan(rootOffset,IntPtr.Size).ToArray().All(b=>b==0) &&
            BitConverter.ToUInt32(header,lengthOffset)==leafBytes.Length &&
            header.Length==structBytes+leafBytes.Length &&
            header.AsSpan(nameOffset,leafBytes.Length).SequenceEqual(leafBytes),
            "native simple-leaf same-directory rename buffer has exact ABI and NULL RootDirectory");
        Reject(()=>WindowsProtectedApplyCandidate.RenameBuffer("../bad.sql"),check,"relative path refused");
        Reject(()=>WindowsProtectedApplyCandidate.RenameBuffer("x.sql:ads"),check,"alternate stream name refused");
        var root=Directory.CreateTempSubdirectory("pgextwin-win32-apply-fixture-").FullName;
        var oldPath=Path.Combine(root,"old.sql"); var newPath=Path.Combine(root,"new.sql");
        var old=Encoding.UTF8.GetBytes("old fixture"); var next=Encoding.UTF8.GetBytes("new fixture");
        File.WriteAllBytes(oldPath,old);
        var oh=StrictJson.Sha256(old); var nh=StrictJson.Sha256(next);
        try
        {
            using(var native=new WindowsProtectedApplyCandidate())
            {
                var parent=native.PinDirectory(root);
                var before=native.PinFile(oldPath)!; var staged=native.CreateFixtureStaged(parent,"new.sql",next,nh);
                var first=before.Id; var second=staged.Id; var acl=before.OwnerDacl;
                check(WindowsProtectedApplyCandidate.Hash(before)==oh && WindowsProtectedApplyCandidate.Hash(staged)==nh,
                    "native held handles exact initial hashes");
                bool occupiedRefused=false;
                try { native.RenameHeld(before,parent,"new.sql"); }
                catch(System.ComponentModel.Win32Exception) { occupiedRefused=true; }
                check(occupiedRefused && before.Path==oldPath && staged.Path==newPath &&
                    before.Id==first && staged.Id==second &&
                    WindowsProtectedApplyCandidate.Hash(before)==oh && WindowsProtectedApplyCandidate.Hash(staged)==nh,
                    "native no-replace refuses existing leaf and retains both identities and bytes");
                bool interrupted=false;
                try { native.SwapFixtureOnly(before,staged,parent,"backup.sql",oh,nh,()=>throw new IOException("fixture interruption")); }
                catch(IOException e) when(e.Message=="fixture interruption") { interrupted=true; }
                check(interrupted && before.Path==oldPath && staged.Path==newPath && before.Id==first && staged.Id==second &&
                    WindowsProtectedApplyCandidate.Hash(before)==oh && WindowsProtectedApplyCandidate.Hash(staged)==nh &&
                    before.OwnerDacl==acl && staged.OwnerDacl==acl,"native rollback restores original names, bytes, held IDs and ACL");
                native.SwapFixtureOnly(before,staged,parent,"backup.sql",oh,nh);
                check(staged.Path==oldPath && before.Path==Path.Combine(root,"backup.sql") &&
                    staged.Id==second && before.Id==first && staged.OwnerDacl==acl &&
                    WindowsProtectedApplyCandidate.Hash(staged)==nh && WindowsProtectedApplyCandidate.Hash(before)==oh,
                    "native handle rename readback and original backup retained");
                // Explicit fixture rollback uses the original held IDs, no delete or overwrite.
                native.RenameHeld(staged,parent,"new.sql"); native.RenameHeld(before,parent,"old.sql");
                check(WindowsProtectedApplyCandidate.Hash(before)==oh && WindowsProtectedApplyCandidate.Hash(staged)==nh,
                    "native manual rollback exact file bytes");
            }
            check(File.ReadAllBytes(oldPath).SequenceEqual(old) && File.ReadAllBytes(newPath).SequenceEqual(next),
                "independent fixture readback after handles close");
            var link=Path.Combine(root,"alias.sql");
            if (!CreateHardLinkW(link,oldPath,IntPtr.Zero))
                throw new System.ComponentModel.Win32Exception(System.Runtime.InteropServices.Marshal.GetLastWin32Error());
            using(var native=new WindowsProtectedApplyCandidate())
                Reject(()=>native.PinFile(oldPath),check,"hardlink native handle denied");
            // A private synthetic fixture only. The stream name is never a valid install path.
            try { File.WriteAllText(newPath+":fixture","stream"); }
            catch(Exception e) when(e is IOException or NotSupportedException or ArgumentException)
            { Console.WriteLine("SKIP: fixture stream creation unavailable."); return; }
            using(var native=new WindowsProtectedApplyCandidate())
                Reject(()=>native.PinFile(newPath),check,"additional NTFS data stream denied");
        }
        finally { Directory.Delete(root,recursive:true); }
    }

    // The synthetic inventory, closed download transport, saved receipt and SHA
    // verification now precede the same native execution of each downloaded ZIP.
    // This uses only test-supplied grants, never a signed CLI invocation.
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void RunNativeExecute(Action<bool,string> check)
    {
        var root = Directory.CreateTempSubdirectory("pgextwin-native-execute-fixture-").FullName;
        try
        {
            AtomicStageGuard.InitializeStageDirectory(root);
            var bin = Path.Combine(root,"bin");
            Directory.CreateDirectory(bin);
            Directory.CreateDirectory(Path.Combine(root,"lib"));
            Directory.CreateDirectory(Path.Combine(root,"share","extension"));
            // The contract apphost is stamped with FileVersion 15.0.0.0 by the test
            // project only. These PE files are never executed; ReadWindowsTarget
            // checks their actual architecture and version resources unchanged.
            var apphost = Path.ChangeExtension(Assembly.GetExecutingAssembly().Location,".exe")
                ?? throw new InvalidDataException("Missing test apphost.");
            var config = Path.Combine(bin,"pg_config.exe");
            File.Copy(apphost,config,false);
            File.Copy(apphost,Path.Combine(bin,"postgres.exe"),false);
            var target = InstallCandidate.ReadWindowsTarget(config);
            check(target.Root == Path.TrimEndingDirectorySeparator(root) && target.Major == 15 && target.Architecture == "x64",
                "synthetic prefix passes real target PE/version/NTFS checks");
            const string control = "share/extension/vector.control", sql = "share/extension/vector--1.2.3.sql";
            string PathFor(string relative) => Path.Combine(root,relative.Replace('/',Path.DirectorySeparatorChar));
            var ledgerPath=Path.Combine(root,".pgextwin-install","OWNERS.json");
            VerifiedWindowsApplyInput Make(int revision, string label)
            {
                var payloads=new Dictionary<string,byte[]>(StringComparer.Ordinal)
                {
                    [control]=Encoding.UTF8.GetBytes("# synthetic "+label+"\n"),
                    [sql]=Encoding.UTF8.GetBytes("-- synthetic "+label+"\n")
                };
                using var mem=new MemoryStream();
                using (var archive=new ZipArchive(mem,ZipArchiveMode.Create,true))
                {
                    foreach(var (path,bytes) in payloads)
                    {
                        using var stream=archive.CreateEntry(path).Open();
                        stream.Write(bytes);
                    }
                }
                var original=mem.ToArray(); var asset=StrictJson.Sha256(original);
                var grant=new InstallGrant("vector","1.2.3",revision,asset,revision,
                    payloads.ToDictionary(r=>r.Key,r=>StrictJson.Sha256(r.Value),StringComparer.Ordinal));
                const string assetName="vector-v1.2.3-pg15-windows-x64.zip";
                var tag="vector/v1.2.3-windows."+revision.ToString(System.Globalization.CultureInfo.InvariantCulture);
                var item=new V1Item("vector","Vector","Synthetic","extensions","central",15,"x64","zip","build",
                    [],"1.2.3",revision,tag,assetName,original.LongLength,asset,
                    "https://github.com/pgextwin/build/releases/download/"+tag+"/"+assetName,"PostgreSQL",
                    "standard","pgextwin/build",102,50,60);
                return FixtureListDownloadVerifyCandidateTests.DownloadForNativeFixtureAsync(target,item,grant,original,check)
                    .GetAwaiter().GetResult();
            }
            bool Matches(VerifiedWindowsApplyInput input) => input.Files.All(f=>
                File.Exists(PathFor(f.RelativePath))&&StrictJson.Sha256(File.ReadAllBytes(PathFor(f.RelativePath)))==f.Sha256);
            bool LedgerMatches(VerifiedWindowsApplyInput input)
            {
                var ledger=ProtectedApplyLedger.Parse(File.ReadAllBytes(ledgerPath));
                return ledger.Sequence==input.Grant.Sequence &&
                    ledger.LastGrant==ProtectedApplyLedger.GrantKey(input.Grant) &&
                    ledger.Owners.Count==input.Files.Length &&
                    input.Files.All(f=>ledger.Owners.TryGetValue(f.RelativePath,out var owner) &&
                        owner.Extension==input.Grant.Name && owner.Hash==f.Sha256 &&
                        owner.Sequence==input.Grant.Sequence && owner.Asset==input.Grant.AssetSha256);
            }
            var initial=Make(1,"first");
            check(WindowsProtectedApplyCandidate.Execute(initial,false)==2 && Matches(initial),
                "native Execute creates both exact verified payloads");
            check(LedgerMatches(initial),"native Execute OWNERS.json exact first grant");
            var before=File.ReadAllBytes(ledgerPath);
            check(WindowsProtectedApplyCandidate.Execute(initial,false)==0 && Matches(initial) &&
                File.ReadAllBytes(ledgerPath).SequenceEqual(before),"native Execute same grant no-op");
            var replacement=Make(2,"second");
            Reject(()=>WindowsProtectedApplyCandidate.Execute(replacement,false),check,"native Execute denies implicit replacement");
            check(Matches(initial)&&File.ReadAllBytes(ledgerPath).SequenceEqual(before),
                "native replacement denial leaves payload and ledger unchanged");
            check(WindowsProtectedApplyCandidate.Execute(replacement,true)==2 && Matches(replacement),
                "native Execute explicit owned replacement");
            check(LedgerMatches(replacement),"native Execute replacement OWNERS.json exact");
            var secondLedger=File.ReadAllBytes(ledgerPath);
            var interrupted=Make(3,"interrupted");
            bool hit=false;
            try
            {
                _=WindowsProtectedApplyCandidate.ExecuteFixtureOnly(interrupted,true,n=>
                {
                    if(n==1) { hit=true; throw new IOException("synthetic native execute interruption"); }
                });
            }
            catch(IOException e) when(e.Message=="synthetic native execute interruption") { }
            check(hit && Matches(replacement) && !Matches(interrupted),
                "native Execute injected interruption restores original payloads");
            check(File.ReadAllBytes(ledgerPath).SequenceEqual(secondLedger)&&LedgerMatches(replacement),
                "native Execute injected interruption retains exact prior ownership ledger");
        }
        finally
        {
            AtomicStageGuard.RestoreWritablePermissions(root,writableFiles:true);
            Directory.Delete(root,recursive:true);
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void RunNativeStatsinfo(Action<bool,string> check)
    {
        var scratch=Directory.CreateTempSubdirectory("pgextwin-native-execute-fixture-").FullName;
        var targets=new List<string>();
        try
        {
            AtomicStageGuard.InitializeStageDirectory(scratch);
            var apphost=Path.ChangeExtension(Assembly.GetExecutingAssembly().Location,".exe")
                ?? throw new InvalidDataException("Missing test apphost.");
            TargetIdentity MakeTarget(string leaf)
            {
                var root=Directory.CreateTempSubdirectory("pgextwin-native-execute-fixture-"+leaf+"-").FullName;
                targets.Add(root);AtomicStageGuard.InitializeStageDirectory(root);var bin=Path.Combine(root,"bin");
                Directory.CreateDirectory(bin);Directory.CreateDirectory(Path.Combine(root,"lib"));
                Directory.CreateDirectory(Path.Combine(root,"share","extension"));
                var config=Path.Combine(bin,"pg_config.exe");File.Copy(apphost,config);
                File.Copy(apphost,Path.Combine(bin,"postgres.exe"));
                return InstallCandidate.ReadWindowsTarget(config);
            }
            VerifiedWindowsApplyInput Make(TargetIdentity target,int revision,string label)
            {
                var a=InstallCandidateTests.StatsinfoAsset(revision,InstallCandidateTests.StatsinfoPayloads(label));
                return new VerifiedWindowsApplyInput(target,a.Grant,InstallCandidate.BuildPlan(a.Zip,a.Item,a.Grant));
            }
            static string PathFor(TargetIdentity target,string relative)=>Path.Combine(target.Root,relative.Replace('/',Path.DirectorySeparatorChar));
            static string Ledger(TargetIdentity target)=>Path.Combine(target.Root,".pgextwin-install","OWNERS.json");
            static bool Matches(VerifiedWindowsApplyInput input)=>input.Files.All(f=>File.Exists(PathFor(input.Target,f.RelativePath))&&
                StrictJson.Sha256(File.ReadAllBytes(PathFor(input.Target,f.RelativePath)))==f.Sha256);
            static bool LedgerMatches(VerifiedWindowsApplyInput input)
            {
                var ledger=ProtectedApplyLedger.Parse(File.ReadAllBytes(Ledger(input.Target)));
                return ledger.Owners.Count==6 && ledger.Sequence==input.Grant.Sequence &&
                    ledger.LastGrant==ProtectedApplyLedger.GrantKey(input.Grant) && input.Files.All(f=>
                    ledger.Owners.TryGetValue(f.RelativePath,out var owner) && owner.Extension=="pg_statsinfo" &&
                    owner.Sequence==input.Grant.Sequence && owner.Asset==input.Grant.AssetSha256 && owner.Hash==f.Sha256);
            }
            var target=MakeTarget("normal");var contrib=PathFor(target,"share/contrib");var first=Make(target,1,"first");
            check(!Directory.Exists(contrib),"monitoring initially lacks share/contrib");
            check(WindowsProtectedApplyCandidate.Execute(first,false)==6 && Matches(first) && Directory.Exists(contrib),
                "native monitoring apply creates six signed files and missing contrib");
            check(LedgerMatches(first),"native monitoring OWNERS exact name/path/hash six records");
            var previous=File.ReadAllBytes(Ledger(target));
            check(WindowsProtectedApplyCandidate.Execute(first,false)==0 && File.ReadAllBytes(Ledger(target)).SequenceEqual(previous),
                "native monitoring apply is idempotent");
            var next=Make(target,2,"second");
            Reject(()=>WindowsProtectedApplyCandidate.Execute(next,false),check,"native monitoring refuses implicit replacement");
            check(Matches(first)&&File.ReadAllBytes(Ledger(target)).SequenceEqual(previous),"monitoring refusal preserves prior bytes/ledger");
            check(WindowsProtectedApplyCandidate.Execute(next,true)==6 && Matches(next)&&LedgerMatches(next),"native monitoring explicit replace six");
            previous=File.ReadAllBytes(Ledger(target));var broken=Make(target,3,"interrupted");
            bool Interrupt(VerifiedWindowsApplyInput input,bool replace)
            {
                bool hit=false;
                try { WindowsProtectedApplyCandidate.ExecuteFixtureOnly(input,replace,n=>{if(n==4){hit=true;throw new IOException("monitoring synthetic interruption");}}); }
                catch(IOException e) when(e.Message=="monitoring synthetic interruption") { }
                return hit;
            }
            check(Interrupt(broken,true)&&Matches(next)&&!Matches(broken)&&LedgerMatches(next)&&
                File.ReadAllBytes(Ledger(target)).SequenceEqual(previous)&&Directory.Exists(contrib),
                "monitoring rollback restores all prior bytes and ledger; existing contrib retained");
            foreach(bool priorDirectory in new[]{false,true})
            {
                var fresh=MakeTarget(priorDirectory?"existing":"absent");var freshContrib=PathFor(fresh,"share/contrib");
                if(priorDirectory)Directory.CreateDirectory(freshContrib);
                var plan=Make(fresh,1,"fresh");
                check(Interrupt(plan,false)&&plan.Files.All(f=>!File.Exists(PathFor(fresh,f.RelativePath)))&&
                    !File.Exists(Ledger(fresh))&&Directory.Exists(freshContrib)==priorDirectory,
                    "monitoring initial rollback removes only newly created empty contrib: "+priorDirectory);
            }
            var dirty=MakeTarget("dirty");var dirtyPath=PathFor(dirty,"bin/pg_statsinfo.exe");
            File.WriteAllText(dirtyPath,"unowned fixture");
            Reject(()=>WindowsProtectedApplyCandidate.Execute(Make(dirty,1,"dirty"),true),check,"unowned monitoring EXE collision denied");
            check(File.ReadAllText(dirtyPath)=="unowned fixture"&&!Directory.Exists(PathFor(dirty,"share/contrib"))&&!File.Exists(Ledger(dirty)),
                "monitoring collision preserves unowned file and removes only newly created contrib");
            var occupied=MakeTarget("occupied");File.WriteAllText(PathFor(occupied,"share/contrib"),"unowned file");
            Reject(()=>WindowsProtectedApplyCandidate.Execute(Make(occupied,1,"file"),false),check,"monitoring rejects existing contrib file");
            check(File.ReadAllText(PathFor(occupied,"share/contrib"))=="unowned file","monitoring preserves occupied contrib file");
            var linked=MakeTarget("linked");var outside=Path.Combine(scratch,"unrelated");Directory.CreateDirectory(outside);
            var linkPath=PathFor(linked,"share/contrib");Directory.CreateSymbolicLink(linkPath,outside);
            try
            {
                Reject(()=>WindowsProtectedApplyCandidate.Execute(Make(linked,1,"link"),false),check,"monitoring rejects contrib reparse point");
                check(!Directory.EnumerateFileSystemEntries(outside).Any(),"monitoring reparse target untouched");
            }
            finally { Directory.Delete(linkPath); }
            var daemonTarget=MakeTarget("running-daemon");
            var daemonPath=Path.Combine(scratch,"pg_statsinfod.exe");
            File.Copy(Path.Combine(Environment.SystemDirectory,"cmd.exe"),daemonPath);
            using(var daemon=Process.Start(new ProcessStartInfo(daemonPath){UseShellExecute=false,RedirectStandardInput=true,
                RedirectStandardOutput=true,CreateNoWindow=true,Arguments="/d /c pause"})??throw new InvalidDataException("Daemon fixture launch failed."))
            {
                try
                {
                    check(!daemon.HasExited,"isolated process with monitoring daemon filename running");
                    Reject(()=>WindowsProtectedApplyCandidate.Execute(Make(daemonTarget,1,"running"),false),check,"running pg_statsinfod process rejected");
                    check(!Directory.Exists(PathFor(daemonTarget,"share/contrib")),"running daemon refusal creates no contrib");
                }
                finally { if(!daemon.HasExited){daemon.Kill();daemon.WaitForExit();} }
            }
            // Ledger parser and serializer enforce the same bound paths, independently of BuildPlan.
            foreach(var file in first.Files)
            {
                var alien=first.Grant with {Name="vector"};
                Reject(()=>ProtectedApplyLedger.BuildNextBytes(ProtectedApplyLedger.Empty,alien,[file]),check,
                    "OWNERS serialization rejects other package on reserved path: "+file.RelativePath);
                var forged=JsonSerializer.SerializeToUtf8Bytes(new {sequence=1,lastGrant="vector:"+first.Grant.AssetSha256,
                    owners=new[]{new {path=file.RelativePath,extension="vector",hash=file.Sha256,sequence=1,assetSha256=first.Grant.AssetSha256}}});
                Reject(()=>ProtectedApplyLedger.Parse(forged),check,"OWNERS parse rejects other package on reserved path: "+file.RelativePath);
            }
        }
        finally
        {
            foreach(var root in targets)
            {
                AtomicStageGuard.RestoreWritablePermissions(root,writableFiles:true);
                Directory.Delete(root,recursive:true);
            }
            AtomicStageGuard.RestoreWritablePermissions(scratch,writableFiles:true);
            Directory.Delete(scratch,recursive:true);
        }
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode,
        ExactSpelling=true, SetLastError=true)]
    [return:System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static extern bool CreateHardLinkW(string newName,string existing,IntPtr reserved);
}
#endif
