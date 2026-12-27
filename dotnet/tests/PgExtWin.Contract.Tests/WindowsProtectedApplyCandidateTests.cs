#if PGEXTWIN_INSTALL_PLAN
using System.Text;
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

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode,
        ExactSpelling=true, SetLastError=true)]
    [return:System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static extern bool CreateHardLinkW(string newName,string existing,IntPtr reserved);
}
#endif
