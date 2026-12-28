#if PGEXTWIN_INSTALL_PLAN
using System.Diagnostics;
using System.Reflection;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using PgExtWin.Cli;
using PgExtWin.Core;

internal static class WindowsApplyJournalFixture
{
    private const string Prefix = "pgextwin-native-e2e-fixture-";
    private const string State = ".fixture-state";
    private const string Marker = "FIXTURE.txt";
    private const string JournalName = "JOURNAL.json";
    private const int InterruptedExit = 73;

    internal static void Run(Action<bool,string> check)
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.WriteLine("SKIP: native Windows durable journal and abrupt-process recovery fixtures.");
            return;
        }
        RunWindows(check);
    }

    // Separate synthetic fixture: journal readback without any rename or recovery write.
    // Unlike the full suite, this can run before the protected rename issue is resolved.
    internal static void RunReadOnlyPreflight(Action<bool,string> check)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows fixture only.");
        RunReadOnlyPreflightWindows(check);
    }

    [SupportedOSPlatform("windows")]
    private static void RunReadOnlyPreflightWindows(Action<bool,string> check)
    {
        Fixture fixture=Setup();
        try
        {
            check(Verify(fixture).SequenceEqual(new[]{0,0,0}),
                "journal read-only preflight: three initial pinned entries");
            string wrong=(fixture.JournalSha[0]=='0' ? "1" : "0")+fixture.JournalSha[1..];
            bool rejected=false;
            try { _=Verify(fixture with {JournalSha=wrong}); }
            catch(InvalidDataException) { rejected=true; }
            check(rejected,"journal read-only preflight: incorrect independent digest refused");
            check(Verify(fixture).SequenceEqual(new[]{0,0,0}),
                "journal read-only preflight: all original/staged identities unchanged");
        }
        finally { Directory.Delete(fixture.Root,recursive:true); }
    }

    internal static void Child(string root, string token, string journalSha, string stop)
    {
        if (!OperatingSystem.IsWindows() || !int.TryParse(stop, out int point) || point is <1 or >5)
            throw new InvalidDataException("Invalid Windows fixture child invocation.");
        Commit(root, token, journalSha, point);
        throw new InvalidDataException("Expected abrupt fixture exit did not occur.");
    }

    public sealed record Stamp(uint Volume, ulong FileId, uint Links, string Hash, string OwnerDacl);
    public sealed record Entry(string Folder, string Target, string Stage, string Backup, Stamp? Old, Stamp New);
    public sealed record Journal(string Token, Entry[] Payload, Entry Ledger);
    private sealed record OpenRow(Entry Entry, WindowsProtectedApplyCandidate.Held Parent,
        WindowsProtectedApplyCandidate.Held? Target, WindowsProtectedApplyCandidate.Held? Stage,
        WindowsProtectedApplyCandidate.Held? Backup, int Phase);
    private sealed record Fixture(string Root, string Token, string JournalSha);

    private static string PathFor(string root, string folder, string leaf) =>
        Path.Combine(root,folder.Replace('/',Path.DirectorySeparatorChar),leaf);

    // Restrict the native fixture driver to a freshly-created temp root and an
    // independently supplied marker/hash. Never accept production PG paths,
    // user-provided install package paths or a release ZIP.
    private static void CheckFixtureRoot(string root, string token)
    {
        if (!Guid.TryParseExact(token,"N",out _) || !Path.IsPathFullyQualified(root) ||
            Path.TrimEndingDirectorySeparator(Path.GetDirectoryName(root) ?? "") !=
                Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.GetTempPath())) ||
            !Path.GetFileName(root).StartsWith(Prefix,StringComparison.Ordinal))
            throw new InvalidDataException("Not the dedicated synthetic fixture root.");
    }

    [SupportedOSPlatform("windows")]
    private static Stamp Capture(WindowsProtectedApplyCandidate.Held h) =>
        new(h.Id.Volume,h.Id.FileId,h.Id.Links,WindowsProtectedApplyCandidate.Hash(h),h.OwnerDacl);

    [SupportedOSPlatform("windows")]
    private static bool Match(WindowsProtectedApplyCandidate.Held? h, Stamp? stamp) =>
        h is null || stamp is null ? h is null && stamp is null : Capture(h)==stamp;

    [SupportedOSPlatform("windows")]
    private static byte[] Read(WindowsProtectedApplyCandidate.Held f)
    {
        long n=RandomAccess.GetLength(f.Handle);
        if(n is <1 or >2*1024*1024) throw new InvalidDataException("Unexpected fixture journal extent.");
        var b=new byte[(int)n]; int pos=0;
        while(pos<b.Length)
        {
            int count=RandomAccess.Read(f.Handle,b.AsSpan(pos),pos);
            if(count==0) throw new EndOfStreamException();
            pos+=count;
        }
        if(RandomAccess.GetLength(f.Handle)!=n) throw new InvalidDataException("Fixture journal changed.");
        return b;
    }

    [SupportedOSPlatform("windows")]
    private static Fixture Setup()
    {
        string root=Directory.CreateTempSubdirectory(Prefix).FullName;
        string token=Guid.NewGuid().ToString("N");
        try
        {
            var folder="share/extension";
            Directory.CreateDirectory(PathFor(root,folder,""));
            Directory.CreateDirectory(Path.Combine(root,State));
            byte[] old=Encoding.UTF8.GetBytes("old control fixture");
            byte[] updated=Encoding.UTF8.GetBytes("new control fixture");
            byte[] sql=Encoding.UTF8.GetBytes("synthetic SQL fixture; never executed");
            string oldHash=StrictJson.Sha256(old), newHash=StrictJson.Sha256(updated), sqlHash=StrictJson.Sha256(sql);
            // Only these synthetic fixture bytes are supplied. The old/new ledgers
            // use the existing ownership serialization shape, no real approvals.
            var assetOld=new string('a',64); var assetNew=new string('b',64);
            var oldLedger=JsonSerializer.SerializeToUtf8Bytes(new {sequence=1,lastGrant="vector:"+assetOld,owners=new[]{
                new {path="share/extension/vector.control",extension="vector",hash=oldHash,sequence=1,assetSha256=assetOld}
            }});
            var newLedger=JsonSerializer.SerializeToUtf8Bytes(new {sequence=2,lastGrant="vector:"+assetNew,owners=new[]{
                new {path="share/extension/vector.control",extension="vector",hash=newHash,sequence=2,assetSha256=assetNew},
                new {path="share/extension/vector--1.2.3.sql",extension="vector",hash=sqlHash,sequence=2,assetSha256=assetNew}
            }});
            File.WriteAllBytes(PathFor(root,folder,"vector.control"),old);
            File.WriteAllBytes(PathFor(root,State,"OWNERS.json"),oldLedger);
            using var native=new WindowsProtectedApplyCandidate();
            var state=native.PinDirectory(Path.Combine(root,State));
            var pg=native.PinDirectory(PathFor(root,folder,""));
            var markerBytes=Encoding.ASCII.GetBytes(token);
            native.CreateFixtureStaged(state,Marker,markerBytes,StrictJson.Sha256(markerBytes));

            var original=native.PinFile(PathFor(root,folder,"vector.control"))!;
            var replacement=native.CreateFixtureStaged(pg,"control-stage.bin",updated,newHash);
            var creation=native.CreateFixtureStaged(pg,"sql-stage.bin",sql,sqlHash);
            var ledgerOld=native.PinFile(PathFor(root,State,"OWNERS.json"))!;
            var ledgerNew=native.CreateFixtureStaged(state,"ledger-stage.bin",newLedger,StrictJson.Sha256(newLedger));
            if(original.OwnerDacl!=replacement.OwnerDacl || ledgerOld.OwnerDacl!=ledgerNew.OwnerDacl)
                throw new InvalidDataException("Fixture replacement ACL/owner mismatch.");
            var j=new Journal(token,[
                new(folder,"vector.control","control-stage.bin","control-backup.bin",Capture(original),Capture(replacement)),
                new(folder,"vector--1.2.3.sql","sql-stage.bin","sql-backup.bin",null,Capture(creation))
            ],new(State,"OWNERS.json","ledger-stage.bin","ledger-backup.bin",Capture(ledgerOld),Capture(ledgerNew)));
            byte[] journal=JsonSerializer.SerializeToUtf8Bytes(j); string sha=StrictJson.Sha256(journal);
            native.CreateFixtureStaged(state,JournalName,journal,sha); // FlushToDisk before first rename.
            return new(root,token,sha);
        }
        catch { Directory.Delete(root,recursive:true); throw; }
    }

    [SupportedOSPlatform("windows")]
    private static Journal ReadJournal(WindowsProtectedApplyCandidate native, string root,string token,string sha)
    {
        CheckFixtureRoot(root,token);
        if(sha.Length!=64 || !V1Feed.Hex64.IsMatch(sha)) throw new InvalidDataException("Missing independent journal digest.");
        var marker=native.PinFile(PathFor(root,State,Marker))!;
        if(WindowsProtectedApplyCandidate.Hash(marker)!=StrictJson.Sha256(Encoding.ASCII.GetBytes(token)))
            throw new InvalidDataException("Fixture marker mismatch.");
        var file=native.PinFile(PathFor(root,State,JournalName))!;
        byte[] b=Read(file);
        if(StrictJson.Sha256(b)!=sha) throw new InvalidDataException("Fixture journal digest mismatch.");
        var j=JsonSerializer.Deserialize<Journal>(b)??throw new InvalidDataException("Missing journal.");
        if(j.Token!=token || j.Payload.Length!=2) throw new InvalidDataException("Journal scope mismatch.");
        static bool Slot(Entry x,string folder,string target,string stage,string backup) =>
            x.Folder==folder && x.Target==target && x.Stage==stage && x.Backup==backup;
        const string pg="share/extension";
        if(!Slot(j.Payload[0],pg,"vector.control","control-stage.bin","control-backup.bin") ||
           !Slot(j.Payload[1],pg,"vector--1.2.3.sql","sql-stage.bin","sql-backup.bin") ||
           !Slot(j.Ledger,State,"OWNERS.json","ledger-stage.bin","ledger-backup.bin") ||
           j.Payload[0].Old is null || j.Payload[1].Old is not null || j.Ledger.Old is null)
            throw new InvalidDataException("Unexpected journal paths.");
        var stamps=j.Payload.Append(j.Ledger).SelectMany(e=>e.Old is null ? new[]{e.New} : new[]{e.Old!,e.New}).ToArray();
        if(stamps.Any(x=>x.Links!=1 || !V1Feed.Hex64.IsMatch(x.Hash)) ||
           stamps.Select(x=>(x.Volume,x.FileId)).Distinct().Count()!=stamps.Length ||
           stamps.Select(x=>x.Volume).Distinct().Count()!=1 ||
           j.Payload.Append(j.Ledger).Any(x=>x.Old is not null && x.Old.OwnerDacl!=x.New.OwnerDacl))
            throw new InvalidDataException("Journal identity/ACL mismatch.");
        return j;
    }

    [SupportedOSPlatform("windows")]
    private static OpenRow[] Scan(WindowsProtectedApplyCandidate native,string root,Journal j)
    {
        var rows=new List<OpenRow>();
        // Validate every journal entry before the first recovery/commit rename.
        foreach(var e in j.Payload.Append(j.Ledger))
        {
            var parent=native.PinDirectory(PathFor(root,e.Folder,""));
            var target=native.PinFile(PathFor(root,e.Folder,e.Target),optional:true);
            var stage=native.PinFile(PathFor(root,e.Folder,e.Stage),optional:true);
            var backup=native.PinFile(PathFor(root,e.Folder,e.Backup),optional:true);
            int phase;
            if(Match(target,e.Old)&&Match(stage,e.New)&&backup is null) phase=0;
            else if(e.Old is not null&&target is null&&Match(stage,e.New)&&Match(backup,e.Old)) phase=1;
            else if(Match(target,e.New)&&stage is null&&Match(backup,e.Old)) phase=2;
            else throw new InvalidDataException("Unrecognized fixture bytes/identity/ACL; no recovery write.");
            rows.Add(new(e,parent,target,stage,backup,phase));
        }
        // Existing sequence: payload entries then ownership ledger. Only prefix
        // commits (plus one interrupted rename) can result from this fixture.
        bool incomplete=false;
        foreach(var row in rows)
        {
            if(incomplete && row.Phase!=0)
                throw new InvalidDataException("Non-prefix journal state; no recovery write.");
            if(row.Phase!=2) incomplete=true;
        }
        native.CheckRetained();
        return [.. rows];
    }

    [SupportedOSPlatform("windows")]
    private static void Commit(string root,string token,string sha,int stopAfter)
    {
        using var native=new WindowsProtectedApplyCandidate();
        var j=ReadJournal(native,root,token,sha);
        var rows=Scan(native,root,j);
        if(rows.Any(r=>r.Phase!=0)) throw new InvalidDataException("Commit requires initial fixture state.");
        int step=0;
        void AfterRename()
        {
            if(++step==stopAfter) Environment.Exit(InterruptedExit);
            // Dedicated fixture child exits before normal cleanup; no actual PG.
        }
        foreach(var row in rows)
        {
            if(row.Target is not null) {native.RenameHeld(row.Target,row.Parent,row.Entry.Backup);AfterRename();}
            native.RenameHeld(row.Stage!,row.Parent,row.Entry.Target);AfterRename();
        }
        if(step!=5) throw new InvalidDataException("Unexpected fixture rename sequence.");
    }

    [SupportedOSPlatform("windows")]
    private static bool Recover(Fixture fixture,bool explicitFixtureReverse=false)
    {
        using var native=new WindowsProtectedApplyCandidate();
        var j=ReadJournal(native,fixture.Root,fixture.Token,fixture.JournalSha);
        var rows=Scan(native,fixture.Root,j);
        bool committed=rows[^1].Phase==2;
        if(committed && !explicitFixtureReverse) return true; // existing ledger-last completion distinction.
        if(explicitFixtureReverse && !committed)
            throw new InvalidDataException("Explicit synthetic reverse expects completed fixture.");
        foreach(var row in rows.Reverse())
        {
            if(row.Phase==2) native.RenameHeld(row.Target!,row.Parent,row.Entry.Stage);
            if(row.Phase>0 && row.Entry.Old is not null)
                native.RenameHeld(row.Backup!,row.Parent,row.Entry.Target);
        }
        // No deletion or path-based overwrite. Original, staged and journal files remain.
        return false;
    }

    [SupportedOSPlatform("windows")]
    private static int[] Verify(Fixture fixture)
    {
        using var native=new WindowsProtectedApplyCandidate();
        var j=ReadJournal(native,fixture.Root,fixture.Token,fixture.JournalSha);
        return Scan(native,fixture.Root,j).Select(x=>x.Phase).ToArray();
    }

    [SupportedOSPlatform("windows")]
    private static void RunWindows(Action<bool,string> check)
    {
        Fixture normal=Setup();
        try
        {
            Commit(normal.Root,normal.Token,normal.JournalSha,-1);
            check(Verify(normal).SequenceEqual(new[]{2,2,2}),"fixture install: replacement/new and ledger all independently verified");
            check(Recover(normal),"committed ownership ledger retains verified new file set");
            _=Recover(normal,explicitFixtureReverse:true);
            check(Verify(normal).SequenceEqual(new[]{0,0,0}),"explicit fixture-only reverse: exact original/staged file IDs, bytes and ACL");
        }
        finally { Directory.Delete(normal.Root,recursive:true); }

        for(int point=1;point<=5;point++)
        {
            Fixture interrupted=Setup();
            try
            {
                var start=new ProcessStartInfo(Environment.ProcessPath??throw new InvalidDataException("No fixture executable."))
                    {UseShellExecute=false};
                if(Path.GetFileNameWithoutExtension(start.FileName).Equals("dotnet",StringComparison.OrdinalIgnoreCase))
                    start.ArgumentList.Add(Assembly.GetExecutingAssembly().Location);
                foreach(string arg in new[]{ "--native-apply-journal-fixture-child",interrupted.Root,interrupted.Token,
                    interrupted.JournalSha,point.ToString(System.Globalization.CultureInfo.InvariantCulture) })
                    start.ArgumentList.Add(arg);
                using var child=Process.Start(start)??throw new InvalidDataException("Failed to start isolated fixture child.");
                if(!child.WaitForExit(60000))
                { child.Kill(entireProcessTree:true); child.WaitForExit(); throw new TimeoutException("Fixture child timed out."); }
                check(child.ExitCode==InterruptedExit,"abrupt fixture child exit at native rename "+point);
                bool committed=Recover(interrupted);
                check(committed==(point==5),"ledger-last commit decision at "+point);
                check(Verify(interrupted).SequenceEqual(point==5?new[]{2,2,2}:new[]{0,0,0}),
                    "independent recovery identity/hash/ACL at "+point);
                if(committed) _=Recover(interrupted,explicitFixtureReverse:true);
                check(Verify(interrupted).SequenceEqual(new[]{0,0,0}),"fixture restored and retained originals at "+point);
            }
            finally { Directory.Delete(interrupted.Root,recursive:true); }
        }

        Fixture tampered=Setup();
        try
        {
            string staging=PathFor(tampered.Root,"share/extension","sql-stage.bin");
            File.WriteAllText(staging,"altered fixture");
            bool denied=false;
            try { _=Recover(tampered); } catch(InvalidDataException) { denied=true; }
            check(denied && File.ReadAllText(PathFor(tampered.Root,"share/extension","vector.control"))=="old control fixture" &&
                File.ReadAllText(staging)=="altered fixture","unrecognized staged bytes rejected before any recovery rename");
            bool wrongJournal=false;
            try { _=Recover(tampered with {JournalSha=new string('0',64)}); } catch(InvalidDataException) {wrongJournal=true;}
            check(wrongJournal,"independent journal hash mismatch refused");
        }
        finally { Directory.Delete(tampered.Root,recursive:true); }
    }
}
#endif
