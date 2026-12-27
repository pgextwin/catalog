using System.Text.Json;
using PgExtWin.Core;
using PgExtWin.Releases;

namespace PgExtWin.Cli;

// Offline filesystem core exercised only with a protected scratch prefix in
// this candidate. The CLI cannot call it until retained NTFS target-directory
// and file handles, owner ACLs and PostgreSQL shutdown checks are reviewed.
internal static class InstallTransactionCandidate
{
    private const string JournalName="JOURNAL.json";
    private const string LedgerName="OWNERS.json";

    private sealed record Owner(string Extension,string Hash,long Sequence,string AssetSha256);
    private sealed record Ledger(long Sequence,string LastGrant,Dictionary<string,Owner> Owners);
    private sealed record Entry(string Path,string NewSha256,string? OldSha256);
    private sealed record Journal(string Extension,string AssetSha256,long Sequence,string? OldLedgerSha256,
        Entry[] Entries);

    public static int ApplyToProtectedScratch(string root,InstallGrant grant,InstallFile[] files,bool replace,
        CancellationToken cancel,Action<int>? afterRenameForTest=null)
    {
        var loc=Locations(root);
        using var locked=Lock(loc.State);
        if(File.Exists(loc.Journal)) throw new InvalidDataException("An interrupted transaction requires recovery.");
        var oldBytes=ReadOptional(loc.Ledger);
        var old=oldBytes is null?new Ledger(0,"",new(StringComparer.OrdinalIgnoreCase)):ParseLedger(oldBytes);
        var newKey=GrantId(grant);
        if(grant.Sequence<old.Sequence ||
            old.Owners.Values.Any(o=>o.Extension==grant.Name && o.Sequence==grant.Sequence && o.AssetSha256!=grant.AssetSha256))
            throw new InvalidDataException("A previous install advanced the protected authorization watermark.");
        ValidateInputs(grant,files);
        var desired=files.ToDictionary(x=>x.RelativePath,StringComparer.OrdinalIgnoreCase);
        if(old.Owners.Any(x=>x.Value.Extension==grant.Name && !desired.ContainsKey(x.Key)))
            throw new InvalidDataException("This candidate does not remove files retired by a different layout.");
        var entries=new List<Entry>();
        var next=new Dictionary<string,Owner>(old.Owners,StringComparer.OrdinalIgnoreCase);
        foreach(var f in files)
        {
            cancel.ThrowIfCancellationRequested();
            var dest=Destination(loc.Root,f.RelativePath);
            var existing=ReadOptional(dest,96*1024*1024);
            var actual=HashOrNull(existing);
            var prior=next.GetValueOrDefault(f.RelativePath);
            if((existing is not null && prior is null) || (prior is not null &&
                (prior.Extension!=grant.Name || prior.Hash!=actual)))
                throw new InvalidDataException("Destination is unowned or was modified; no file written.");
            if(actual==f.Sha256)
            {
                next[f.RelativePath]=new(grant.Name,f.Sha256,grant.Sequence,grant.AssetSha256);
                continue;
            }
            if(existing is not null && !replace)
                throw new InvalidDataException("Changing owned bytes requires explicit --replace.");
            entries.Add(new(f.RelativePath,f.Sha256,actual));
            next[f.RelativePath]=new(grant.Name,f.Sha256,grant.Sequence,grant.AssetSha256);
        }
        if(entries.Count==0 && newKey==old.LastGrant && grant.Sequence==old.Sequence) return 0;
        if(Directory.Exists(loc.Pending) || File.Exists(loc.Pending))
            throw new InvalidDataException("Unexplained transaction staging directory requires review.");
        Directory.CreateDirectory(loc.Pending);
        AtomicStageGuard.InitializeStageDirectory(loc.Pending);
        var journal=new Journal(grant.Name,grant.AssetSha256,grant.Sequence,HashOrNull(oldBytes),[..entries]);
        var journalWritten=false;
        try
        {
            for(var i=0;i<entries.Count;i++)
            {
                var row=entries[i];var f=desired[row.Path];
                WriteNew(Stage(loc.Pending,i,"new"),f.Bytes);
                if(row.OldSha256 is not null)
                {
                    var prior=ReadOptional(Destination(loc.Root,row.Path),96*1024*1024);
                    if(prior is null || StrictJson.Sha256(prior)!=row.OldSha256)
                        throw new InvalidDataException("Owned file changed before backup.");
                    WriteNew(Stage(loc.Pending,i,"old"),prior);
                }
            }
            WriteNew(Stage(loc.Pending,0,"ledger"),WriteLedger(new Ledger(grant.Sequence,newKey,next)));
            WriteNew(Stage(loc.Pending,0,"journal"),WriteJournal(journal));
            File.Move(Stage(loc.Pending,0,"journal"),loc.Journal,false);
            journalWritten=true;
            for(var i=0;i<entries.Count;i++)
            {
                cancel.ThrowIfCancellationRequested();
                var row=entries[i];var dest=Destination(loc.Root,row.Path);
                if(HashOrNull(ReadOptional(dest,96*1024*1024))!=row.OldSha256)
                    throw new InvalidDataException("Destination changed before commit.");
                MoveAtomic(Stage(loc.Pending,i,"new"),dest,row.OldSha256 is not null);
                afterRenameForTest?.Invoke(i+1);
            }
            foreach(var f in files)
                if(HashOrNull(ReadOptional(Destination(loc.Root,f.RelativePath),96*1024*1024))!=f.Sha256)
                    throw new InvalidDataException("Post-install readback mismatch.");
            MoveAtomic(Stage(loc.Pending,0,"ledger"),loc.Ledger,oldBytes is not null);
        }
        catch(Exception) when(journalWritten)
        {
            RecoverLocked(loc,grant,files);
            throw;
        }
        catch
        {
            CleanupPending(loc.Pending);
            throw;
        }
        CleanupLocked(loc);
        return entries.Count;
    }

    public static void RecoverProtectedScratch(string root,InstallGrant grant,InstallFile[] files)
    {
        var loc=Locations(root);using var held=Lock(loc.State);
        RecoverLocked(loc,grant,files);
    }

    private static void RecoverLocked(StateLocations l,InstallGrant grant,InstallFile[] files)
    {
        ValidateInputs(grant,files);
        var source=ReadOptional(l.Journal) ?? throw new InvalidDataException("No authorized interrupted transaction.");
        var j=ParseJournal(source);
        if(j.Extension!=grant.Name || j.AssetSha256!=grant.AssetSha256 || j.Sequence!=grant.Sequence)
            throw new InvalidDataException("Exact original verified grant is required for recovery.");
        var currentLedger=ReadOptional(l.Ledger);
        var ledger=currentLedger is null ? new Ledger(0,"",new(StringComparer.OrdinalIgnoreCase)) : ParseLedger(currentLedger);
        var committed=ledger.LastGrant==GrantId(grant) && ledger.Sequence==grant.Sequence;
        if(!committed && j.OldLedgerSha256!=HashOrNull(currentLedger))
            throw new InvalidDataException("Ownership state changed; manual recovery required.");
        var known=files.ToDictionary(f=>f.RelativePath,StringComparer.Ordinal);
        var pending=new List<(Entry Row,string Destination,string? Actual,byte[]? Backup)>();
        for(var i=0;i<j.Entries.Length;i++)
        {
            var e=j.Entries[i];
            if(!known.TryGetValue(e.Path,out var f) || f.Sha256!=e.NewSha256)
                throw new InvalidDataException("Re-verified grant does not authorize every recovery file.");
            var dest=Destination(l.Root,e.Path);
            var actual=HashOrNull(ReadOptional(dest,96*1024*1024));
            var before=ledger.Owners.GetValueOrDefault(e.Path);
            if(!committed && (before?.Hash!=e.OldSha256 || before is not null && before.Extension!=grant.Name))
                throw new InvalidDataException("Cannot restore bytes not owned by the recorded package.");
            if(committed)
            {
                if(actual!=e.NewSha256 || before?.Hash!=e.NewSha256 || before?.Extension!=grant.Name)
                    throw new InvalidDataException("Committed files changed; manual recovery required.");
                continue;
            }
            if(actual!=e.OldSha256 && actual!=e.NewSha256)
                throw new InvalidDataException("Interrupted destination changed; preserve journal for manual recovery.");
            byte[]? backup=null;
            if(e.OldSha256 is not null)
            {
                backup=ReadOptional(Stage(l.Pending,i,"old"),96*1024*1024);
                if(HashOrNull(backup)!=e.OldSha256)
                    throw new InvalidDataException("Interrupted backup cannot be authenticated.");
            }
            pending.Add((e,dest,actual,backup));
        }
        // Require every recovery precondition before restoring a single byte.
        foreach(var t in pending.AsEnumerable().Reverse())
        {
            if(t.Actual==t.Row.OldSha256) continue;
            if(HashOrNull(ReadOptional(t.Destination,96*1024*1024))!=t.Row.NewSha256)
                throw new InvalidDataException("Destination changed during recovery.");
            if(t.Backup is null) File.Delete(t.Destination);
            else
            {
                var p=Path.Combine(l.Pending,"restore-"+Guid.NewGuid().ToString("N")+".tmp");
                WriteNew(p,t.Backup);
                MoveAtomic(p,t.Destination,true);
            }
        }
        CleanupLocked(l);
    }

    private static void ValidateInputs(InstallGrant g,InstallFile[] files)
    {
        if(!V1Feed.NamePattern.IsMatch(g.Name) || !V1Feed.Hex64.IsMatch(g.AssetSha256) || g.Sequence<1 ||
            files.Length!=g.Files.Count || files.Length is <1 or >768)
            throw new InvalidDataException("Invalid verified transaction inputs.");
        var distinct=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach(var f in files)
            if(!InstallCandidate.InstallPath(f.RelativePath) || !distinct.Add(f.RelativePath) ||
                !g.Files.TryGetValue(f.RelativePath,out var h) || h!=f.Sha256 || f.Bytes.Length<1 ||
                StrictJson.Sha256(f.Bytes)!=h)
                throw new InvalidDataException("Transaction bytes differ from verified installation grant.");
    }

    private sealed record StateLocations(string Root,string State,string Pending,string Journal,string Ledger);
    private static StateLocations Locations(string root)
    {
        var f=Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        if(!Path.IsPathFullyQualified(root) || f==Path.GetPathRoot(f))
            throw new InvalidDataException("Unsafe transaction root.");
        foreach(var sub in new[]{"lib",Path.Combine("share","extension")})
            AtomicStageGuard.RequireNoReparsePointsInAncestors(Path.Combine(f,sub));
        var state=Path.Combine(f,".pgextwin-install");
        if(!Directory.Exists(state))
        {
            if(File.Exists(state)) throw new InvalidDataException("Protected state path is occupied.");
            Directory.CreateDirectory(state);AtomicStageGuard.InitializeStageDirectory(state);
        }
        AtomicStageGuard.RequireNoReparsePointsInAncestors(state);
        // Scratch workspace is already private. The production Windows adapter must
        // refuse unexpected ownership rather than using this setup routine on shared roots.
        AtomicStageGuard.EnsureOwnerOnlyDirectory(state);
        return new(f,state,Path.Combine(state,"pending"),Path.Combine(state,JournalName),Path.Combine(state,LedgerName));
    }

    private static FileStream Lock(string state)
    {
        var l=Path.Combine(state,"LOCK");
        if(File.Exists(l) && (File.GetAttributes(l)&(FileAttributes.ReparsePoint|FileAttributes.Device))!=0)
            throw new InvalidDataException("Unsafe lock path.");
        return new FileStream(l,FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None,1,FileOptions.WriteThrough);
    }

    private static string Destination(string root,string relative)
    {
        if(!InstallCandidate.InstallPath(relative)) throw new InvalidDataException("Unsafe installation destination.");
        var p=Path.Combine(root,relative.Replace('/',Path.DirectorySeparatorChar));
        var dir=Path.GetDirectoryName(p)!;
        AtomicStageGuard.RequireNoReparsePointsInAncestors(dir);
        var leaf=Path.GetFileName(p);
        var seen=Directory.EnumerateFileSystemEntries(dir).Select(Path.GetFileName)
            .Where(n=>string.Equals(n,leaf,StringComparison.OrdinalIgnoreCase)).ToArray();
        if(seen.Length>1 || seen.Length==1 && seen[0]!=leaf)
            throw new InvalidDataException("Destination has a Windows casing collision.");
        return p;
    }

    private static string Stage(string root,int n,string type)=>Path.Combine(root,n.ToString("D4",System.Globalization.CultureInfo.InvariantCulture)+"-"+type);
    private static string GrantId(InstallGrant g)=>g.Name+":"+g.AssetSha256;
    private static string? HashOrNull(byte[]? b)=>b is null?null:StrictJson.Sha256(b);
    private static byte[]? ReadOptional(string path,int max=2*1024*1024)
    {
        try
        {
            using var f=InstallCandidate.OpenRegular(path);
            if(f.Length is <1 || f.Length>max) throw new InvalidDataException("Unexpected transaction file length.");
            var bytes=new byte[(int)f.Length];f.ReadExactly(bytes);
            if(f.ReadByte()!=-1) throw new InvalidDataException("Unexpected appended transaction bytes.");
            return bytes;
        }
        catch(FileNotFoundException) { return null; }
    }
    private static void WriteNew(string path,byte[] bytes)
    {
        using var s=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None,65536,FileOptions.WriteThrough);
        s.Write(bytes);s.Flush(flushToDisk:true);
    }
    private static void MoveAtomic(string src,string dest,bool replace)
    {
        if(replace) File.Replace(src,dest,null,ignoreMetadataErrors:false);
        else File.Move(src,dest,false);
    }
    private static void CleanupLocked(StateLocations l)
    {
        // Result and file hashes have already been read back. If interrupted
        // between cleanup operations, leftover staging is intentionally not reused.
        File.Delete(l.Journal);
        CleanupPending(l.Pending);
    }
    private static void CleanupPending(string path)
    {
        if(!Directory.Exists(path)) return;
        AtomicStageGuard.RequireNoReparsePointsInAncestors(path);
        foreach(var f in Directory.EnumerateFileSystemEntries(path))
        {
            if((File.GetAttributes(f)&(FileAttributes.ReparsePoint|FileAttributes.Directory|FileAttributes.Device))!=0)
                throw new InvalidDataException("Unexpected data in owner-only staging; preserve for audit.");
        }
        Directory.Delete(path,recursive:true);
    }

    private static Ledger ParseLedger(byte[] bytes)
    {
        using var j=StrictJson.Parse(bytes);var x=j.RootElement;
        V1Feed.CheckFields(x,"sequence","lastGrant","owners");
        var o=new Dictionary<string,Owner>(StringComparer.OrdinalIgnoreCase);
        foreach(var v in x.GetProperty("owners").EnumerateArray())
        {
            V1Feed.CheckFields(v,"path","extension","hash","sequence","assetSha256");
            var p=V1Feed.ReadString(v,"path",220);var e=V1Feed.ReadString(v,"extension",64);
            var h=V1Feed.ReadString(v,"hash",64);var n=V1Feed.ReadLong(v,"sequence");
            var a=V1Feed.ReadString(v,"assetSha256",64);
            if(!InstallCandidate.InstallPath(p) || !V1Feed.NamePattern.IsMatch(e) || !V1Feed.Hex64.IsMatch(h) ||
                n<1 || !V1Feed.Hex64.IsMatch(a) || !o.TryAdd(p,new(e,h,n,a))) throw new InvalidDataException("Invalid ownership ledger.");
        }
        var seq=V1Feed.ReadLong(x,"sequence");
        var last=V1Feed.ReadString(x,"lastGrant",130);
        if(seq<1 || o.Values.Any(v=>v.Sequence>seq)) throw new InvalidDataException("Invalid ownership watermark.");
        return new(seq,last,o);
    }

    private static Journal ParseJournal(byte[] bytes)
    {
        using var j=StrictJson.Parse(bytes);var x=j.RootElement;
        V1Feed.CheckFields(x,"extension","assetSha256","sequence","oldLedgerSha256","entries");
        var h=V1Feed.ReadString(x,"assetSha256",64);var e=V1Feed.ReadString(x,"extension",64);
        var seq=V1Feed.ReadLong(x,"sequence");var old=NullableHash(x,"oldLedgerSha256");
        var distinct=new HashSet<string>(StringComparer.OrdinalIgnoreCase);var rows=new List<Entry>();
        foreach(var v in x.GetProperty("entries").EnumerateArray())
        {
            V1Feed.CheckFields(v,"path","newSha256","oldSha256");
            var p=V1Feed.ReadString(v,"path",220);var n=V1Feed.ReadString(v,"newSha256",64);
            if(!InstallCandidate.InstallPath(p) || !V1Feed.Hex64.IsMatch(n) || !distinct.Add(p))
                throw new InvalidDataException("Invalid transaction path or hash.");
            rows.Add(new(p,n,NullableHash(v,"oldSha256")));
        }
        if(seq<1 || !V1Feed.NamePattern.IsMatch(e) || !V1Feed.Hex64.IsMatch(h) || rows.Count>768)
            throw new InvalidDataException("Invalid private transaction identity.");
        return new(e,h,seq,old,[.. rows]);
    }
    private static string? NullableHash(JsonElement x,string name)
    {
        if(x.GetProperty(name).ValueKind==JsonValueKind.Null) return null;
        var h=V1Feed.ReadString(x,name,64);
        return V1Feed.Hex64.IsMatch(h)?h:throw new InvalidDataException("Invalid optional hash in journal.");
    }
    private static byte[] Json(Action<Utf8JsonWriter> f)
    {
        using var m=new MemoryStream();using(var w=new Utf8JsonWriter(m)){f(w);}
        return m.ToArray();
    }
    private static byte[] WriteLedger(Ledger x)=>Json(w=>{
        w.WriteStartObject();w.WriteNumber("sequence",x.Sequence);w.WriteString("lastGrant",x.LastGrant);
        w.WriteStartArray("owners");
        foreach(var (p,o) in x.Owners.OrderBy(x=>x.Key,StringComparer.Ordinal))
        {
            w.WriteStartObject();w.WriteString("path",p);w.WriteString("extension",o.Extension);
            w.WriteString("hash",o.Hash);w.WriteNumber("sequence",o.Sequence);w.WriteString("assetSha256",o.AssetSha256);w.WriteEndObject();
        }
        w.WriteEndArray();w.WriteEndObject();
    });
    private static byte[] WriteJournal(Journal x)=>Json(w=>{
        w.WriteStartObject();w.WriteString("extension",x.Extension);w.WriteString("assetSha256",x.AssetSha256);
        w.WriteNumber("sequence",x.Sequence);w.WriteString("oldLedgerSha256",x.OldLedgerSha256);
        w.WriteStartArray("entries");
        foreach(var e in x.Entries)
        {
            w.WriteStartObject();w.WriteString("path",e.Path);w.WriteString("newSha256",e.NewSha256);
            w.WriteString("oldSha256",e.OldSha256);w.WriteEndObject();
        }
        w.WriteEndArray();w.WriteEndObject();
    });
}
