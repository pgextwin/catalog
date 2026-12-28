#if PGEXTWIN_INSTALL_PLAN
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using PgExtWin.Core;
using PgExtWin.Releases;

namespace PgExtWin.Cli;

internal static class ProtectedApplyDecision
{
    internal enum Change { NoOp, Create, Replace }
    internal static Change Decide(string package, string nextHash, string? actualHash,
        string? priorOwner, string? priorHash, bool replace)
    {
        if ((actualHash is not null && priorOwner is null) ||
            (priorOwner is not null && (priorOwner != package || priorHash != actualHash)))
            throw new InvalidDataException("Unowned or modified destination.");
        if (actualHash == nextHash) return Change.NoOp;
        if (actualHash is null) return Change.Create;
        if (!replace) throw new InvalidDataException("Changing owned bytes requires --replace.");
        return Change.Replace;
    }
}

internal static class ProtectedApplyLedger
{
    internal sealed record Owned(string Extension, string Hash, long Sequence, string Asset);
    internal sealed record Ownership(long Sequence, string LastGrant, IReadOnlyDictionary<string, Owned> Owners);

    internal static Ownership Empty => new(0, "", new Dictionary<string, Owned>(StringComparer.OrdinalIgnoreCase));

    internal static string GrantKey(InstallGrant grant) => grant.Name + ":" + grant.AssetSha256;

    internal static Ownership Parse(byte[] bytes)
    {
        using var doc = StrictJson.Parse(bytes);
        var row = doc.RootElement;
        V1Feed.CheckFields(row, "sequence", "lastGrant", "owners");
        var owners = new Dictionary<string, Owned>(StringComparer.OrdinalIgnoreCase);
        long sequence = V1Feed.ReadLong(row, "sequence");
        foreach (var x in row.GetProperty("owners").EnumerateArray())
        {
            V1Feed.CheckFields(x, "path", "extension", "hash", "sequence", "assetSha256");
            string path = V1Feed.ReadString(x, "path", 220), extension = V1Feed.ReadString(x, "extension", 64),
                hash = V1Feed.ReadString(x, "hash", 64), asset = V1Feed.ReadString(x, "assetSha256", 64);
            long generation = V1Feed.ReadLong(x, "sequence");
            if (!InstallCandidate.InstallPath(extension,path) || !V1Feed.NamePattern.IsMatch(extension) ||
                !V1Feed.Hex64.IsMatch(hash) || !V1Feed.Hex64.IsMatch(asset) || generation < 1 || generation > sequence ||
                !owners.TryAdd(path, new(extension, hash, generation, asset)))
                throw new InvalidDataException("Invalid existing ownership record.");
        }
        if (sequence < 1) throw new InvalidDataException("Invalid authorization watermark.");
        var monitoring = owners.Where(kv=>InstallCandidate.IsStatsinfo(kv.Value.Extension)).Select(kv=>kv.Key).ToArray();
        if(monitoring.Length!=0) InstallCandidate.RequireStatsinfoLayout("pg_statsinfo",monitoring);
        return new(sequence, V1Feed.ReadString(row, "lastGrant", 130), owners);
    }

    internal static byte[] BuildNextBytes(Ownership prior, InstallGrant grant, InstallFile[] files)
    {
        if (grant.Sequence < prior.Sequence ||
            prior.Owners.Values.Any(x => x.Extension == grant.Name && x.Sequence == grant.Sequence && x.Asset != grant.AssetSha256))
            throw new InvalidDataException("Previous authorization watermark cannot be replayed.");
        InstallCandidate.RequireStatsinfoLayout(grant.Name,grant.Files.Keys);
        InstallCandidate.RequireStatsinfoLayout(grant.Name,files.Select(f=>f.RelativePath));
        var next = new Dictionary<string, Owned>(prior.Owners, StringComparer.OrdinalIgnoreCase);
        foreach (var f in files)
        {
            if(!InstallCandidate.InstallPath(grant.Name,f.RelativePath) ||
                !grant.Files.TryGetValue(f.RelativePath,out var pin) || pin!=f.Sha256 ||
                (next.TryGetValue(f.RelativePath,out var owner) && owner.Extension!=grant.Name))
                throw new InvalidDataException("Ownership record is outside the grant's package/path binding.");
            next[f.RelativePath] = new(grant.Name, f.Sha256, grant.Sequence, grant.AssetSha256);
        }
        using var memory = new MemoryStream();
        using (var w = new Utf8JsonWriter(memory))
        {
            w.WriteStartObject();
            w.WriteNumber("sequence", grant.Sequence);
            w.WriteString("lastGrant", GrantKey(grant));
            w.WriteStartArray("owners");
            foreach (var (path, owner) in next.OrderBy(kv => kv.Key, StringComparer.Ordinal))
            {
                w.WriteStartObject();
                w.WriteString("path", path);
                w.WriteString("extension", owner.Extension);
                w.WriteString("hash", owner.Hash);
                w.WriteNumber("sequence", owner.Sequence);
                w.WriteString("assetSha256", owner.Asset);
                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.WriteEndObject();
        }
        return memory.ToArray();
    }
}

[SupportedOSPlatform("windows")]
internal sealed class WindowsProtectedApplyCandidate : IDisposable
{
    private const uint ReadAttributes = 0x80, ReadControl = 0x00020000;
    private const uint GenericRead = 0x80000000, GenericWrite = 0x40000000, DeleteAccess = 0x00010000;
    private const uint ShareRead = 1, ShareWrite = 2, OpenExisting = 3, CreateNew = 1, OpenAlways = 4, WriteThrough = 0x80000000;
    private const uint BackupSemantics = 0x02000000, OpenReparsePoint = 0x00200000;
    private const uint DirectoryAttribute = 0x10, DeviceAttribute = 0x40, ReparseAttribute = 0x400;
    private const int FileRenameInformation = 10, FileStreamInfo = 7;
    private const uint OwnerAndDacl = 5; // OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
    internal readonly record struct Identity(uint Volume, ulong FileId, uint Links);
    internal sealed class Held : IDisposable
    {
        internal SafeFileHandle Handle { get; }
        internal string Path { get; private set; }
        internal Identity Id { get; }
        internal string OwnerDacl { get; }
        internal bool Directory { get; }
        internal Held(SafeFileHandle handle, string path, Identity id, string ownerDacl, bool directory)
            => (Handle, Path, Id, OwnerDacl, Directory) = (handle, path, id, ownerDacl, directory);
        internal void Renamed(string path) => Path = path;
        public void Dispose() => Handle.Dispose();
    }
    private readonly List<Held> held = [];
    private readonly Dictionary<string,Held> directories = new(StringComparer.Ordinal);
    private readonly Dictionary<string,(Held Parent, Held? Target)> pinnedTargets = new(StringComparer.OrdinalIgnoreCase);
    private ProtectedApplyLedger.Ownership currentOwnership = ProtectedApplyLedger.Empty;
    private Held? stateDirectory;
    private Held? lockHandle;
    private Held? ledgerHandle;
    private bool disposed;
    internal sealed record Planned(string RelativePath, string? OldHash, string NewHash, ProtectedApplyDecision.Change Change);
    private readonly List<Planned> changes = [];
    internal IReadOnlyList<Planned> Changes => changes.AsReadOnly();

    internal static void RequirePostgresStopped()
    {
        var processes = Process.GetProcessesByName("postgres");
        try
        {
            if (processes.Length != 0)
                throw new InvalidDataException("PostgreSQL must be stopped by the operator.");
        }
        finally { foreach (var p in processes) p.Dispose(); }
    }

    private static void RequireInstallServicesStopped(string name)
    {
        RequirePostgresStopped();
        if(!InstallCandidate.IsStatsinfo(name)) return;
        var daemons=Process.GetProcessesByName("pg_statsinfod");
        try
        {
            if(daemons.Length!=0)
                throw new InvalidDataException("pg_statsinfod must be stopped by the operator.");
        }
        finally { foreach(var daemon in daemons) daemon.Dispose(); }
    }

    // Read-only candidate connection after the EXISTING signed grant + ZIP BuildPlan.
    // No ledger mutation, state provisioning, PG shutdown, write, rename or deletion.
    internal static WindowsProtectedApplyCandidate Prepare(VerifiedWindowsApplyInput input, bool replace)
    {
        var result = new WindowsProtectedApplyCandidate();
        try
        {
            RequireInstallServicesStopped(input.Grant.Name);
            InstallCandidate.RequireStatsinfoLayout(input.Grant.Name,input.Grant.Files.Keys);
            InstallCandidate.RequireStatsinfoLayout(input.Grant.Name,input.Files.Select(f=>f.RelativePath));
            var target = input.Target;
            var root = result.PinDirectory(target.Root);
            var bin = result.PinDirectory(System.IO.Path.Combine(target.Root, "bin"));
            foreach (string exe in new[] { "pg_config.exe", "postgres.exe" })
            {
                // Read-shared, no write/delete, so independent PE/version reads can execute
                // while exact target executable identities stay pinned.
                var x = Open(System.IO.Path.Combine(bin.Path, exe), false, false, pinOnly:true)!;
                if (x.Id.Volume != root.Id.Volume)
                { x.Dispose(); throw new InvalidDataException("PG executable crossed volume."); }
                result.held.Add(x);
            }
            var actual = InstallCandidate.ReadWindowsTarget(System.IO.Path.Combine(bin.Path, "pg_config.exe"));
            if (actual != target)
                throw new InvalidDataException("PostgreSQL identity changed after signed planning.");
            result.PinDirectory(System.IO.Path.Combine(target.Root, "lib"));
            result.PinDirectory(System.IO.Path.Combine(target.Root, "share", "extension"));
            if(InstallCandidate.IsStatsinfo(input.Grant.Name))
                result.PinDirectory(System.IO.Path.Combine(target.Root,"share","contrib"));
            var state = System.IO.Path.Combine(target.Root, ".pgextwin-install");
            var ownership = ProtectedApplyLedger.Empty;
            if (EntryExists(state))
            {
                result.stateDirectory = result.PinDirectory(state);
                AtomicStageGuard.EnsureOwnerOnlyDirectory(state); // Windows verification only, no ACL change.
                result.lockHandle = result.PinFile(System.IO.Path.Combine(state, "LOCK"), optional:true);
                if (EntryExists(System.IO.Path.Combine(state, "JOURNAL.json")) ||
                    EntryExists(System.IO.Path.Combine(state, "pending")))
                    throw new InvalidDataException("Interrupted transaction requires reviewed recovery.");
                result.ledgerHandle = result.PinFile(System.IO.Path.Combine(state, "OWNERS.json"), optional:true);
                if (result.ledgerHandle is not null) ownership = ProtectedApplyLedger.Parse(ReadBytes(result.ledgerHandle, 2*1024*1024));
            }
            result.currentOwnership = ownership;
            if (input.Grant.Sequence < ownership.Sequence ||
                ownership.Owners.Values.Any(x => x.Extension == input.Grant.Name && x.Sequence == input.Grant.Sequence &&
                    x.Asset != input.Grant.AssetSha256))
                throw new InvalidDataException("Previous authorization watermark cannot be replayed.");
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var f in input.Files)
            {
                if (!InstallCandidate.InstallPath(input.Grant.Name,f.RelativePath) || !seen.Add(f.RelativePath) ||
                    !input.Grant.Files.TryGetValue(f.RelativePath, out var pin) || pin != f.Sha256 ||
                    StrictJson.Sha256(f.Bytes) != pin)
                    throw new InvalidDataException("Pinned input changed after signed planning.");
                if(InstallCandidate.IsStatsinfo(input.Grant.Name) &&
                    f.RelativePath.StartsWith("bin/",StringComparison.Ordinal) &&
                    InstallCandidate.ReadExeArchitecture(f.Bytes)!=target.Architecture)
                    throw new InvalidDataException("Monitoring executable architecture changed after signed planning.");
                var path = System.IO.Path.Combine(target.Root, f.RelativePath.Replace('/', System.IO.Path.DirectorySeparatorChar));
                var parent = result.PinDirectory(System.IO.Path.GetDirectoryName(path)!);
                if (parent.Id.Volume != root.Id.Volume)
                    throw new InvalidDataException("Installation directory crossed NTFS volume.");
                if ((f.RelativePath.EndsWith(".dll", StringComparison.Ordinal) ||
                    InstallCandidate.IsStatsinfo(input.Grant.Name) && f.RelativePath.StartsWith("bin/",StringComparison.Ordinal)) &&
                    File.Exists(path))
                    RequireNoRegisteredUsers(path);
                var destination = result.PinFile(path, optional: true);
                if (destination is not null && destination.Id.Volume != root.Id.Volume)
                    throw new InvalidDataException("Installation file crossed NTFS volume.");
                var actualHash = destination is null ? null : Hash(destination);
                ownership.Owners.TryGetValue(f.RelativePath,out var prior);
                result.pinnedTargets[f.RelativePath] = (parent, destination);
                result.changes.Add(new(f.RelativePath, actualHash, f.Sha256,
                    ProtectedApplyDecision.Decide(input.Grant.Name, f.Sha256, actualHash, prior?.Extension, prior?.Hash, replace)));
            }
            if (ownership.Owners.Any(x => x.Value.Extension == input.Grant.Name && !seen.Contains(x.Key)))
                throw new InvalidDataException("Retired layout is not silently removed.");
            if (seen.Count != input.Grant.Files.Count)
                throw new InvalidDataException("Incomplete verified input.");
            RequireInstallServicesStopped(input.Grant.Name);
            result.CheckRetained();
            return result;
        }
        catch { result.Dispose(); throw; }
    }

    private sealed class StagedEntry(Planned plan, Held parent, Held? original, Held staged,
        string targetLeaf, string stageLeaf, string backupLeaf)
    {
        internal Planned Plan { get; } = plan;
        internal Held Parent { get; } = parent;
        internal Held? Original { get; } = original;
        internal Held Staged { get; } = staged;
        internal string TargetLeaf { get; } = targetLeaf;
        internal string StageLeaf { get; } = stageLeaf;
        internal string BackupLeaf { get; } = backupLeaf;
        internal bool OriginalBackedUp { get; set; }
        internal bool StagedPlaced { get; set; }
    }

    // Protected NTFS apply with durable JOURNAL.json, handle-bound FileRenameInformation
    // (ReplaceIfExists=0, NULL RootDirectory), ledger-last commit, and automatic handle-bound rollback.
    internal static int Execute(VerifiedWindowsApplyInput input, bool replace) => ExecuteCore(input, replace, null);

    // Test assembly only: the normal entry above never supplies an interruption hook.
    // This seam cannot change target identity, signed-plan checks, handles or file operations.
    internal static int ExecuteFixtureOnly(VerifiedWindowsApplyInput input, bool replace, Action<int> afterPayload)
    {
        var root = System.IO.Path.TrimEndingDirectorySeparator(System.IO.Path.GetFullPath(input.Target.Root));
        var temp = System.IO.Path.TrimEndingDirectorySeparator(System.IO.Path.GetFullPath(System.IO.Path.GetTempPath()));
        if (!string.Equals(System.IO.Path.GetDirectoryName(root), temp, StringComparison.OrdinalIgnoreCase) ||
            !System.IO.Path.GetFileName(root).StartsWith("pgextwin-native-execute-fixture-",StringComparison.Ordinal))
            throw new InvalidDataException("Interruption hook is restricted to the generated synthetic prefix.");
        return ExecuteCore(input, replace, afterPayload);
    }

    private static int ExecuteCore(VerifiedWindowsApplyInput input, bool replace, Action<int>? afterPayloadForFixture)
    {
        var filesByPath = input.Files.ToDictionary(f => f.RelativePath, StringComparer.OrdinalIgnoreCase);
        var grantKey = ProtectedApplyLedger.GrantKey(input.Grant);
        var cleanupPaths = new List<string>();
        bool ledgerCommitted = false;
        int appliedCount;
        bool monitoring = InstallCandidate.IsStatsinfo(input.Grant.Name);
        WindowsProtectedApplyCandidate? contribGuard = null;
        Held? createdContrib = null;
        try
        {
        // Validate the name/path roster before directory creation.
        InstallCandidate.RequireStatsinfoLayout(input.Grant.Name,input.Grant.Files.Keys);
        InstallCandidate.RequireStatsinfoLayout(input.Grant.Name,input.Files.Select(f=>f.RelativePath));
        if(input.Files.Any(f=>!InstallCandidate.InstallPath(input.Grant.Name,f.RelativePath)))
            throw new InvalidDataException("Placement is outside the package-specific grant.");
        if(monitoring)
        {
            RequireInstallServicesStopped(input.Grant.Name);
            var sharePath=System.IO.Path.Combine(input.Target.Root,"share");
            AtomicStageGuard.RequireNoReparsePointsInAncestors(sharePath);
            contribGuard=new WindowsProtectedApplyCandidate();
            var share=contribGuard.PinDirectory(sharePath);
            var contrib=System.IO.Path.Combine(share.Path,"contrib");
            if(EntryExists(contrib))
                contribGuard.PinDirectory(contrib); // reject a file or reparse point, never adopt
            else
                createdContrib=CreateContribDirectory(share);
        }

        // Signed placement may include one data subdirectory under
        // share/extension (anon CSV). Create exactly those directories;
        // Prepare then pins and validates them like every other parent.
        foreach (var dir in input.Files
                     .Select(f => System.IO.Path.GetDirectoryName(
                         System.IO.Path.Combine(input.Target.Root,
                             f.RelativePath.Replace('/', System.IO.Path.DirectorySeparatorChar)))!)
                     .Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!Directory.Exists(dir))
            {
                AtomicStageGuard.RequireNoReparsePointsInAncestors(
                    System.IO.Path.GetDirectoryName(dir)!);
                Directory.CreateDirectory(dir);
            }
            AtomicStageGuard.RequireNoReparsePointsInAncestors(dir);
        }

        using (var tx = Prepare(input, replace))
        {
            var pending = tx.changes.Where(c => c.Change != ProtectedApplyDecision.Change.NoOp).ToArray();
            if (pending.Length == 0 &&
                tx.currentOwnership.LastGrant == grantKey &&
                tx.currentOwnership.Sequence == input.Grant.Sequence)
                return 0;

            var statePath = System.IO.Path.Combine(input.Target.Root, ".pgextwin-install");
            if (tx.stateDirectory is null)
            {
                if (File.Exists(statePath))
                    throw new InvalidDataException("Protected state path is occupied.");
                Directory.CreateDirectory(statePath);
                AtomicStageGuard.InitializeStageDirectory(statePath);
                AtomicStageGuard.EnsureOwnerOnlyDirectory(statePath);
                tx.stateDirectory = tx.PinDirectory(statePath);
            }
            if (tx.lockHandle is null)
            {
                var lockPath = System.IO.Path.Combine(tx.stateDirectory.Path, "LOCK");
                var lh = CreateFileW(lockPath, GenericRead | GenericWrite | ReadControl | ReadAttributes | DeleteAccess, 0,
                    IntPtr.Zero, OpenAlways, OpenReparsePoint | WriteThrough, IntPtr.Zero);
                if (lh.IsInvalid)
                {
                    int err = Marshal.GetLastWin32Error(); lh.Dispose();
                    throw new Win32Exception(err, "Protected lock acquisition failed.");
                }
                try
                {
                    CheckPath(lh, lockPath);
                    var lid = GetIdentity(lh, false);
                    if (lid.Volume != tx.stateDirectory.Id.Volume)
                        throw new InvalidDataException("Lock crossed volume.");
                    CheckDefaultStreamOnly(lh);
                    tx.lockHandle = new Held(lh, lockPath, lid, ReadOwnerDacl(lh), false);
                    tx.held.Add(tx.lockHandle);
                }
                catch { lh.Dispose(); throw; }
            }

            var token = Guid.NewGuid().ToString("N")[..12];
            var nextLedgerBytes = ProtectedApplyLedger.BuildNextBytes(tx.currentOwnership, input.Grant, input.Files);
            var nextLedgerHash = StrictJson.Sha256(nextLedgerBytes);
            var stagedRows = new List<StagedEntry>(pending.Length);
            Held? ledgerStaged = null;
            Held? journalHandle = null;
            string ledgerStageLeaf = $"pgextwin-l-{token}.tmp";
            string ledgerBackupLeaf = $"pgextwin-lbak-{token}.tmp";
            bool ledgerBackedUp = false;

            try
            {
                for (int i = 0; i < pending.Length; i++)
                {
                    var p = pending[i];
                    var f = filesByPath[p.RelativePath];
                    var (parent, original) = tx.pinnedTargets[p.RelativePath];
                    var targetLeaf = System.IO.Path.GetFileName(p.RelativePath.Replace('/', System.IO.Path.DirectorySeparatorChar));
                    var stageLeaf = string.Create(CultureInfo.InvariantCulture, $"pgextwin-s-{token}-{i:D3}.tmp");
                    var backupLeaf = string.Create(CultureInfo.InvariantCulture, $"pgextwin-b-{token}-{i:D3}.tmp");
                    var staged = tx.CreateFixtureStaged(parent, stageLeaf, f.Bytes, f.Sha256);
                    if (original is not null && original.OwnerDacl != staged.OwnerDacl)
                        throw new InvalidDataException("Staged replacement does not preserve target Owner/DACL.");
                    stagedRows.Add(new StagedEntry(p, parent, original, staged, targetLeaf, stageLeaf, backupLeaf));
                }

                ledgerStaged = tx.CreateFixtureStaged(tx.stateDirectory, ledgerStageLeaf, nextLedgerBytes, nextLedgerHash);
                if (tx.ledgerHandle is not null && tx.ledgerHandle.OwnerDacl != ledgerStaged.OwnerDacl)
                    throw new InvalidDataException("Staged ownership ledger does not preserve Owner/DACL.");

                var journalBytes = SerializeApplyJournal(token, input.Grant, stagedRows, tx.ledgerHandle, ledgerStaged, ledgerStageLeaf, ledgerBackupLeaf);
                journalHandle = tx.CreateFixtureStaged(tx.stateDirectory, "JOURNAL.json", journalBytes, StrictJson.Sha256(journalBytes));

                RequireInstallServicesStopped(input.Grant.Name);
                tx.CheckRetained();

                int payloadCount = 0;
                foreach (var row in stagedRows)
                {
                    if (row.Original is not null)
                    {
                        tx.RenameHeld(row.Original, row.Parent, row.BackupLeaf);
                        row.OriginalBackedUp = true;
                    }
                    tx.RenameHeld(row.Staged, row.Parent, row.TargetLeaf);
                    row.StagedPlaced = true;
                    if (Hash(row.Staged) != row.Plan.NewHash)
                        throw new InvalidDataException("Committed payload readback mismatch.");
                    afterPayloadForFixture?.Invoke(++payloadCount);
                }

                if (tx.ledgerHandle is not null)
                {
                    tx.RenameHeld(tx.ledgerHandle, tx.stateDirectory, ledgerBackupLeaf);
                    ledgerBackedUp = true;
                }
                tx.RenameHeld(ledgerStaged, tx.stateDirectory, "OWNERS.json");
                if (Hash(ledgerStaged) != nextLedgerHash)
                    throw new InvalidDataException("Committed ownership ledger readback mismatch.");
                ledgerCommitted = true;
                appliedCount = pending.Length;

                cleanupPaths.Add(journalHandle.Path);
                if (ledgerBackedUp && tx.ledgerHandle is not null)
                    cleanupPaths.Add(tx.ledgerHandle.Path);
                foreach (var row in stagedRows)
                    if (row.OriginalBackedUp && row.Original is not null)
                        cleanupPaths.Add(row.Original.Path);
            }
            catch
            {
                if (!ledgerCommitted)
                {
                    bool rollbackOk = true;
                    try
                    {
                        if (ledgerBackedUp && tx.ledgerHandle is not null)
                            tx.RenameHeld(tx.ledgerHandle, tx.stateDirectory, "OWNERS.json");
                        for (int i = stagedRows.Count - 1; i >= 0; i--)
                        {
                            var row = stagedRows[i];
                            if (row.StagedPlaced)
                                tx.RenameHeld(row.Staged, row.Parent, row.StageLeaf);
                            if (row.OriginalBackedUp && row.Original is not null)
                            {
                                tx.RenameHeld(row.Original, row.Parent, row.TargetLeaf);
                                if (Hash(row.Original) != row.Plan.OldHash)
                                    throw new InvalidDataException("Rollback readback mismatch.");
                            }
                        }
                    }
                    catch
                    {
                        rollbackOk = false;
                    }
                    if (rollbackOk)
                    {
                        if (journalHandle is not null) cleanupPaths.Add(journalHandle.Path);
                        if (ledgerStaged is not null) cleanupPaths.Add(ledgerStaged.Path);
                        foreach (var row in stagedRows)
                            cleanupPaths.Add(row.Staged.Path);
                    }
                }
                throw;
            }
        }

        }
        finally
        {
            // Handles are disposed; only the transaction's verified temporary
            // files are eligible. For the monitoring set the same cleanup must
            // run after verified rollback before an empty new contrib may be removed.
            if(ledgerCommitted || monitoring)
                foreach (var path in cleanupPaths)
                {
                    try { if (File.Exists(path)) File.Delete(path); }
                    catch { /* Best-effort cleanup of verified temporary files. */ }
                }
            try
            {
                if(createdContrib is not null)
                {
                    if(!ledgerCommitted) RemoveCreatedEmptyContrib(createdContrib);
                    else createdContrib.Dispose();
                }
            }
            finally { contribGuard?.Dispose(); }
        }
        return appliedCount;
    }

    private static Held CreateContribDirectory(Held share)
    {
        CheckPath(share.Handle,share.Path);
        if(!share.Directory || GetIdentity(share.Handle,true)!=share.Id)
            throw new InvalidDataException("The retained share directory changed.");
        const string leaf="contrib";
        string path=System.IO.Path.Combine(share.Path,leaf);
        var text=Marshal.StringToHGlobalUni(leaf);
        var namePtr=Marshal.AllocHGlobal(Marshal.SizeOf<NativeUnicodeString>());
        try
        {
            var name=new NativeUnicodeString { Length=(ushort)(leaf.Length*2),
                MaximumLength=(ushort)((leaf.Length+1)*2), Buffer=text };
            Marshal.StructureToPtr(name,namePtr,false);
            var attributes=new NativeObjectAttributes
            {
                Length=(uint)Marshal.SizeOf<NativeObjectAttributes>(),
                RootDirectory=share.Handle.DangerousGetHandle(),ObjectName=namePtr,
                Attributes=0x1000, // OBJ_DONT_REPARSE; never resolve an existing junction
                SecurityDescriptor=IntPtr.Zero,SecurityQualityOfService=IntPtr.Zero
            };
            // FILE_CREATE (2), FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT.
            // The returned identity proves the directory was created by this call.
            int status=NtCreateFile(out var h,ReadControl|ReadAttributes|0x00100000u,
                ref attributes,out var io,IntPtr.Zero,0,ShareRead|ShareWrite,2,0x21,IntPtr.Zero,0);
            if(status!=0 || h.IsInvalid)
            {
                h?.Dispose();
                throw new Win32Exception(unchecked((int)RtlNtStatusToDosError(status)),"Protected contrib CREATE_NEW failed.");
            }
            try
            {
                if(io.Information.ToUInt64()!=2) throw new InvalidDataException("Contrib was not newly created.");
                CheckPath(h,path);
                var id=GetIdentity(h,true);
                if(id.Volume!=share.Id.Volume) throw new InvalidDataException("Contrib crossed volume.");
                return new Held(h,path,id,ReadOwnerDacl(h),true);
            }
            catch { h.Dispose(); throw; }
        }
        finally { Marshal.FreeHGlobal(namePtr); Marshal.FreeHGlobal(text); }
    }

    private static void RemoveCreatedEmptyContrib(Held created)
    {
        var path=created.Path;var id=created.Id;var acl=created.OwnerDacl;
        created.Dispose(); // all payload/transaction handles have already closed
        try
        {
            // Reopen the exact object with DELETE, never a reparse target. Only
            // native empty-directory disposition can remove it; no recursive deletion.
            using var h=CreateFileW(path,DeleteAccess|ReadControl|ReadAttributes,ShareRead|ShareWrite,
                IntPtr.Zero,OpenExisting,OpenReparsePoint|BackupSemantics,IntPtr.Zero);
            if(h.IsInvalid) return;
            CheckPath(h,path);
            if(GetIdentity(h,true)!=id || ReadOwnerDacl(h)!=acl) return;
            int delete=1;
            // The kernel refuses nonempty directory disposition even if another
            // process creates a child between the rollback and this call.
            _=SetFileInformationByHandle(h,4,ref delete,sizeof(int));
        }
        catch(InvalidDataException) { /* retain an unverified directory */ }
        catch(IOException) { /* retain an unavailable or changed directory */ }
        catch(Win32Exception) { /* retain an unavailable directory */ }
    }

    private static byte[] SerializeApplyJournal(string token, InstallGrant grant, List<StagedEntry> rows,
        Held? ledgerOriginal, Held ledgerStaged, string ledgerStageLeaf, string ledgerBackupLeaf)
    {
        using var memory = new MemoryStream();
        using (var w = new Utf8JsonWriter(memory))
        {
            w.WriteStartObject();
            w.WriteString("schemaVersion", "pgextwin.windows-apply-journal/v1");
            w.WriteString("token", token);
            w.WriteString("extension", grant.Name);
            w.WriteString("assetSha256", grant.AssetSha256);
            w.WriteNumber("sequence", grant.Sequence);
            w.WriteStartArray("entries");
            foreach (var row in rows)
            {
                w.WriteStartObject();
                w.WriteString("relativePath", row.Plan.RelativePath);
                w.WriteString("targetLeaf", row.TargetLeaf);
                w.WriteString("stageLeaf", row.StageLeaf);
                w.WriteString("backupLeaf", row.BackupLeaf);
                w.WriteString("newSha256", row.Plan.NewHash);
                w.WriteNumber("stagedFileId", row.Staged.Id.FileId);
                if (row.Original is not null)
                {
                    w.WriteString("oldSha256", row.Plan.OldHash);
                    w.WriteNumber("originalFileId", row.Original.Id.FileId);
                }
                else
                {
                    w.WriteNull("oldSha256");
                    w.WriteNull("originalFileId");
                }
                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.WriteStartObject("ledger");
            w.WriteString("stageLeaf", ledgerStageLeaf);
            w.WriteString("backupLeaf", ledgerBackupLeaf);
            w.WriteNumber("stagedFileId", ledgerStaged.Id.FileId);
            if (ledgerOriginal is not null) w.WriteNumber("originalFileId", ledgerOriginal.Id.FileId);
            else w.WriteNull("originalFileId");
            w.WriteEndObject();
            w.WriteEndObject();
        }
        return memory.ToArray();
    }

    private static bool EntryExists(string path)
    {
        try { _ = File.GetAttributes(path); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    private static byte[] ReadBytes(Held file, int limit)
    {
        long size = RandomAccess.GetLength(file.Handle);
        if (size is < 1 || size > limit) throw new InvalidDataException("Ownership ledger extent invalid.");
        var bytes = new byte[(int)size]; int offset = 0;
        while (offset < bytes.Length)
        {
            int n = RandomAccess.Read(file.Handle, bytes.AsSpan(offset), offset);
            if (n == 0) throw new EndOfStreamException();
            offset += n;
        }
        if (RandomAccess.GetLength(file.Handle) != size) throw new InvalidDataException("Ledger changed.");
        return bytes;
    }

    // Native handles are retained root-to-leaf, without FILE_SHARE_DELETE.
    // Existing parent handles cannot be renamed out from under a child open.
    internal Held PinDirectory(string path)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        var full = System.IO.Path.TrimEndingDirectorySeparator(System.IO.Path.GetFullPath(path));
        if (directories.TryGetValue(full, out var prior)) return prior;
        var drive = new DriveInfo(System.IO.Path.GetPathRoot(full)!);
        if (drive.DriveType != DriveType.Fixed || !string.Equals(drive.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Only local fixed NTFS is eligible.");
        var parentPath = System.IO.Path.GetDirectoryName(full);
        Held? parent = parentPath is null ? null : PinDirectory(parentPath);
        var h = Open(full, true, false)!;
        if (parent is not null && h.Id.Volume != parent.Id.Volume)
        { h.Dispose(); throw new InvalidDataException("A directory crossed volume."); }
        held.Add(h); directories.Add(full, h); return h;
    }

    // Exclusive open includes DELETE access, so path-based write/rename is never needed
    // by the rename primitive. Failure on in-use, nonregular or unauthorized files is terminal.
    internal Held? PinFile(string path, bool optional = false)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        var full = System.IO.Path.GetFullPath(path);
        var parent = PinDirectory(System.IO.Path.GetDirectoryName(full)!);
        var h = Open(full, false, optional);
        if (h is null) return null;
        if (h.Id.Volume != parent.Id.Volume)
        { h.Dispose(); throw new InvalidDataException("A file crossed volume."); }
        held.Add(h); return h;
    }

    private static Held? Open(string full, bool directory, bool optional, bool pinOnly = false)
    {
        var access = ReadControl | ReadAttributes | (directory ? 0u : GenericRead | (pinOnly ? 0u : DeleteAccess));
        var h = CreateFileW(full, access, directory ? ShareRead | ShareWrite : pinOnly ? ShareRead : 0u, IntPtr.Zero,
            OpenExisting, OpenReparsePoint | (directory ? BackupSemantics : 0u), IntPtr.Zero);
        if (h.IsInvalid)
        {
            int e = Marshal.GetLastWin32Error(); h.Dispose();
            if (optional && e == 2) return null; // exact missing file only; access denied is not absent
            throw new Win32Exception(e, "Protected native open failed.");
        }
        try
        {
            CheckPath(h, full);
            var id = GetIdentity(h, directory);
            if (!directory) CheckDefaultStreamOnly(h);
            return new(h, full, id, ReadOwnerDacl(h), directory);
        }
        catch { h.Dispose(); throw; }
    }

    internal void CheckRetained()
    {
        foreach (var x in held)
        {
            CheckPath(x.Handle, x.Path);
            if (GetIdentity(x.Handle, x.Directory) != x.Id || ReadOwnerDacl(x.Handle) != x.OwnerDacl)
                throw new InvalidDataException("Protected file ID, link count or owner/DACL changed.");
            if (!x.Directory) CheckDefaultStreamOnly(x.Handle);
        }
    }

    internal static string Hash(Held f)
    {
        if (f.Directory) throw new InvalidDataException("Expected regular file.");
        long size = RandomAccess.GetLength(f.Handle);
        if (size is < 1 or > 96 * 1024 * 1024) throw new InvalidDataException("Unexpected install member extent.");
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[65536]; long offset = 0;
        while (offset < size)
        {
            int count = RandomAccess.Read(f.Handle, buffer.AsSpan(0, (int)Math.Min(buffer.Length, size-offset)), offset);
            if (count == 0) throw new EndOfStreamException();
            hash.AppendData(buffer, 0, count); offset += count;
        }
        if (RandomAccess.GetLength(f.Handle) != size) throw new InvalidDataException("Held file size changed.");
        return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
    }

    // Native durable CREATE_NEW for synthetic fixture only; writes no real PG files.
    // In a future production transaction the caller must first commit its protected
    // journal; the existing CLI has no path invoking this method.
    internal Held CreateFixtureStaged(Held parent, string leaf, byte[] bytes, string expectedHash)
    {
        if (!held.Contains(parent) || !parent.Directory || !InstallCandidate.SafePart(leaf) ||
            bytes.Length is < 1 or > 96*1024*1024 || StrictJson.Sha256(bytes) != expectedHash)
            throw new InvalidDataException("Invalid staged bytes or relative leaf.");
        CheckRetained();
        string path = System.IO.Path.Combine(parent.Path, leaf);
        var h = CreateFileW(path, GenericRead | GenericWrite | ReadControl | ReadAttributes | DeleteAccess, 0,
            IntPtr.Zero, CreateNew, OpenReparsePoint | WriteThrough, IntPtr.Zero);
        if (h.IsInvalid)
        { int e=Marshal.GetLastWin32Error(); h.Dispose(); throw new Win32Exception(e,"CREATE_NEW failed."); }
        try
        {
            CheckPath(h,path); var id = GetIdentity(h,false);
            if (id.Volume != parent.Id.Volume) throw new InvalidDataException("Stage crossed volume.");
            RandomAccess.Write(h,bytes,0); RandomAccess.FlushToDisk(h);
            var pin = new Held(h,path,id,ReadOwnerDacl(h),false);
            CheckDefaultStreamOnly(h);
            if (Hash(pin) != expectedHash) throw new InvalidDataException("Durable staged bytes mismatch.");
            held.Add(pin); return pin;
        }
        catch { h.Dispose(); throw; }
    }

    // Native FileRenameInformation, simple leaf and NULL RootDirectory means
    // rename within the source handle's own directory, not the process CWD.
    // Keep the independently pinned parent and require the same parent exactly.
    // No replace flag; no absolute-path or fallback rename; fixture-only callers.
    internal void RenameHeld(Held file, Held parent, string newName)
    {
        if (file.Directory || !parent.Directory || file.Id.Volume != parent.Id.Volume ||
            !held.Contains(file) || !held.Contains(parent) || !InstallCandidate.SafePart(newName) ||
            !string.Equals(System.IO.Path.GetDirectoryName(file.Path), parent.Path, StringComparison.Ordinal))
            throw new InvalidDataException("Unsafe protected rename.");
        CheckRetained();
        var bytes = RenameBuffer(newName);
        // CreateFileW handles are synchronous (no FILE_FLAG_OVERLAPPED).
        int status = NtSetInformationFile(file.Handle, out _, bytes, (uint)bytes.Length, FileRenameInformation);
        if (status != 0)
            throw new Win32Exception(unchecked((int)RtlNtStatusToDosError(status)), "Handle-bound no-replace rename failed.");
        file.Renamed(System.IO.Path.Combine(parent.Path, newName));
        CheckRetained();
    }

    // A successful call leaves the old handle at backupName until a future journal/ledger commit.
    // Test rollback restores through the same retained file IDs. No production caller is enrolled.
    internal void SwapFixtureOnly(Held original, Held staged, Held parent, string backupName,
        string oldHash, string newHash, Action? afterOldRenameForFixture = null)
    {
        RequirePostgresStopped();
        if (original.Directory || staged.Directory || original.Id == staged.Id ||
            original.OwnerDacl != staged.OwnerDacl || original.Id.Volume != staged.Id.Volume ||
            !string.Equals(System.IO.Path.GetDirectoryName(original.Path), parent.Path, StringComparison.Ordinal) ||
            !string.Equals(System.IO.Path.GetDirectoryName(staged.Path), parent.Path, StringComparison.Ordinal) ||
            Hash(original) != oldHash || Hash(staged) != newHash)
            throw new InvalidDataException("Replacement does not preserve reviewed bytes/identity/owner/DACL.");
        var targetName = System.IO.Path.GetFileName(original.Path);
        var tempName = System.IO.Path.GetFileName(staged.Path);
        var targetPath = original.Path;
        var tempPath = staged.Path;
        var backupPath = System.IO.Path.Combine(parent.Path, backupName);
        if (new[] { targetName, tempName, backupName }.Distinct(StringComparer.OrdinalIgnoreCase).Count() != 3)
            throw new InvalidDataException("Rename names collide.");
        try
        {
            RenameHeld(original, parent, backupName);
            afterOldRenameForFixture?.Invoke();
            RenameHeld(staged, parent, targetName);
            if (Hash(staged) != newHash || Hash(original) != oldHash)
                throw new InvalidDataException("Replacement readback failed.");
        }
        catch
        {
            // Do not guess from timestamps or file names. Only the retained IDs may move.
            if (staged.Path == targetPath && Hash(staged) == newHash)
                RenameHeld(staged, parent, tempName);
            if (original.Path == backupPath && Hash(original) == oldHash)
                RenameHeld(original, parent, targetName);
            if (original.Path != targetPath || staged.Path != tempPath ||
                Hash(original) != oldHash || Hash(staged) != newHash)
                throw new InvalidDataException("Rollback not verified; retain originals for recovery.");
            throw;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RenameHeader
    {
        public uint Flags;
        public IntPtr Root;
        public uint NameLength;
        public ushort FirstNameChar;
    }

    internal static byte[] RenameBuffer(string leaf)
    {
        if (!InstallCandidate.SafePart(leaf))
            throw new InvalidDataException("Invalid relative rename leaf.");
        var name = Encoding.Unicode.GetBytes(leaf);
        int sizeOffset = Marshal.OffsetOf<RenameHeader>(nameof(RenameHeader.NameLength)).ToInt32();
        int nameOffset = Marshal.OffsetOf<RenameHeader>(nameof(RenameHeader.FirstNameChar)).ToInt32();
        // FILE_RENAME_INFORMATION: allocate sizeof(struct) plus name byte length.
        // ReplaceIfExists/Flags and RootDirectory are zero; name length excludes NUL.
        var result = new byte[checked(Marshal.SizeOf<RenameHeader>() + name.Length)];
        BitConverter.GetBytes((uint)name.Length).CopyTo(result, sizeOffset);
        name.CopyTo(result, nameOffset);
        return result;
    }

    private static Identity GetIdentity(SafeFileHandle h, bool directory)
    {
        if (!GetFileInformationByHandle(h, out var f)) throw new Win32Exception(Marshal.GetLastWin32Error());
        if ((f.Attributes & (DeviceAttribute | ReparseAttribute)) != 0 ||
            ((f.Attributes & DirectoryAttribute) != 0) != directory || (!directory && f.Links != 1))
            throw new InvalidDataException("Reparse, device, hardlink or type mismatch.");
        var id = ((ulong)f.IndexHigh << 32) | f.IndexLow;
        if (id == 0) throw new InvalidDataException("File ID unavailable.");
        return new(f.Volume, id, f.Links);
    }

    private static void CheckPath(SafeFileHandle h, string path)
    {
        char[] buf = new char[32768];
        uint n = GetFinalPathNameByHandleW(h, buf, (uint)buf.Length, 0);
        if (n == 0 || n >= buf.Length) throw new Win32Exception(Marshal.GetLastWin32Error());
        var actual = new string(buf, 0, (int)n);
        // Require exact canonical name, including case (8.3 alias cannot substitute).
        if (actual != @"\\?\" + path)
            throw new InvalidDataException("Held canonical Win32 path differs.");
    }

    private static void CheckDefaultStreamOnly(SafeFileHandle h)
    {
        var data = new byte[65536];
        if (!GetFileInformationByHandleEx(h, FileStreamInfo, data, (uint)data.Length))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not verify NTFS data stream.");
        uint next = BitConverter.ToUInt32(data, 0), length = BitConverter.ToUInt32(data, 4);
        if (next != 0 || length == 0 || length > data.Length - 24 || length % 2 != 0 ||
            Encoding.Unicode.GetString(data, 24, (int)length) != "::$DATA")
            throw new InvalidDataException("Non-default NTFS stream refused.");
    }

    private static string ReadOwnerDacl(SafeFileHandle h)
    {
        uint rc = GetSecurityInfo(h, 1, OwnerAndDacl, out var owner, out _, out var dacl, out _, out var descriptor);
        if (rc != 0) throw new Win32Exception((int)rc, "Owner/DACL handle read failed.");
        try
        {
            if (owner == IntPtr.Zero || dacl == IntPtr.Zero || descriptor == IntPtr.Zero)
                throw new InvalidDataException("Owner or DACL unavailable.");
            if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, 1, OwnerAndDacl, out var text, out _))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            try { return Marshal.PtrToStringUni(text) ?? throw new InvalidDataException("Invalid ACL snapshot."); }
            finally { LocalFree(text); }
        }
        finally { LocalFree(descriptor); }
    }

    // Restart Manager query only. Never shuts down or restarts a process.
    private static void RequireNoRegisteredUsers(string file)
    {
        var key = new char[33];
        uint rc = RmStartSession(out var session, 0, key);
        if (rc != 0) throw new Win32Exception((int)rc);
        try
        {
            rc = RmRegisterResources(session, 1, [file], 0, IntPtr.Zero, 0, IntPtr.Zero);
            if (rc != 0) throw new Win32Exception((int)rc);
            uint count = 0, reasons = 0;
            rc = RmGetList(session, out uint needed, ref count, IntPtr.Zero, ref reasons);
            if (rc != 0 || needed != 0 || count != 0)
                throw new InvalidDataException("Loaded or in-use native library, or unavailable Restart Manager result.");
        }
        finally { RmEndSession(session); }
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        for (int i = held.Count-1; i >= 0; i--) held[i].Dispose();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct HandleInfo
    {
        public uint Attributes, CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh,
            Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true, ExactSpelling=true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle h, out HandleInfo info);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true, ExactSpelling=true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, [Out] char[] path, uint count, uint flags);
    [DllImport("kernel32.dll", SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle h, int cls, [Out] byte[] data, uint len);
    [StructLayout(LayoutKind.Sequential)]
    private struct NativeUnicodeString { public ushort Length,MaximumLength; public IntPtr Buffer; }
    [StructLayout(LayoutKind.Sequential)]
    private struct NativeObjectAttributes
    {
        public uint Length; public IntPtr RootDirectory,ObjectName; public uint Attributes;
        public IntPtr SecurityDescriptor,SecurityQualityOfService;
    }
    [DllImport("ntdll.dll",ExactSpelling=true)]
    private static extern int NtCreateFile(out SafeFileHandle h,uint access,ref NativeObjectAttributes attributes,
        out IoStatusBlock ioStatus,IntPtr allocationSize,uint fileAttributes,uint share,uint disposition,
        uint options,IntPtr eaBuffer,uint eaLength);
    [DllImport("kernel32.dll",SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle h,int cls,ref int data,uint size);
    [StructLayout(LayoutKind.Sequential)]
    private struct IoStatusBlock { public IntPtr Status; public UIntPtr Information; }
    [DllImport("ntdll.dll", ExactSpelling=true)]
    private static extern int NtSetInformationFile(SafeFileHandle h, out IoStatusBlock ioStatus,
        [In] byte[] data, uint len, int cls);
    [DllImport("ntdll.dll", ExactSpelling=true)]
    private static extern uint RtlNtStatusToDosError(int status);
    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityInfo(SafeFileHandle h, int type, uint info, out IntPtr owner,
        out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true, ExactSpelling=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr descriptor, uint revision,
        uint info, out IntPtr text, out uint length);
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr p);
    [DllImport("rstrtmgr.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern uint RmStartSession(out uint session, uint flags, [Out] char[] key);
    [DllImport("rstrtmgr.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern uint RmRegisterResources(uint session, uint files,
        [MarshalAs(UnmanagedType.LPArray, ArraySubType=UnmanagedType.LPWStr)] string[] names,
        uint apps, IntPtr appInfo, uint services, IntPtr serviceNames);
    [DllImport("rstrtmgr.dll")]
    private static extern uint RmGetList(uint session, out uint needed, ref uint count, IntPtr list, ref uint reasons);
    [DllImport("rstrtmgr.dll")] private static extern uint RmEndSession(uint session);
}
#endif
