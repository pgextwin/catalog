using PgExtWin.Releases;

namespace PgExtWin.Cli;

internal static partial class V1Program
{
    private static async Task<int> RunInstallAsync(InstallArguments request,CancellationToken token)
    {
        // Never scan, download, execute, change settings, or mutate any PostgreSQL
        // installation if the fixed production policy is absent. Online installs
        // fetch the signed grant and provenance automatically; offline installs
        // require the same proofs in a local --proof-dir.
        _=InstallTrust.Policy.FromTrustedAssembly();
        if(request.ProofDirectory is null && (request.Offline || request.Bundle is not null || request.Cache is not null))
            throw new V1Error(5,"install_proofs_required",
                "Offline install requires a local --proof-dir with the signed grant and any required artifact proof.");
        var target=InstallCandidate.ReadWindowsTarget(request.PgConfig);
        string? temporary=null;
        try
        {
            var local=request.Bundle??request.Cache;
            V1Catalog catalog;V1Item item;
            string? destination=null;
            if(local is not null)
            {
                var folder=RequireDirectoryPath(local);
                var saved=await VerifyAsync(folder,token); // Always offline and never fetches a replacement.
                catalog=saved.Catalog;item=InstallCandidate.Choose(request,target,saved.Items);
                destination=folder;
            }
            else
            {
                if(request.Offline) throw new V1Error(2,"invalid_argument","Offline requires a bundle or cache.");
                catalog=await V1Feed.FetchAsync(token);
                item=InstallCandidate.Choose(request,target,catalog.Items);
            }
            var entry=await InstallTrust.SelectAsync(request.ProofDirectory,catalog,item,request.Origin,DateTimeOffset.UtcNow,token);
            item=entry.Asset;
            if(item.Bytes>InstallCandidate.MaxAsset)
                throw new V1Error(5,"install_asset_too_large","Asset exceeds the first install manifest profile.");
            if(destination is null)
            {
                temporary=Directory.CreateTempSubdirectory("pgextwin-install-plan-").FullName;
                AtomicStageGuard.InitializeStageDirectory(temporary);
                destination=Path.Combine(temporary,"original");
                var get=new V1Args("download",request.Name,Major:target.Major,Arch:target.Architecture);
                var (_, buildId) = V1Feed.ConfiguredIds();
                using var downloader = new PinnedBrowserDownloader(centralRepositoryId: buildId);
                await StageAsync(get,catalog,[item],destination,downloader,token);
            }
            var assetPath=Path.Combine(destination,item.Slot,item.Architecture,item.Name,item.AssetName);
            var bytes=await InstallCandidate.ReadFileBounded(assetPath,checked((int)item.Bytes),token);
            var grant=await InstallTrust.VerifyAssetAsync(request.ProofDirectory,entry,bytes,token);
            var verified=VerifiedWindowsApplyInput.Prepare(target,item,grant,bytes);
            var plan=verified.Files;
            if(request.Apply)
            {
                if(!OperatingSystem.IsWindows())
                    throw new V1Error(6,"unsupported_install_target","Protected --apply requires Windows NTFS.");
                var appliedCount=WindowsProtectedApplyCandidate.Execute(verified,request.Replace);
                if(request.Json)
                    Print(InstallPlanResult.EncodeApply(target.Major, target.Architecture, item.Name, item.Version,
                        item.PackagingRevision, item.Sha256, catalog.Sha256, appliedCount,
                        plan.Select(f => new KeyValuePair<string, string>(f.RelativePath, f.Sha256)), item.Origin, entry.ProvenanceKind), false);
                else Console.WriteLine($"Applied: {item.Name} {item.Version} (revision {item.PackagingRevision}, {item.Origin}), PG{target.Major}/{target.Architecture}, {appliedCount} file(s) updated ({plan.Length} total).");
                return 0;
            }
            if(request.Json)
                Print(InstallPlanResult.Encode(target.Major, target.Architecture, item.Name, item.Version,
                    item.PackagingRevision, item.Sha256, catalog.Sha256,
                    plan.Select(f => new KeyValuePair<string, string>(f.RelativePath, f.Sha256)), item.Origin, entry.ProvenanceKind), false);
            else Console.WriteLine($"Verified plan only: {item.Name} {item.Version} (revision {item.PackagingRevision}, {item.Origin}), PG{target.Major}/{target.Architecture}, {plan.Length} file(s). No PostgreSQL file changed.");
            return 0;
        }
        finally
        {
            if(temporary is not null)
            {
                AtomicStageGuard.RestoreWritablePermissions(temporary,writableFiles:true);
                Directory.Delete(temporary,recursive:true);
            }
        }
    }
}

// The existing signed-plan path hands one typed, verified input to a future protected
// Windows backend. No scratch writer is linked into the executable, and --apply
// remains unavailable until the already-defined NTFS adapter/Windows acceptance.
internal sealed class VerifiedWindowsApplyInput
{
    internal TargetIdentity Target { get; }
    internal InstallGrant Grant { get; }
    internal InstallFile[] Files { get; }
    private VerifiedWindowsApplyInput(TargetIdentity target, InstallGrant grant, InstallFile[] files)
        => (Target, Grant, Files) = (target, grant, files);

    // Called only after InstallTrust.VerifyAssetAsync in the CLI. This method writes nothing.
    internal static VerifiedWindowsApplyInput Prepare(TargetIdentity target, V1Item item, InstallGrant grant, byte[] original)
    {
        if (item.PgMajor != target.Major || item.Architecture != target.Architecture)
            throw new InvalidDataException("Verified install plan does not match the identified PostgreSQL target.");
        return new(target, grant, InstallCandidate.BuildPlan(original, item, grant));
    }
}
