using PgExtWin.Releases;

namespace PgExtWin.Cli;

internal static partial class V1Program
{
    private static async Task<int> RunInstallAsync(InstallArguments request,CancellationToken token)
    {
        // Never scan, download, execute, change settings, or mutate any PostgreSQL
        // installation if the fixed production policy and proof handoff are absent.
        if(request.Apply)
            throw new V1Error(5,"install_apply_not_available",
                "This candidate cannot modify a PostgreSQL prefix. The protected NTFS adapter and real Windows acceptance are not yet enrolled.");
        _=InstallTrust.Policy.FromTrustedAssembly();
        if(request.ProofDirectory is null)
            throw new V1Error(5,"install_proofs_required",
                "The exact artifact provenance and install authorization must be in a separate local --proof-dir.");
        var target=InstallCandidate.ReadWindowsTarget(request.PgConfig);
        string? temporary=null;
        try
        {
            var local=request.Bundle??request.Cache;
            V1Catalog catalog;V1Item item;
            string assetPath;
            if(local is not null)
            {
                var folder=RequireDirectoryPath(local);
                var saved=await VerifyAsync(folder,token); // Always offline and never fetches a replacement.
                catalog=saved.Catalog;item=InstallCandidate.Choose(request,target,saved.Items);
                assetPath=Path.Combine(folder,item.Slot,item.Architecture,item.Name,item.AssetName);
            }
            else
            {
                if(request.Offline) throw new V1Error(2,"invalid_argument","Offline requires a bundle or cache.");
                catalog=await V1Feed.FetchAsync(token);
                item=InstallCandidate.Choose(request,target,catalog.Items);
                temporary=Directory.CreateTempSubdirectory("pgextwin-install-plan-").FullName;
                AtomicStageGuard.InitializeStageDirectory(temporary);
                var destination=Path.Combine(temporary,"original");
                var get=new V1Args("download",request.Name,Major:target.Major,Arch:target.Architecture);
                await StageAsync(get,catalog,[item],destination,token);
                assetPath=Path.Combine(destination,item.Slot,item.Architecture,item.Name,item.AssetName);
            }
            if(item.Bytes>InstallCandidate.MaxAsset)
                throw new V1Error(5,"install_asset_too_large","Asset exceeds the first install manifest profile.");
            var bytes=await InstallCandidate.ReadFileBounded(assetPath,checked((int)item.Bytes),token);
            var grant=await InstallTrust.VerifyAsync(request.ProofDirectory,catalog,item,bytes,DateTimeOffset.UtcNow,token);
            var plan=InstallCandidate.BuildPlan(bytes,item,grant);
            if(request.Json)
                Print(InstallPlanResult.Encode(target.Major, target.Architecture, item.Name, item.Version,
                    item.PackagingRevision, item.Sha256, catalog.Sha256,
                    plan.Select(f => new KeyValuePair<string, string>(f.RelativePath, f.Sha256))), false);
            else Console.WriteLine($"Verified plan only: {item.Name} {item.Version} (revision {item.PackagingRevision}), PG{target.Major}/{target.Architecture}, {plan.Length} file(s). No PostgreSQL file changed.");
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
