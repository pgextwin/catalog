using System.Globalization;
using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;
using PgExtWin.Core;
using Sigstore;

namespace PgExtWin.Cli;

// Either signature may narrow trust but neither bundle can introduce a trust root,
// provider/runner, workflow, software identity, or a new app installation policy.
internal static class InstallTrust
{
    private const string Purpose = "pgextwin.install-authorization/v1";
    private const string Approval = "INSTALL-AUTHORIZATION.json";
    private const string ApprovalProof = "INSTALL-AUTHORIZATION.sigstore.json";
    private const string ArtifactProof = "ARTIFACT-PROVENANCE.sigstore.json";
    private const string Issuer = "https://token.actions.githubusercontent.com";
    private const string Slsa = "https://slsa.dev/provenance/v1";
    private static readonly Regex GitCommit = new(@"\A[0-9a-f]{40}\z");
    private static readonly Regex Workflow = new(@"\A[A-Za-z0-9][A-Za-z0-9._-]{0,79}\.ya?ml\z");

    internal sealed record Policy(string CatalogApprovalWorkflow,string BuildWorkflow,long SequenceFloor)
    {
        public static Policy FromTrustedAssembly()
        {
            var m = Assembly.GetExecutingAssembly().GetCustomAttributes<AssemblyMetadataAttribute>()
                .Where(x=>x.Key is "InstallApprovalWorkflow" or "InstallBuildWorkflow" or "InstallSequenceFloor")
                .ToDictionary(x=>x.Key,x=>x.Value);
            var catalog=m.GetValueOrDefault("InstallApprovalWorkflow");
            var build=m.GetValueOrDefault("InstallBuildWorkflow");
            if(catalog is null || build is null || !Workflow.IsMatch(catalog) || !Workflow.IsMatch(build) ||
                !long.TryParse(m.GetValueOrDefault("InstallSequenceFloor"),NumberStyles.None,
                    CultureInfo.InvariantCulture,out var min) || min<1)
                throw new V1Error(5,"install_trust_not_configured",
                    "No independently pinned install approval/build policy is enrolled. Bundle files cannot grant trust.");
            return new(catalog,build,min);
        }
    }

    public static async Task<InstallGrant> VerifyAsync(string proofDirectory, V1Catalog catalog,
        V1Item asset,byte[] assetBytes,DateTimeOffset trustedNow,CancellationToken token)
    {
        if(!Path.IsPathFullyQualified(proofDirectory)) throw new InvalidDataException("Absolute local proof directory required.");
        var policy=Policy.FromTrustedAssembly();
        var ids=V1Feed.ConfiguredIds();
        if(asset.RepositoryId!=ids.Build || asset.Repository!="pgextwin/build" || asset.Origin!="central" ||
            asset.AssetKind!="zip" || asset.PgMajor is null)
            throw new InvalidDataException("Install proof source is outside the independently enrolled build repository.");
        var limit=V1Feed.MaxEnvelope;
        var grantBytes=await InstallCandidate.ReadFileBounded(Path.Combine(proofDirectory,Approval),limit,token);
        var grantProof=await InstallCandidate.ReadFileBounded(Path.Combine(proofDirectory,ApprovalProof),limit,token);
        var assetProof=await InstallCandidate.ReadFileBounded(Path.Combine(proofDirectory,ArtifactProof),limit,token);
        var verifier=V1Feed.CreateOfflineVerifier(); // local independently embedded root; never network fallback
        var proof=await VerifySubject(verifier,Approval,grantBytes,grantProof,"pgextwin/catalog",ids.Catalog,
            policy.CatalogApprovalWorkflow,"refs/heads/main",token);
        using var d=StrictJson.Parse(grantBytes);
        var grant=ParseManifest(d.RootElement,catalog,asset,policy.SequenceFloor,trustedNow,
            out var commit,out var buildCommit);
        if(proof!=commit) throw new InvalidDataException("Signed grant source commit mismatch.");
        var old=await VerifySubject(verifier,asset.AssetName,assetBytes,assetProof,"pgextwin/build",ids.Build,
            policy.BuildWorkflow,"refs/tags/"+asset.ReleaseTag,token);
        if(old!=buildCommit) throw new InvalidDataException("Exact asset provenance source commit mismatch.");
        return grant;
    }

    internal static InstallGrant ParseManifest(JsonElement x,V1Catalog catalog,V1Item asset,long minimum,
        DateTimeOffset now,out string catalogSourceCommit,out string assetSourceCommit)
    {
        V1Feed.CheckFields(x,"schemaVersion","catalogDigest","catalogCommit","buildCommit","assetName","assetSha256",
            "providerId","repositoryId","releaseId","assetId","name","version","packagingRevision","pgMajor",
            "architecture","sequence","notBefore","notAfter","files");
        string S(string n,int max=160)=>V1Feed.ReadString(x,n,max);
        long N(string n)=>V1Feed.ReadLong(x,n);
        DateTimeOffset T(string n)
        {
            var s=S(n,20);
            if(!DateTimeOffset.TryParseExact(s,"yyyy-MM-dd'T'HH:mm:ss'Z'",CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal|DateTimeStyles.AdjustToUniversal,out var d))
                throw new InvalidDataException("Invalid UTC activation time.");
            return d;
        }
        catalogSourceCommit=S("catalogCommit",40);assetSourceCommit=S("buildCommit",40);
        var sequence=N("sequence");
        var from=T("notBefore");var until=T("notAfter");
        if(S("schemaVersion")!=Purpose || S("catalogDigest")!=catalog.Sha256 ||
            catalogSourceCommit!=catalog.Commit || !GitCommit.IsMatch(assetSourceCommit) ||
            S("providerId")!=asset.ProviderId || N("repositoryId")!=asset.RepositoryId ||
            N("releaseId")!=asset.ReleaseId || N("assetId")!=asset.AssetId ||
            S("assetName")!=asset.AssetName || S("assetSha256")!=asset.Sha256 ||
            S("name")!=asset.Name || S("version")!=asset.Version || N("packagingRevision")!=asset.PackagingRevision ||
            N("pgMajor")!=asset.PgMajor || S("architecture")!=asset.Architecture ||
            sequence<minimum || minimum<1 || from>now || until<=now || until-from>TimeSpan.FromDays(30))
            throw new InvalidDataException("Install grant does not bind exact package and active revision, or is stale.");
        var files=x.GetProperty("files");
        if(files.ValueKind!=JsonValueKind.Array || files.GetArrayLength() is <1 or >768)
            throw new InvalidDataException("Invalid signed installation manifest size.");
        var map=new Dictionary<string,string>(StringComparer.Ordinal);
        var names=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach(var f in files.EnumerateArray())
        {
            V1Feed.CheckFields(f,"path","sha256");
            var p=V1Feed.ReadString(f,"path",220);var h=V1Feed.ReadString(f,"sha256",64);
            if(!InstallCandidate.InstallPath(p) || !V1Feed.Hex64.IsMatch(h) || !names.Add(p))
                throw new InvalidDataException("Invalid/duplicate signed installation member.");
            map.Add(p,h);
        }
        return new(asset.Name,asset.Version,asset.PackagingRevision,asset.Sha256,sequence,map);
    }

    private static async Task<string> VerifySubject(SigstoreVerifier verifier,string name,byte[] subject,byte[] bytes,
        string repo,long repoId,string workflow,string reference,CancellationToken token)
    {
        var san="https://github.com/"+repo+"/.github/workflows/"+workflow+"@"+reference;
        try
        {
            // The existing library checks Sigstore bundle signature, transparency log and root.
            // No verifier that consults an input bundle for the trust root is constructed here.
            using var proofJson=StrictJson.Parse(bytes);
            var result=await verifier.VerifyAsync(subject,SigstoreBundle.Deserialize(proofJson.RootElement.GetRawText()),
                new VerificationPolicy
                {
                    RequireTransparencyLog=true,
                    CertificateIdentity=new CertificateIdentity
                    {
                        SubjectAlternativeName=san,
                        Issuer=Issuer,
                        Extensions=new CertificateExtensionPolicy
                        {
                            SourceRepositoryUri="https://github.com/"+repo,
                            SourceRepositoryRef=reference,
                            SourceRepositoryIdentifier=repoId.ToString(CultureInfo.InvariantCulture),
                            RunnerEnvironment="github-hosted"
                        }
                    }
                },token);
            var raw=result.SignerIdentity?.Extensions?.SourceRepositoryDigest;
            var digest=raw is not null && raw.StartsWith("sha1:",StringComparison.Ordinal)?raw[5..]:raw;
            var subjects=result.Statement?.Subject?.ToArray();
            if(digest is null || !GitCommit.IsMatch(digest) ||
                result.SignerIdentity?.SubjectAlternativeName!=san || result.VerifiedTimestamps.Count==0 ||
                result.Statement?.PredicateType!=Slsa || subjects is not {Length:1} || subjects[0].Name!=name ||
                !subjects[0].Digest.TryGetValue("sha256",out var sha) || sha!=StrictJson.Sha256(subject))
                throw new InvalidDataException("Attestation does not bind the exact trusted subject.");
            return digest;
        }
        catch(Exception e) when(e is VerificationException or FormatException or JsonException or ArgumentException)
        {
            throw new InvalidDataException("The local Sigstore proof cannot verify against the pinned identity.",e);
        }
    }

}
