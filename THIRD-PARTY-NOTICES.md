# Third-party notices

The top-level PostgreSQL License applies to first-party pgextwin Catalog
software and documentation. It does not relicense any third-party work or
confer rights to separately distributed PostgreSQL extensions. Original
providers' terms and notices remain with the particular provider and release.

| Dependency | Version | License / notices | Packaging scope |
|---|---:|---|---|
| Sigstore for .NET and Tuf | 1.1.1 | [upstream MIT license](third_party/sigstore-dotnet/LICENSE.txt), [Sigstore notices](third_party/sigstore-dotnet/SIGSTORE-NOTICES.md), [Tuf notices](third_party/sigstore-dotnet/TUF-NOTICES.md) | Runtime dependencies of the verifier |
| BouncyCastle.Cryptography | 2.7.0 | [upstream MIT license](third_party/bouncycastle/LICENSE.md) | Transitive verifier dependency |
| .NET runtime | 11.0.0 | [upstream MIT license](third_party/dotnet-runtime/LICENSE.TXT), [runtime notices](third_party/dotnet-runtime/THIRD-PARTY-NOTICES.TXT) | Runtime material for a self-contained CLI; verify the final binary's runtime component set |
| Microsoft.NET.ILLink.Tasks | 11.0.0 | Microsoft MIT; [upstream notices](third_party/dotnet-illink/THIRD-PARTY-NOTICES.TXT) | Build tool; do not ship its binaries as CLI runtime dependencies |

Package authors and original copyright lines are preserved in the notice
files; there is no transfer or reattribution. The runtime notices are from
the official .NET release tag, not from a locally installed product whose
file set might differ. Before distributing a signed CLI executable, compare
the Release build's actual SDK, runtime pack, transitive dependencies and
SPDX with this inventory, and retain the actual notices required by those
bytes. If package versions or build output change, update the notices and
verify them again. This list is not a claim that a binary has been published.
