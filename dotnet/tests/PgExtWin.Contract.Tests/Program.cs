if (args is ["--original-msi", var original, var size, var digest])
{
    MsiAndArchitectureTests.VerifyPinnedUpstream(original, size, digest);
    return;
}

#if PGEXTWIN_INSTALL_PLAN
if (args is ["--interrupt-install-fixture", var root])
{
    InstallCandidateTests.InterruptChild(root);
    return;
}

#endif

var cases = 0;
void Check(bool ok, string name)
{
    if (!ok) throw new InvalidDataException(name);
    cases++;
}
await CliV1ContractTests.RunAsync(Check);
MsiAndArchitectureTests.Run(Check);
#if PGEXTWIN_INSTALL_PLAN
await InstallCandidateTests.RunAsync(Check);
#endif
Console.WriteLine($"PASS: {cases} CLI v1 contract checks.");
