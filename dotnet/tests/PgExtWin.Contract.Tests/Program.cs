if (args is ["--original-msi", var original, var size, var digest])
{
    MsiAndArchitectureTests.VerifyPinnedUpstream(original, size, digest);
    return;
}

#if PGEXTWIN_INSTALL_PLAN
if (args is ["--native-apply-journal-fixture-child", var fixtureRoot, var fixtureToken, var fixtureSha, var point])
{
    WindowsApplyJournalFixture.Child(fixtureRoot, fixtureToken, fixtureSha, point);
    return;
}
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
var suite = "CLI";
try
{
    await CliV1ContractTests.RunAsync(Check);
    suite = "MSI";
    MsiAndArchitectureTests.Run(Check);
#if PGEXTWIN_INSTALL_PLAN
    suite = "INSTALL";
    await InstallCandidateTests.RunAsync(Check);
    suite = "PROTECTED";
    WindowsProtectedApplyCandidateTests.Run(Check);
    suite = "JOURNAL";
    WindowsApplyJournalFixture.Run(Check);
#endif
    Console.WriteLine($"PASS: {cases} CLI v1 contract checks.");
}
catch (Exception ex)
{
    // Result-only classification. Never emit exception messages, stack, paths, or fixture data.
    var kind = ex switch
    {
        InvalidDataException => "INVALID_DATA",
        UnauthorizedAccessException => "ACCESS",
        OperationCanceledException => "CANCELLED",
        TimeoutException => "TIMEOUT",
        IOException => "IO",
        System.ComponentModel.Win32Exception => "WIN32",
        System.Runtime.InteropServices.ExternalException => "EXTERNAL",
        PlatformNotSupportedException => "PLATFORM",
        InvalidOperationException => "INVALID_OPERATION",
        ArgumentException => "ARGUMENT",
        _ => "OTHER"
    };
    Console.Error.WriteLine($"PGEXTWIN_FIXTURE_FAILURE:{suite}:{kind}:{cases}");
    if (suite == "PROTECTED" && ex is System.ComponentModel.Win32Exception native)
    {
        // Compare exact fixed implementation labels only. Never emit the message.
        var operation = native.Message switch
        {
            "Handle-bound no-replace rename failed." => "SET_RENAME",
            "Protected native open failed." => "OPEN",
            "CREATE_NEW failed." => "CREATE",
            "Could not verify NTFS data stream." => "STREAM",
            "Owner/DACL handle read failed." => "ACL",
            _ => "UNCLASSIFIED"
        };
        Console.Error.WriteLine($"PGEXTWIN_FIXTURE_NATIVE:{operation}:{unchecked((uint)native.NativeErrorCode)}");
    }
    Environment.ExitCode = 1;
}
