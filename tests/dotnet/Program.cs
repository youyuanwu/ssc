global using System.Formats.Asn1;
global using System.Security.Cryptography;
global using System.Security.Cryptography.Pkcs;
global using System.Security.Cryptography.X509Certificates;
global using System.Text;
using System.Runtime.InteropServices;

static int Usage()
{
    Console.Error.WriteLine("Usage: Check <ssc_dotnet_probe> <public-certificate> [...] | " +
        "--suite certificates <public-certificate> [...] | --suite chains|hostnames|crls|discovery|revocation|tls|enveloped|signatures|signed|pkcs12 | " +
        "--windows-stores | --windows-keys | --windows-identities | --windows-tls");
    return 2;
}

if (OperatingSystem.IsLinux() && args is ["--cached-crl", var path, var target, var time, var flags])
    return Checks.VerifyCachedCrl(path, target, long.Parse(time), (X509ChainStatusFlags)uint.Parse(flags));
if (args.Length < 2) return Usage();
var executable = args[0];
Console.WriteLine($"{RuntimeInformation.FrameworkDescription} on {RuntimeInformation.OSDescription}");
if (args[1] is "--windows-stores" or "--windows-keys" or "--windows-identities" or "--windows-tls")
{
    if (args.Length != 2) return Usage();
    if (args[1] == "--windows-keys") Checks.WindowsKeys(executable);
    else if (args[1] == "--windows-tls") Checks.WindowsTls(executable);
    else if (args[1] == "--windows-identities") Checks.WindowsIdentities(executable);
    else Checks.Stores(executable);
    return 0;
}

if (args[1] == "--suite")
{
    if (args.Length < 3) return Usage();
    if (args[2] == "certificates" && args.Length > 3) return Checks.Certificates(executable, args[3..]);
    if (args.Length != 3) return Usage();
    if (args[2] == "enveloped") Checks.Enveloped(executable);
    else if (args[2] == "chains") Checks.Chains(executable);
    else if (args[2] == "hostnames") Checks.Hostnames(executable);
    else if (args[2] == "crls") Checks.Crls(executable);
    else if (args[2] == "discovery") Checks.Discovery(executable);
    else if (args[2] == "revocation") Checks.Revocation(executable);
    else if (args[2] == "tls") Checks.Tls(executable);
    else if (Checks.IdentitySuites.ContainsKey(args[2])) Checks.RunIdentities(executable, args[2]);
    else return Usage();
    return 0;
}

if (args[1].StartsWith("--", StringComparison.Ordinal)) return Usage();
Checks.Chains(executable);
Checks.Hostnames(executable);
Checks.Crls(executable);
Checks.Discovery(executable);
Checks.Revocation(executable);
Checks.Tls(executable);
Checks.Enveloped(executable);
Checks.RunIdentities(executable);
return Checks.Certificates(executable, args[1..]);
