using System.Diagnostics;
using System.Globalization;

static partial class Checks
{
    const string RootCrlUrl = "http://ssc.example.invalid/root.crl";

    // X509Chain has no CRL input. A new Linux process isolates both the on-disk
    // cache and the runtime's in-memory cache between lists for the same URL.
    static void CompareCachedCrl(string label, X509Certificate2 root, X509Certificate2 target, byte[] list,
        DateTimeOffset time, X509ChainStatusFlags expected, Action<string>? checkNative = null)
    {
        var home = Directory.CreateTempSubdirectory("ssc-crl-");
        try
        {
            var cache = home.CreateSubdirectory(".dotnet/corefx/cryptography/crls");
            // .NET 11 OpenSslCrlCache: OpenSSL subject hash of CN=SSC Root and UTF-16 URL hash.
            var urlHash = BitConverter.ToUInt32(SHA256.HashData(Encoding.Unicode.GetBytes(RootCrlUrl)));
            File.WriteAllText(Path.Combine(cache.FullName, $"41662d41.{urlHash:x8}.crl"),
                PemEncoding.WriteString("X509 CRL", list) + "\n");
            var path = Path.Combine(home.FullName, "root.cer");
            File.WriteAllBytes(path, root.RawData);
            var targetPath = Path.Combine(home.FullName, "target.cer");
            File.WriteAllBytes(targetPath, target.RawData);
            var start = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false };
            start.Environment["HOME"] = home.FullName;
            if (Path.GetFileName(start.FileName) == "dotnet") start.ArgumentList.Add(typeof(Checks).Assembly.Location);
            start.ArgumentList.Add("--cached-crl");
            start.ArgumentList.Add(path);
            start.ArgumentList.Add(targetPath);
            start.ArgumentList.Add(time.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture));
            start.ArgumentList.Add(((uint)expected).ToString(CultureInfo.InvariantCulture));
            using var child = Process.Start(start) ?? throw new InvalidOperationException("Cannot start offline reference");
            child.WaitForExit();
            if (child.ExitCode != 0) throw new InvalidDataException($"{label}: .NET cached CRL comparison failed");
            checkNative?.Invoke(home.FullName);
        }
        finally
        {
            home.Delete(recursive: true);
        }
    }

    public static int VerifyCachedCrl(string path, string targetPath, long time, X509ChainStatusFlags expected)
    {
        using var root = X509CertificateLoader.LoadCertificateFromFile(path);
        using var target = X509CertificateLoader.LoadCertificateFromFile(targetPath);
        using var chain = new X509Chain();
        var policy = chain.ChainPolicy;
        policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        policy.CustomTrustStore.Add(root);
        policy.VerificationTime = DateTimeOffset.FromUnixTimeSeconds(time).UtcDateTime;
        policy.DisableCertificateDownloads = true;
        policy.RevocationMode = X509RevocationMode.Offline;
        policy.RevocationFlag = target.RawDataMemory.Span.SequenceEqual(root.RawDataMemory.Span)
            ? X509RevocationFlag.EntireChain : X509RevocationFlag.EndCertificateOnly;
        var trusted = chain.Build(target);
        var actual = chain.ChainStatus.Aggregate(X509ChainStatusFlags.NoError, (s, item) => s | item.Status);
        if (trusted == (expected == 0) && actual == expected) return 0;
        Console.Error.WriteLine($"Cached CRL: .NET {trusted}/{actual}, expected {expected}");
        return 1;
    }
}
