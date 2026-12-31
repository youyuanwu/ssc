static partial class Checks
{
    public static void Stores(string executable)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows stores require Windows.");
        Probe.Run(executable, "windows-stores", [], probe =>
        {
            foreach (var location in new[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine })
            foreach (var name in new[] { StoreName.Root, StoreName.CertificateAuthority })
            {
                using var store = new X509Store(name, location);
                store.Open(OpenFlags.OpenExistingOnly | OpenFlags.ReadOnly);
                var snapshot = store.Certificates;
                try
                {
                    var all = Ids(snapshot);
                    var digest = Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(all)));
                    int hits = snapshot.Count == 0 ? 0 : snapshot.FindByThumbprint(HashAlgorithmName.SHA256, all[..64]).Count;
                    if (probe.Read($"{location}.{name}") != $"{snapshot.Count}:{digest}:{hits}")
                        throw new InvalidDataException($"{location}.{name}: enumeration or thumbprint search differed");
                    Console.WriteLine($"{location}.{name}: {snapshot.Count} certificates and thumbprint search matched");
                    if (location == StoreLocation.CurrentUser)
                    {
                        using var chain = new X509Chain();
                        chain.ChainPolicy.DisableCertificateDownloads = true;
                        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                        foreach (var cert in snapshot)
                        {
                            using var target = X509CertificateLoader.LoadCertificate(cert.RawData);
                            bool trusted = chain.Build(target);
                            var flags = chain.ChainStatus.Aggregate(X509ChainStatusFlags.NoError, (s, x) => s | x.Status);
                            probe.Send("system-certificate", target.RawData);
                            var actualTrusted = probe.Read("system-trusted");
                            var actualFlags = (X509ChainStatusFlags)uint.Parse(probe.Read("system-status"));
                            if (actualTrusted != (trusted ? "1" : "0") || actualFlags != flags)
                                throw new InvalidDataException($"{name}: .NET {trusted}/{flags}, SSC {actualTrusted}/{actualFlags}");
                        }
                        probe.Send("system-certificate", "");
                        Console.WriteLine($"{location}.{name}: system trust and chain flags matched");
                    }
                }
                finally
                {
                    foreach (var cert in snapshot) cert.Dispose();
                }
            }
        });
    }
}
