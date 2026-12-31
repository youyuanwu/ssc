static partial class Checks
{
    public static void Chains(string executable)
    {
        var start = new DateTimeOffset(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var from = start.AddYears(-1);
        var until = start.AddYears(1);
        static CertificateRequest Request(string name, RSA key, int? pathLength, X509KeyUsageFlags? usage = null)
        {
            var request = new CertificateRequest("CN=SSC " + name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(pathLength.HasValue,
                pathLength.HasValue, pathLength ?? 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(usage ?? (pathLength.HasValue
                ? X509KeyUsageFlags.KeyCertSign : X509KeyUsageFlags.DigitalSignature), true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            return request;
        }
        using var rootKey = RSA.Create(2048);
        using var root = Request("Root", rootKey, 2).CreateSelfSigned(from, until);
        using var limited = Request("Root", rootKey, 0).CreateSelfSigned(from, until);
        using var issuerKey = RSA.Create(2048);
        using var issuer = Request("Issuer", issuerKey, 1).Create(root, from, until, new byte[] { 1 });
        using var signer = issuer.CopyWithPrivateKey(issuerKey);
        using var leafKey = RSA.Create(2048);
        using var leaf = Request("Leaf", leafKey, null).Create(signer, start, start.AddDays(1), new byte[] { 2 });
        var corrupt = leaf.RawData;
        corrupt[^1] ^= 1;
        using var invalid = X509CertificateLoader.LoadCertificate(corrupt);
        using var lowerKey = RSA.Create(2048);
        using var lower = Request("Lower", lowerKey, 0).Create(signer, from, until, new byte[] { 3 });
        using var lowerSigner = lower.CopyWithPrivateKey(lowerKey);
        using var deepLeaf = Request("Deep", leafKey, null).Create(lowerSigner, start, start.AddDays(1), new byte[] { 4 });
        using var wrongUsage = Request("Issuer", issuerKey, 1, X509KeyUsageFlags.DigitalSignature)
            .Create(root, from, until, new byte[] { 5 });
        using var previousKey = RSA.Create(2048);
        using var previous = Request("Issuer", previousKey, 1).Create(root, from, until, new byte[] { 6 });
        var keyed = Request("Keyed", leafKey, null);
        keyed.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false));
        using var keyedLeaf = keyed.Create(signer, start, start.AddDays(1), new byte[] { 7 });

        Probe.Run(executable, "chains", [], probe =>
        {
            using var chain = new X509Chain();
            var policy = chain.ChainPolicy;
            policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            policy.RevocationMode = X509RevocationMode.NoCheck;
            policy.DisableCertificateDownloads = true;
            policy.VerificationTime = start.AddHours(12).UtcDateTime;
            void SendStore(string field, X509Certificate2Collection store)
            {
                foreach (var cert in store) probe.Send(field, cert.RawData);
                probe.Send(field, "");
            }
            void Compare(string label, X509Certificate2 target, X509ChainStatusFlags expected,
                (X509ChainStatusFlags Status, int Depth, X509Certificate2? Issuer)? openssl = null)
            {
                bool trusted = chain.Build(target);
                var status = chain.ChainStatus.Aggregate(X509ChainStatusFlags.NoError, (s, x) => s | x.Status);
                var timestamp = new DateTimeOffset(policy.VerificationTime).ToUnixTimeSeconds();
                probe.Send("verification-time", timestamp.ToString(System.Globalization.CultureInfo.InvariantCulture));
                SendStore("root", policy.CustomTrustStore);
                SendStore("extra", policy.ExtraStore);
                probe.Send("leaf", target.RawData);
                var actualTrusted = probe.Read("trusted");
                var actual = (X509ChainStatusFlags)uint.Parse(probe.Read("status"));
                int count = int.Parse(probe.Read("count"));
                var managedExpected = OperatingSystem.IsWindows() ? expected : openssl?.Status ?? expected;
                var nativeExpected = probe.Provider == "openssl" ? openssl?.Status ?? expected : expected;
                if (trusted != (managedExpected == 0) || status != managedExpected ||
                    actualTrusted != (nativeExpected == 0 ? "1" : "0") || actual != nativeExpected ||
                    count != chain.ChainElements.Count)
                    throw new InvalidDataException($"{label}: .NET {trusted}/{status}/{chain.ChainElements.Count}, " +
                        $"SSC {actualTrusted}/{actual}/{count}");
                for (int i = 0; i < count; ++i)
                {
                    var element = chain.ChainElements[i];
                    var der = probe.ReadBytes("certificate");
                    var flags = (X509ChainStatusFlags)uint.Parse(probe.Read("element-status"));
                    var expectedCert = element.Certificate;
                    var expectedFlags = element.ChainElementStatus.Aggregate(X509ChainStatusFlags.NoError, (s, x) => s | x.Status);
                    if (probe.Provider == "openssl")
                    {
                        // Crypt32 reports PartialChain only on the path; OpenSSL identifies the last element.
                        if (expected == X509ChainStatusFlags.PartialChain && i == count - 1) expectedFlags = expected;
                        if (openssl is { } alternate)
                        {
                            if (i == 1 && alternate.Issuer != null) expectedCert = alternate.Issuer;
                            expectedFlags = i == alternate.Depth ? alternate.Status : X509ChainStatusFlags.NoError;
                        }
                    }
                    if (!der.SequenceEqual(expectedCert.RawData) || expectedFlags != flags)
                        throw new InvalidDataException($"{label} depth {i}: expected {expectedFlags}, SSC {flags}");
                }
            }
            policy.CustomTrustStore.Add(root);
            Compare("missing issuer", leaf, X509ChainStatusFlags.PartialChain);
            policy.ExtraStore.Add(issuer);
            Compare("trusted", leaf, X509ChainStatusFlags.NoError);
            Compare("signature", invalid, X509ChainStatusFlags.NotSignatureValid);
            policy.VerificationTime = start.AddSeconds(-1).UtcDateTime;
            Compare("early", leaf, X509ChainStatusFlags.NotTimeValid);
            policy.VerificationTime = start.AddDays(1).AddSeconds(1).UtcDateTime;
            Compare("expired", leaf, X509ChainStatusFlags.NotTimeValid);
            policy.VerificationTime = start.AddHours(12).UtcDateTime;
            policy.CustomTrustStore.Add(lower);
            Compare("interleaved issuer stores", deepLeaf, X509ChainStatusFlags.NoError);
            policy.ExtraStore.Add(lower);
            Compare("duplicate lower issuer", deepLeaf, X509ChainStatusFlags.NoError);
            policy.CustomTrustStore.Remove(lower);
            policy.ExtraStore.Clear();
            policy.ExtraStore.Add(previous);
            policy.ExtraStore.Add(issuer);
            Compare("rotation with authority key identifier", keyedLeaf, X509ChainStatusFlags.NoError);
            Compare("rotation without AKI, previous issuer first", leaf, X509ChainStatusFlags.NoError,
                (X509ChainStatusFlags.NotSignatureValid, 0, previous));
            policy.ExtraStore.Clear();
            policy.ExtraStore.Add(issuer);
            policy.ExtraStore.Add(previous);
            Compare("rotation without AKI, current issuer first", leaf, X509ChainStatusFlags.NoError);
            policy.ExtraStore.Clear();
            policy.ExtraStore.Add(wrongUsage);
            Compare("missing keyCertSign", leaf, X509ChainStatusFlags.NotValidForUsage,
                (X509ChainStatusFlags.InvalidBasicConstraints, 1, null));
            policy.ExtraStore.Clear();
            policy.ExtraStore.Add(issuer);
            policy.CustomTrustStore.Clear();
            policy.CustomTrustStore.Add(limited);
            Compare("path length", leaf, X509ChainStatusFlags.InvalidBasicConstraints);
            policy.CustomTrustStore.Clear();
            policy.CustomTrustStore.Add(issuer);
            Compare("intermediate is not a root", leaf, X509ChainStatusFlags.PartialChain);
            policy.CustomTrustStore.Clear();
            policy.ExtraStore.Add(root);
            Compare("untrusted", leaf, X509ChainStatusFlags.UntrustedRoot);
            probe.Send("verification-time", "");
        });
    }
}
