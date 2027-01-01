using System.Net.Security;

static partial class Checks
{
    public static void Tls(string executable)
    {
        var from = Identity.Start;
        var until = from.AddYears(10);
        static CertificateRequest Request(string name, ECDsa key, bool ca)
        {
            var request = new CertificateRequest("CN=SSC TLS " + name, key, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(ca, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(ca ? X509KeyUsageFlags.KeyCertSign :
                X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            return request;
        }
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = Request("Root", rootKey, true).CreateSelfSigned(from, until);
        using var upperKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var upper = Request("Upper", upperKey, true).Create(root, from, until, [1]);
        using var upperSigner = upper.CopyWithPrivateKey(upperKey);
        using var lowerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var lower = Request("Lower", lowerKey, true).Create(upperSigner, from, until, [2]);
        using var lowerSigner = lower.CopyWithPrivateKey(lowerKey);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = Request("Leaf", key, false);
        using var leaf = request.Create(lowerSigner, from, until, [3]);
        using var expired = request.Create(lowerSigner, from, from.AddDays(1), [4]);
        using var direct = request.Create(root, from, until, [5]);
        using var self = request.CreateSelfSigned(from, until);
        using var unrelated = Request("Unrelated", upperKey, true).CreateSelfSigned(from, until);

        Probe.Run(executable, "tls", [], probe =>
        {
            void Check(string label, X509Certificate2 target, X509Certificate2[] roots, X509Certificate2[] extra)
            {
                using var publicOnly = X509CertificateLoader.LoadCertificate(target.RawData);
                using var identity = publicOnly.CopyWithPrivateKey(key);
                var candidates = new X509Certificate2Collection(extra);
                var trust = new X509Certificate2Collection(roots);
                byte[][] expected;
                if (OperatingSystem.IsWindows() && !ReferenceEquals(target, self))
                {
                    // Windows SslStreamCertificateContext.Create can install missing intermediates
                    // in a real CA store. Reproduce its read-only chain selection instead.
                    using var chain = new X509Chain();
                    var policy = chain.ChainPolicy;
                    policy.DisableCertificateDownloads = true;
                    policy.RevocationMode = X509RevocationMode.NoCheck;
                    policy.VerificationFlags = X509VerificationFlags.AllFlags;
                    policy.ExtraStore.AddRange(candidates);
                    if (roots.Length != 0)
                    {
                        policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                        policy.CustomTrustStore.AddRange(trust);
                    }
                    chain.Build(identity);
                    expected = chain.ChainElements.Cast<X509ChainElement>().Skip(1).Select(e => e.Certificate.RawData).ToArray();
                    if (probe.Provider == "openssl" && expected.Length > 0 &&
                        !chain.ChainStatus.Any(s => s.Status.HasFlag(X509ChainStatusFlags.PartialChain)))
                        expected = expected[..^1];
                }
                else
                {
                    var context = SslStreamCertificateContext.Create(identity, candidates, offline: true,
                        trust: SslCertificateTrust.CreateForX509Collection(trust));
                    expected = context.IntermediateCertificates.Select(cert => cert.RawData).ToArray();
                }

                probe.Send("leaf", identity.ExportCertificatePem());
                probe.Send("pkcs8", key.ExportPkcs8PrivateKeyPem());
                foreach (var cert in roots) probe.Send("root", cert.RawData);
                probe.Send("root", "");
                foreach (var cert in extra) probe.Send("extra", cert.RawData);
                probe.Send("extra", "");
                var actual = probe.ReadBytes("target");
                var signature = probe.ReadBytes("signature");
                if (!actual.AsSpan().SequenceEqual(identity.RawData) ||
                    !key.VerifyData(actual, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
                    throw new InvalidDataException($"{label}: TLS identity did not retain the signing key");
                int count = int.Parse(probe.Read("count"));
                if (count != expected.Length) throw new InvalidDataException($"{label}: expected {expected.Length} issuers, got {count}");
                for (int i = 0; i < count; ++i)
                    if (!probe.ReadBytes("certificate").AsSpan().SequenceEqual(expected[i]))
                        throw new InvalidDataException($"{label}: wrong issuer at depth {i + 1}");
            }

            Check("self-signed", self, [], []);
            Check("missing issuer", leaf, [], []);
            Check("direct", direct, [root], []);
            Check("complete", leaf, [root], [upper, unrelated, lower, lower, leaf]);
            Check("partial", leaf, [], [upper, lower]);
            Check("untrusted", leaf, [], [root, upper, lower]);
            Check("expired", expired, [root], [lower, upper]);
            probe.Send("leaf", "");
            switch (probe.Read("handshakes"))
            {
                case "openssl" when probe.Provider == "openssl":
                    CheckTlsHandshakes(probe);
                    break;
                case "disabled":
                    Console.WriteLine("  Contexts only (no OpenSSL TLS binding for this provider)");
                    break;
                default:
                    throw new InvalidDataException("Unexpected TLS handshake capability");
            }
        });
    }
}
