sealed record Identity(string Profile, AsymmetricAlgorithm Signer, X509Certificate2 Certificate)
{
    public static readonly DateTimeOffset Start = DateTimeOffset.UnixEpoch.AddYears(55);
    public RSASignaturePadding Padding => PaddingFor(Profile);
    public static RSASignaturePadding PaddingFor(string profile) =>
        profile == "pkcs1" ? RSASignaturePadding.Pkcs1 : RSASignaturePadding.Pss;

    public X509Certificate2 IssueLeaf(Probe probe)
    {
        var generator = Signer is RSA issuer
            ? X509SignatureGenerator.CreateForRSA(issuer, Padding)
            : X509SignatureGenerator.CreateForECDsa((ECDsa)Signer);
        var spki = probe.ReadBytes("spki");
        var subjectKey = PublicKey.CreateFromSubjectPublicKeyInfo(spki, out int read);
        var request = new CertificateRequest(new X500DistinguishedName("CN=SSC subject"), subjectKey, HashAlgorithmName.SHA256);
        var leaf = request.Create(Certificate.SubjectName, generator, Start, Start.AddYears(1), RandomNumberGenerator.GetBytes(16));
        using AsymmetricAlgorithm verifier = Signer is RSA ? leaf.GetRSAPublicKey()! : leaf.GetECDsaPublicKey()!;
        if (leaf.HasPrivateKey || read != spki.Length || !spki.AsSpan().SequenceEqual(verifier.ExportSubjectPublicKeyInfo()))
        {
            leaf.Dispose();
            throw new InvalidDataException("SSC SPKI did not round-trip");
        }
        probe.Send("leaf", leaf.ExportCertificatePem());
        return leaf;
    }
}

static partial class Checks
{
    public static readonly Dictionary<string, Action<Probe, Identity>> IdentitySuites = new()
    {
        ["signatures"] = Signatures,
        ["signed"] = Signed,
        ["pkcs12"] = Pkcs12
    };

    public static void RunIdentities(string executable, string? selected = null)
    {
        foreach (string profile in new[] { "rsa", "pkcs1", "ec" })
        {
            using AsymmetricAlgorithm signer = profile == "ec" ? ECDsa.Create(ECCurve.NamedCurves.nistP256) : RSA.Create(2048);
            var request = signer is RSA rsa
                ? new CertificateRequest("CN=SSC RSA", rsa, HashAlgorithmName.SHA256, Identity.PaddingFor(profile))
                : new CertificateRequest("CN=SSC EC", (ECDsa)signer, HashAlgorithmName.SHA256);
            using var cert = request.CreateSelfSigned(Identity.Start, Identity.Start.AddYears(1));
            var identity = new Identity(profile, signer, cert);
            foreach (var (suite, check) in IdentitySuites)
            {
                if (selected != null && suite != selected) continue;
                Probe.Run(executable, suite, [profile], probe =>
                {
                    probe.Send("issuer", cert.ExportCertificatePem());
                    check(probe, identity);
                });
            }
        }
    }
}
