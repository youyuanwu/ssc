static partial class Checks
{
    static void Signatures(Probe probe, Identity identity)
    {
        var cert = identity.Certificate;
        var signer = identity.Signer;
        var rsa = signer is RSA;
        var padding = identity.Padding;
        byte[] data = "SSC\0signatures"u8.ToArray();
        var hash = HashAlgorithmName.SHA256;
        const DSASignatureFormat der = DSASignatureFormat.Rfc3279DerSequence;
        using var publicOnly = X509CertificateLoader.LoadCertificate(cert.RawData);
        using var associated = signer is RSA privateRsa
            ? publicOnly.CopyWithPrivateKey(privateRsa)
            : publicOnly.CopyWithPrivateKey((ECDsa)signer);
        if (publicOnly.HasPrivateKey || !associated.HasPrivateKey ||
            !associated.RawDataMemory.Span.SequenceEqual(publicOnly.RawDataMemory.Span))
            throw new InvalidDataException("Unexpected .NET key association");
        using AsymmetricAlgorithm recovered = rsa ? associated.GetRSAPrivateKey()! : associated.GetECDsaPrivateKey()!;
        byte[] signature = recovered is RSA rsaKey
            ? rsaKey.SignData(data, hash, padding)
            : ((ECDsa)recovered).SignData(data, hash, der);
        var certPem = cert.ExportCertificatePem();
        var keyPem = signer.ExportPkcs8PrivateKeyPem();
        byte[] password = rsa ? "SSC\0password"u8.ToArray() : [];
        var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, hash, 12_345);
        var encrypted = signer.ExportEncryptedPkcs8PrivateKeyPem(password, pbe);
        var legacy = signer is RSA keyForPem
            ? keyForPem.ExportRSAPrivateKeyPem()
            : ((ECDsa)signer).ExportECPrivateKeyPem();
        var combined = rsa ? certPem + "\n" + legacy : legacy + "\n" + certPem;
        using var fromCombined = X509Certificate2.CreateFromPem(combined, combined);
        if (!fromCombined.HasPrivateKey || !fromCombined.RawDataMemory.Span.SequenceEqual(cert.RawDataMemory.Span))
            throw new InvalidDataException("Unexpected .NET combined PEM result");
        probe.Send("signature", signature);
        probe.Send("pkcs8", keyPem.Insert(keyPem.IndexOf('\n') + 5, " \t\r\n"));
        probe.Send("legacy", legacy);
        probe.Send("combined", combined);
        probe.Send("encrypted", encrypted);
        using var leaf = identity.IssueLeaf(probe);
        using AsymmetricAlgorithm verifier = rsa ? leaf.GetRSAPublicKey()! : leaf.GetECDsaPublicKey()!;
        byte[] signed = probe.ReadBytes("signature");
        bool Verify(byte[] message) => verifier is RSA key
            ? key.VerifyData(message, signed, hash, padding)
            : ((ECDsa)verifier).VerifyData(message, signed, hash, der);
        if (!Verify(data) || Verify([])) throw new InvalidDataException("Invalid SSC signature result");
        byte[] wrapped = probe.ReadBytes("encrypted");
        using AsymmetricAlgorithm restored = rsa ? RSA.Create() : ECDsa.Create();
        restored.ImportEncryptedPkcs8PrivateKey(password, wrapped, out int consumed);
        if (consumed != wrapped.Length || !verifier.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(restored.ExportSubjectPublicKeyInfo()))
            throw new InvalidDataException("Encrypted SSC key did not round-trip");
        CheckSelfSigned(probe.ReadBytes("self-signed"), restored, Identity.Start, padding);
    }

    static void CheckSelfSigned(byte[] encoded, AsymmetricAlgorithm signer, DateTimeOffset start, RSASignaturePadding padding)
    {
        const string subject = "CN=host.example.test, O=SSC, C=US";
        var hash = HashAlgorithmName.SHA256;
        var request = signer is RSA rsa
            ? new CertificateRequest(subject, rsa, hash, padding)
            : new CertificateRequest(subject, (ECDsa)signer, hash);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.1"), new Oid("1.3.6.1.5.5.7.3.2") }, false));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("host.example.test");
        san.AddIpAddress(System.Net.IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());
        using var reference = request.CreateSelfSigned(start, start.AddYears(1));
        using var cert = X509CertificateLoader.LoadCertificate(encoded);
        if (cert.Version != 3 || cert.Subject != reference.Subject || cert.Issuer != reference.Issuer ||
            !cert.SubjectName.RawData.AsSpan().SequenceEqual(cert.IssuerName.RawData) ||
            cert.NotBefore != reference.NotBefore || cert.NotAfter != reference.NotAfter ||
            cert.SignatureAlgorithm.Value != reference.SignatureAlgorithm.Value ||
            !cert.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(signer.ExportSubjectPublicKeyInfo()) ||
            cert.Extensions.Count != reference.Extensions.Count)
            throw new InvalidDataException("Self-signed certificate metadata differs from .NET");
        foreach (X509Extension expected in reference.Extensions)
        {
            var actual = cert.Extensions[expected.Oid!.Value!];
            if (actual == null || actual.Critical != expected.Critical || !actual.RawData.AsSpan().SequenceEqual(expected.RawData))
                throw new InvalidDataException($"Self-signed extension differs from .NET: {expected.Oid.Value}");
        }
        var reader = new AsnReader(encoded, AsnEncodingRules.DER);
        var sequence = reader.ReadSequence();
        reader.ThrowIfNotEmpty();
        var tbs = sequence.ReadEncodedValue();
        var algorithm = sequence.ReadEncodedValue();
        var signature = sequence.ReadBitString(out int unused);
        sequence.ThrowIfNotEmpty();
        var fields = new AsnReader(tbs, AsnEncodingRules.DER).ReadSequence();
        fields.ReadEncodedValue();
        if (fields.ReadInteger() <= 0 || !fields.ReadEncodedValue().Span.SequenceEqual(algorithm.Span) || unused != 0)
            throw new InvalidDataException("Invalid self-signed serial or signature metadata");
        bool valid = signer is RSA key ? key.VerifyData(tbs.Span, signature, hash, padding)
            : ((ECDsa)signer).VerifyData(tbs.Span, signature, hash, DSASignatureFormat.Rfc3279DerSequence);
        if (!valid) throw new InvalidDataException("Invalid SSC certificate signature");
    }
}
