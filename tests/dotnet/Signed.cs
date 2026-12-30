static partial class Checks
{
    static void Signed(Probe probe, Identity identity)
    {
        var cert = identity.Certificate;
        var profile = identity.Profile;
        byte[] issued = probe.ReadBytes("self-signed");
        byte[] data = "SSC\0signed\r\nbinary\n"u8.ToArray();
        var expected = profile switch
        {
            "rsa" => "1.2.840.113549.1.1.10",
            "pkcs1" => "1.2.840.113549.1.1.1",
            "ec" => "1.2.840.10045.4.3.2",
            _ => throw new InvalidDataException("Unknown signature scheme")
        };
        var signer = new CmsSigner(cert) { IncludeOption = X509IncludeOption.EndCertOnly };
        if (profile == "rsa") signer.SignaturePadding = RSASignaturePadding.Pss;
        foreach (bool detached in new[] { false, true })
        {
            var outgoing = new SignedCms(new ContentInfo(data), detached);
            outgoing.ComputeSignature(signer, silent: true);
            probe.Send(detached ? "detached" : "attached", outgoing.Encode());
            var incoming = detached ? new SignedCms(new ContentInfo(data), true) : new SignedCms();
            incoming.Decode(probe.ReadBytes(detached ? "detached" : "attached"));
            incoming.CheckSignature(verifySignatureOnly: true);
            var info = incoming.SignerInfos.Cast<SignerInfo>().Single();
            if (incoming.Certificates.Count != 1 || info.Certificate is not { } embedded ||
                !embedded.RawDataMemory.Span.SequenceEqual(issued) || !info.SignerIdentifier.MatchesCertificate(embedded) ||
                info.SignerIdentifier.Type != SubjectIdentifierType.IssuerAndSerialNumber ||
                info.DigestAlgorithm.Value != "2.16.840.1.101.3.4.2.1" || info.SignatureAlgorithm.Value != expected ||
                info.SignedAttributes.Count != 0 || info.UnsignedAttributes.Count != 0 ||
                !incoming.ContentInfo.Content.AsSpan().SequenceEqual(data))
                throw new InvalidDataException($"Unexpected SSC SignedData profile: {info.SignatureAlgorithm.Value}");
        }
        if (profile == "rsa")
        {
            var unsupported = new SignedCms(new ContentInfo(data));
            signer.IncludeOption = X509IncludeOption.None;
            unsupported.ComputeSignature(signer, silent: true);
            probe.Send("missing-certificate", unsupported.Encode());
            signer.IncludeOption = X509IncludeOption.EndCertOnly;
            unsupported.ComputeSignature(signer, silent: true);
            probe.Send("multiple-signers", unsupported.Encode());
        }
    }
}
