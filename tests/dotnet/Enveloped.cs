static partial class Checks
{
    public static void Enveloped(string executable)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=SSC CMS", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyEncipherment, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        var start = DateTimeOffset.UnixEpoch.AddYears(55);
        using var cert = request.CreateSelfSigned(start, start.AddYears(1));
        using var otherKey = RSA.Create(3072);
        var otherRequest = new CertificateRequest("CN=Rotated CMS recipient", otherKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        otherRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(otherRequest.PublicKey, false));
        using var other = otherRequest.CreateSelfSigned(start, start.AddYears(1));
        byte[] data = "SSC\0CMS\r\nbinary\n"u8.ToArray();
        const string aes256 = "2.16.840.1.101.3.4.1.42";
        const string oaep = "1.2.840.113549.1.1.7";
        var issuer = SubjectIdentifierType.IssuerAndSerialNumber;
        var ski = SubjectIdentifierType.SubjectKeyIdentifier;
        var padding = RSAEncryptionPadding.OaepSHA256;
        string Encode(byte[] content, SubjectIdentifierType id, RSAEncryptionPadding transport)
        {
            var message = new EnvelopedCms(new ContentInfo(content));
            message.Encrypt(new CmsRecipientCollection { new(id, other, transport), new(id, cert, transport) });
            if (message.ContentEncryptionAlgorithm.Oid.Value != aes256) throw new InvalidDataException("Unexpected .NET cipher");
            return Convert.ToHexString(message.Encode());
        }
        var cases = new[]
        {
            ("issuer", issuer, data, padding),
            ("ski", ski, data, padding),
            ("empty", issuer, Array.Empty<byte>(), padding),
            ("pkcs1", issuer, data, RSAEncryptionPadding.Pkcs1),
            ("sha1", issuer, data, RSAEncryptionPadding.OaepSHA1)
        };
        Probe.Run(executable, "enveloped", [], probe =>
        {
            probe.Send("certificate", cert.ExportCertificatePem());
            probe.Send("other-certificate", other.ExportCertificatePem());
            probe.Send("key", key.ExportPkcs8PrivateKeyPem());
            probe.Send("other-key", otherKey.ExportPkcs8PrivateKeyPem());
            foreach (var (name, id, expected, transport) in cases)
            {
                probe.Send(name, Encode(expected, id, transport));
                if (transport != padding) continue;
                var encoded = probe.ReadBytes(name);
                var info = new AsnReader(encoded, AsnEncodingRules.DER).ReadSequence();
                info.ReadObjectIdentifier();
                var body = info.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)).ReadSequence();
                body.ReadInteger();
                body.ReadSetOf(); // Enforce canonical DER ordering even with multiple recipients.
                foreach (var (recipientCert, recipientKey) in new[] { (cert, key), (other, otherKey) })
                {
                    var message = new EnvelopedCms();
                    message.Decode(encoded);
                    if (message.ContentEncryptionAlgorithm.Oid.Value != aes256 || message.RecipientInfos.Count != 2)
                        throw new InvalidDataException("Unexpected SSC CMS profile");
                    var recipient = message.RecipientInfos.Cast<RecipientInfo>().Single(
                        r => r.RecipientIdentifier.MatchesCertificate(recipientCert));
                    if (recipient.KeyEncryptionAlgorithm.Oid.Value != oaep || recipient.RecipientIdentifier.Type != id)
                        throw new InvalidDataException("Unexpected SSC recipient profile");
                    message.Decrypt(recipient, recipientKey);
                    if (!message.ContentInfo.Content.AsSpan().SequenceEqual(expected))
                        throw new InvalidDataException("SSC CMS binary content mismatch");
                }
            }
        });
    }
}
