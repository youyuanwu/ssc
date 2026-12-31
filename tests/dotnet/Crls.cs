using System.Numerics;

static partial class Checks
{
    public static void Crls(string executable)
    {
        var at = new DateTimeOffset(2049, 12, 31, 23, 59, 59, TimeSpan.Zero);
        using var rsa = RSA.Create(2048);
        using var otherRsa = RSA.Create(2048);
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var otherEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var ec384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        X509Certificate2 Issue(AsymmetricAlgorithm key, bool ski)
        {
            var request = key is RSA r
                ? new CertificateRequest("CN=SSC CRL issuer", r, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                : new CertificateRequest("CN=SSC CRL issuer", (ECDsa)key, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.CrlSign, true));
            if (ski) request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            return request.CreateSelfSigned(at.AddYears(-1), at.AddYears(1));
        }
        using var issuer = Issue(rsa, true);
        using var wrong = Issue(otherRsa, true);
        using var ecIssuer = Issue(ec, false);
        using var wrongEc = Issue(otherEc, false);
        using var ec384Issuer = Issue(ec384, true);
        Probe.Run(executable, "crls", [], probe =>
        {
            void Compare(X509Certificate2 ca, X509Certificate2 other, RSASignaturePadding? padding, BigInteger number,
                params (byte[] Serial, X509RevocationReason? Reason)[] entries)
            {
                var builder = new CertificateRevocationListBuilder();
                for (int i = 0; i < entries.Length; ++i)
                    builder.AddEntry(entries[i].Serial, at.AddSeconds(-i), entries[i].Reason);
                var der = builder.Build(ca, number, at.AddDays(1), HashAlgorithmName.SHA256, padding, at);
                probe.Send("crl", der);
                probe.Send("issuer", ca.RawData);
                probe.Send("wrong-issuer", other.RawData);
                probe.Send("incompatible-issuer", padding == null ? issuer.RawData : ecIssuer.RawData);
                var exported = probe.ReadBytes("der");
                var pem = Encoding.ASCII.GetString(probe.ReadBytes("pem"));
                var loaded = CertificateRevocationListBuilder.Load(exported, out var derNumber);
                var fromPem = CertificateRevocationListBuilder.LoadPem(pem, out var pemNumber);
                var ski = ca.Extensions.OfType<X509SubjectKeyIdentifierExtension>().SingleOrDefault();
                if (!exported.SequenceEqual(der) || derNumber != number || pemNumber != number ||
                    !probe.ReadBytes("issuer-name").SequenceEqual(ca.SubjectName.RawData) ||
                    !probe.ReadBytes("number").SequenceEqual(number.ToByteArray(true, true)) ||
                    !probe.ReadBytes("key-id").SequenceEqual(ski?.SubjectKeyIdentifierBytes.ToArray() ?? []) ||
                    !probe.ReadBytes("authority-serial").SequenceEqual(ski == null ? ca.SerialNumberBytes.ToArray() : []) ||
                    long.Parse(probe.Read("this-update")) != at.ToUnixTimeSeconds() ||
                    long.Parse(probe.Read("next-update")) != at.AddDays(1).ToUnixTimeSeconds() ||
                    int.Parse(probe.Read("count")) != entries.Length)
                    throw new InvalidDataException("CRL metadata or export mismatch");
                for (int i = 0; i < entries.Length; ++i)
                {
                    var serial = probe.ReadBytes("serial");
                    if (!serial.SequenceEqual(entries[i].Serial) || !loaded.RemoveEntry(serial) || !fromPem.RemoveEntry(serial) ||
                        long.Parse(probe.Read("revoked-at")) != at.AddSeconds(-i).ToUnixTimeSeconds() ||
                        int.Parse(probe.Read("reason")) != (entries[i].Reason is { } reason ? (int)reason : -1))
                        throw new InvalidDataException($"CRL entry {i} mismatch");
                }
            }

            Compare(issuer, wrong, RSASignaturePadding.Pkcs1, BigInteger.Zero);
            Compare(issuer, wrong, RSASignaturePadding.Pss, (BigInteger.One << 127) + 17,
                ([0, 0x80], X509RevocationReason.KeyCompromise), ([1], null), ([0xff], X509RevocationReason.Unspecified));
            Compare(ecIssuer, wrongEc, null, 128,
                ([3], X509RevocationReason.CertificateHold), ([2], X509RevocationReason.WeakAlgorithmOrKey));
            Compare(ec384Issuer, ecIssuer, null, 129);
            probe.Send("crl", "");

            foreach (var padding in new[] { RSASignaturePadding.Pkcs1, RSASignaturePadding.Pss, null })
            {
                var spki = probe.ReadBytes("spki");
                var key = PublicKey.CreateFromSubjectPublicKeyInfo(spki, out int read);
                if (read != spki.Length) throw new InvalidDataException("Trailing public key data");
                var request = new CertificateRequest(new X500DistinguishedName("CN=SSC subordinate CA"), key,
                    HashAlgorithmName.SHA256);
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                if (padding != null)
                {
                    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.CrlSign, true));
                    request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(key, false));
                }
                using var ca = request.Create(issuer.SubjectName, X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1),
                    at.AddDays(-1), at.AddDays(2), [0x80]);
                probe.Send("leaf", ca.ExportCertificatePem());
                var signed = probe.ReadBytes("signed-crl");
                var loaded = CertificateRevocationListBuilder.Load(signed, out var number);
                var expected = new CertificateRevocationListBuilder();
                if (padding != RSASignaturePadding.Pkcs1)
                {
                    expected.AddEntry(ca, at, X509RevocationReason.KeyCompromise);
                    expected.AddEntry(new byte[] { 1 }, at.AddSeconds(-1));
                    expected.AddEntry(new byte[] { 0xff }, at.AddSeconds(1), X509RevocationReason.Unspecified);
                    if (!loaded.RemoveEntry(ca.SerialNumberBytes.Span) || !loaded.RemoveEntry(new byte[] { 1 }) ||
                        !loaded.RemoveEntry(new byte[] { 0xff })) throw new InvalidDataException("Missing SSC CRL entry");
                }
                var generator = padding == null ? X509SignatureGenerator.CreateForECDsa(ec)
                    : X509SignatureGenerator.CreateForRSA(rsa, padding);
                var id = X509AuthorityKeyIdentifierExtension.CreateFromCertificate(ca, padding != null, padding == null);
                var expectedNumber = padding == RSASignaturePadding.Pkcs1 ? BigInteger.Zero : (BigInteger.One << 127) + 17;
                var reference = expected.Build(ca.SubjectName, generator, expectedNumber, at.AddDays(1), HashAlgorithmName.SHA256, id, at);
                var outer = new AsnReader(signed, AsnEncodingRules.DER).ReadSequence();
                var tbs = outer.ReadEncodedValue();
                var algorithm = outer.ReadEncodedValue();
                var signature = outer.ReadBitString(out int unused);
                outer.ThrowIfNotEmpty();
                var fields = new AsnReader(tbs, AsnEncodingRules.DER).ReadSequence();
                var managed = new AsnReader(reference, AsnEncodingRules.DER).ReadSequence().ReadSequence();
                if (number != expectedNumber || unused != 0 || fields.ReadInteger() != managed.ReadInteger() ||
                    !fields.ReadEncodedValue().Span.SequenceEqual(algorithm.Span) ||
                    new AsnReader(algorithm, AsnEncodingRules.DER).ReadSequence().ReadObjectIdentifier() !=
                        managed.ReadSequence().ReadObjectIdentifier())
                    throw new InvalidDataException("Unexpected SSC CRL number, version or algorithm");
                while (managed.HasData)
                    if (!fields.ReadEncodedValue().Span.SequenceEqual(managed.ReadEncodedValue().Span))
                        throw new InvalidDataException("SSC CRL fields differ from .NET");
                fields.ThrowIfNotEmpty();
                using AsymmetricAlgorithm verifier = padding == null ? ca.GetECDsaPublicKey()! : ca.GetRSAPublicKey()!;
                bool valid = verifier is RSA publicRsa ? publicRsa.VerifyData(tbs.Span, signature, HashAlgorithmName.SHA256, padding!)
                    : ((ECDsa)verifier).VerifyData(tbs.Span, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
                if (!valid) throw new InvalidDataException("Invalid SSC CRL signature");
            }
        });
    }
}
