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
        });
    }
}
