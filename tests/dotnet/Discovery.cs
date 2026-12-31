static partial class Checks
{
    public static void Discovery(string executable)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Probe.Run(executable, "discovery", [], probe =>
        {
            X509Certificate2 Issue(X509Extension aia, X509Extension cdp)
            {
                var request = new CertificateRequest("CN=Discovery", key, HashAlgorithmName.SHA256);
                request.CertificateExtensions.Add(aia);
                request.CertificateExtensions.Add(cdp);
                return request.CreateSelfSigned(Identity.Start, Identity.Start.AddDays(1));
            }

            void Check(X509AuthorityInformationAccessExtension aia, X509Extension cdp, string[] uris,
                bool issue = true, string method = "1.2.3.4")
            {
                using var cert = Issue(aia, cdp);
                probe.Send("certificate", cert.RawData);
                if (!probe.ReadBytes("aia").AsSpan().SequenceEqual(aia.RawData) ||
                    !probe.ReadBytes("cdp").AsSpan().SequenceEqual(cdp.RawData))
                    throw new InvalidDataException("Discovery extension DER changed");
                probe.Send("method", method);
                var expected = aia.EnumerateOcspUris().Select(s => ("ocsp", s))
                    .Concat(aia.EnumerateCAIssuersUris().Select(s => ("issuer", s)))
                    .Concat(aia.EnumerateUris(method).Select(s => ("other", s)))
                    .Concat(uris.Select(s => ("crl", s)));
                var actual = probe.ReadFields().Select(f => (f.Item1, Encoding.ASCII.GetString(Convert.FromHexString(f.Item2))));
                if (!actual.SequenceEqual(expected)) throw new InvalidDataException($"Discovery URI mismatch for {method}");
                probe.Send("issue", issue ? "yes" : "no");
                if (!issue) return;
                using var issued = X509CertificateLoader.LoadCertificate(probe.ReadBytes("issued"));
                foreach (X509Extension ext in cert.Extensions)
                {
                    var other = issued.Extensions[ext.Oid!.Value!];
                    if (other == null || other.Critical != ext.Critical || !ext.RawData.AsSpan().SequenceEqual(other.RawData))
                        throw new InvalidDataException($"SSC extension differs from .NET: {ext.Oid.Value}");
                }
            }

            string[] points = ["http://example.invalid/ca.crl", "", "not a URI\0", "http://example.invalid/ca.crl"];
            var cdp = CertificateRevocationListBuilder.BuildCrlDistributionPointExtension(points, critical: true);
            Check(new(["http://example.invalid/ocsp"], null), cdp, points);
            Check(new(null, ["ldap:issuer"], critical: true), cdp, points);
            Check(new(["", "a\0b", "a\0b"], [new string('x', 256), "not a URI"]),
                CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([""]), [""]);

            // Imported descriptions may use other methods and non-URI GeneralNames.
            var writer = new AsnWriter(AsnEncodingRules.DER);
            var uri = new Asn1Tag(TagClass.ContextSpecific, 6);
            var dns = new Asn1Tag(TagClass.ContextSpecific, 2);
            using (writer.PushSequence())
            {
                foreach (var tag in new[] { uri, dns, uri })
                {
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier("1.2.3.4");
                        writer.WriteCharacterString(UniversalTagNumber.IA5String, "example.invalid", tag);
                    }
                }
            }
            var mixed = new X509AuthorityInformationAccessExtension(writer.Encode());
            writer.Reset();
            var name = new Asn1Tag(TagClass.ContextSpecific, 0, true);
            using (writer.PushSequence())
            using (writer.PushSequence())
            {
                using (writer.PushSequence(name))
                using (writer.PushSequence(name))
                {
                    writer.WriteCharacterString(UniversalTagNumber.IA5String, "one", uri);
                    writer.WriteCharacterString(UniversalTagNumber.IA5String, "example.invalid", dns);
                    writer.WriteCharacterString(UniversalTagNumber.IA5String, "two", uri);
                }
                writer.WriteBitString([0x40], 6, new Asn1Tag(TagClass.ContextSpecific, 1));
                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 2, true)))
                    writer.WriteCharacterString(UniversalTagNumber.IA5String, "issuer only", uri);
            }
            Check(mixed, new X509Extension("2.5.29.31", writer.Encode(), false), ["one", "two"], issue: false);
            Check(new X509AuthorityInformationAccessExtension(new byte[] { 0x30, 0 }), cdp, points, issue: false);

            // Put the same non-URI name after a usable URI in both extensions.
            (byte[] aia, X509Extension cdp) WithName(string hex, string method = "1.2.3.4")
            {
                var extra = Convert.FromHexString(hex);
                writer.Reset();
                using (writer.PushSequence())
                {
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier(method);
                        writer.WriteCharacterString(UniversalTagNumber.IA5String, "one", uri);
                    }
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier("1.3.6.1.5.5.7.48.1");
                        writer.WriteEncodedValue(extra);
                    }
                }
                var raw = writer.Encode();
                writer.Reset();
                using (writer.PushSequence())
                using (writer.PushSequence())
                using (writer.PushSequence(name))
                using (writer.PushSequence(name))
                {
                    writer.WriteCharacterString(UniversalTagNumber.IA5String, "one", uri);
                    writer.WriteEncodedValue(extra);
                }
                return (raw, new X509Extension("2.5.29.31", writer.Encode(), false));
            }

            foreach (string method in new[] { "0.0", "1.39", "2.0", "2.999999920", "1.2.18446744073709551616",
                "2.25.176124154916300904799482011771353227035",
                "2.340282366920938463463374607431768211375", "1.2.340282366920938463463374607431768211455",
                "1.2" + string.Concat(Enumerable.Repeat(".3", 62)) })
            {
                var pair = WithName("820161", method);
                Check(new(pair.aia), pair.cdp, ["one"], issue: false, method: method);
            }
            foreach (string hex in new[] { "8700", "87020102", "830100", "A300", "A403020101", "A4053003020100",
                "A505A1030C0161", "A50AA003130161A103140100",
                "A00906022A03A0030C0161", "88032A0304" })
            {
                var pair = WithName(hex);
                Check(new(pair.aia), pair.cdp, ["one"], issue: false);
            }
            probe.Send("certificate", Array.Empty<byte>());

            string tooWide = "881384" + string.Concat(Enumerable.Repeat("80", 17)) + "00";
            string tooManyArcs = "8840" + string.Concat(Enumerable.Repeat("01", 64));
            foreach (string hex in new[] { "A603160161", "88028000", "880180", tooWide, tooManyArcs, "A503020100", "A500",
                "A505A0030C0161", "A505A1030C01FF", "A505A103130140", "A000", "A00506012A0500",
                "A505A1031E0100", "A506A1041E02D800", "A400", "890141", "8101FF", "8201FF", "8601FF" })
            {
                var pair = WithName(hex);
                try
                {
                    _ = new X509AuthorityInformationAccessExtension(pair.aia);
                    throw new InvalidDataException($".NET accepted unexpected GeneralName {hex}");
                }
                catch (CryptographicException)
                {
                    using var invalid = Issue(new X509Extension("1.3.6.1.5.5.7.1.1", pair.aia, false), pair.cdp);
                    probe.Send("malformed", invalid.RawData);
                }
            }
            probe.Send("malformed", Array.Empty<byte>());
        });
    }
}
