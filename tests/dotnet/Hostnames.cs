using System.Net;

static partial class Checks
{
    public static void Hostnames(string executable)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var start = new DateTimeOffset(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);
        Probe.Run(executable, "hostnames", [], probe =>
        {
            int count = 0;
            void Compare(X500DistinguishedName subject, X509Extension? san, params string[] hosts)
            {
                var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
                if (san != null) request.CertificateExtensions.Add(san);
                using var cert = request.CreateSelfSigned(start, start.AddDays(1));
                probe.Send("certificate", cert.RawData);
                foreach (string host in hosts)
                {
                    char Verdict(bool wildcards, bool commonName)
                    {
                        try { return cert.MatchesHostname(host, wildcards, commonName) ? '1' : '0'; }
                        catch (ArgumentException) { return 'I'; }
                        catch (CryptographicException) { return 'E'; }
                    }
                    string expected = new([Verdict(true, true), Verdict(false, true),
                        Verdict(true, false), Verdict(false, false)]);
                    probe.Send("hostname", host);
                    string actual = probe.Read("matches");
                    if (expected != actual)
                        throw new InvalidDataException($"{probe.Provider}: {subject.Name}, {host}: .NET {expected}, SSC {actual}");
                    count += expected.Length;
                }
                probe.Send("hostname", "");
            }

            var names = new SubjectAlternativeNameBuilder();
            foreach (string dns in new[] { "api.test.", "*.svc.test", "a*.partial.test", "a.*.test",
                     "*.*.nested.test", "192.0.2.1", "xn--bcher-kva.test" })
                names.AddDnsName(dns);
            var legacy = new X500DistinguishedName("CN=legacy.test");
            Compare(legacy, names.Build(), "api.test", "API.TEST.", "legacy.test", "a.svc.test",
                "x_y.svc.test", "a.b.svc.test", "svc.test", "ab.partial.test", "a.b.test", "a.b.nested.test",
                "192.0.2.1", "xn--bcher-kva.test", "*.svc.test", " api.test", ".test", "a..test",
                "api.test..", "api.test:443", "_x.test", new string('a', 64) + ".svc.test");
            Compare(new("CN=192.0.2.1"), names.Build(), "192.0.2.1", "192.0.2.2");

            var addresses = new SubjectAlternativeNameBuilder();
            addresses.AddIpAddress(IPAddress.Loopback);
            addresses.AddIpAddress(IPAddress.Parse("2001:db8::1"));
            addresses.AddIpAddress(IPAddress.Parse("::ffff:192.0.2.1"));
            Compare(legacy, addresses.Build(), "legacy.test", "127.0.0.1", "127.1", "0177.0.0.1",
                "0x7f000001", "2130706433", "::ffff:127.0.0.1", "2001:DB8::1", "[2001:db8::1]",
                "2001:db8:0:0:0:0:0:1", "2001:db8::1%3", "::1", "2001:::1", "::ffff:192.0.2.1",
                "::ffff:c000:201", "192.0.2.1", "::ffff:192.00.2.1", "::ffff:192.0.2.01");
            Compare(new("CN=192.0.2.2"), addresses.Build(), "192.0.2.2");
            addresses.AddDnsName("node.test");
            Compare(legacy, addresses.Build(), "legacy.test", "node.test", "127.0.0.1");

            Compare(legacy, null, "LEGACY.test", "legacy.test.", "other.test");
            Compare(new("CN=*.svc.test"), null, "a.svc.test");
            Compare(new("CN=2001:db8::1"), null, "2001:DB8::1", "2001:db8:0:0:0:0:0:1");
            Compare(new("CN=legacy.test, CN=legacy.test"), null, "legacy.test");
            Compare(new("O=legacy.test"), null, "legacy.test");
            var subject = new AsnWriter(AsnEncodingRules.DER);
            using (subject.PushSequence())
            using (subject.PushSetOf())
            {
                foreach (string oid in new[] { "2.5.4.3", "2.5.4.10" })
                {
                    using (subject.PushSequence())
                    {
                        subject.WriteObjectIdentifier(oid);
                        subject.WriteCharacterString(UniversalTagNumber.UTF8String, "legacy.test");
                    }
                }
            }
            Compare(new(subject.Encode()), null, "legacy.test");
            var unrelated = new SubjectAlternativeNameBuilder();
            unrelated.AddUri(new Uri("https://uri.test"));
            Compare(legacy, unrelated.Build(), "legacy.test", "uri.test");
            Compare(legacy, new X509Extension("2.5.29.17", Convert.FromHexString("30028200"), false), "legacy.test");
            Compare(legacy, new X509Extension("2.5.29.17", Convert.FromHexString("300482036162"), false), "legacy.test");
            Compare(legacy, new X509Extension("2.5.29.17", Convert.FromHexString("3003890101"), false), "legacy.test");
            Compare(legacy, new X509Extension("2.5.29.17", Convert.FromHexString("3000"), false), "legacy.test");
            foreach (var (tag, text) in new[] { (1, ""), (6, ""), (2, "legacy.test\0"), (2, "legacy.test\0x") })
            {
                var san = new AsnWriter(AsnEncodingRules.DER);
                using (san.PushSequence())
                {
                    san.WriteCharacterString(UniversalTagNumber.IA5String, text, new Asn1Tag(TagClass.ContextSpecific, tag));
                    san.WriteCharacterString(UniversalTagNumber.IA5String, "alias.test", new Asn1Tag(TagClass.ContextSpecific, 2));
                }
                Compare(legacy, new X509Extension("2.5.29.17", san.Encode(), false), "legacy.test", "alias.test");
            }
            var mixed = new AsnWriter(AsnEncodingRules.DER);
            using (mixed.PushSequence())
            {
                mixed.WriteCharacterString(UniversalTagNumber.IA5String, "nul.test\0x", new Asn1Tag(TagClass.ContextSpecific, 2));
                mixed.WriteObjectIdentifier("1.2.3.4", new Asn1Tag(TagClass.ContextSpecific, 8));
                mixed.WriteCharacterString(UniversalTagNumber.IA5String, "alias.test", new Asn1Tag(TagClass.ContextSpecific, 2));
                mixed.WriteOctetString(IPAddress.Loopback.GetAddressBytes(), new Asn1Tag(TagClass.ContextSpecific, 7));
            }
            Compare(legacy, new X509Extension("2.5.29.17", mixed.Encode(), false),
                "alias.test", "nul.test", "legacy.test", "127.0.0.1");

            static X500DistinguishedName CommonName(UniversalTagNumber type, byte[] value)
            {
                var writer = new AsnWriter(AsnEncodingRules.DER);
                using (writer.PushSequence())
                using (writer.PushSetOf())
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier("2.5.4.3");
                    writer.WriteEncodedValue([(byte)type, checked((byte)value.Length), ..value]);
                }
                return new(writer.Encode());
            }

            Compare(CommonName(UniversalTagNumber.UniversalString, new UTF32Encoding(true, false).GetBytes("legacy.test")),
                null, "legacy.test");
            if (probe.Provider == "cng")
            {
                Compare(CommonName(UniversalTagNumber.VisibleString, "legacy.test"u8.ToArray()), null, "legacy.test");
                var invalidUtf8 = CommonName(UniversalTagNumber.UTF8String, [0x61, 0xff, 0x62]);
                Compare(invalidUtf8, null, "legacy.test");
                Compare(invalidUtf8, names.Build(), "api.test", "legacy.test");
            }
            Compare(CommonName(UniversalTagNumber.NumericString, "legacy.test"u8.ToArray()), null, "legacy.test");
            Compare(CommonName(UniversalTagNumber.NumericString, "12345"u8.ToArray()), null, "12345");
            Compare(CommonName(UniversalTagNumber.PrintableString, "a_b.test"u8.ToArray()), null, "a_b.test");
            Compare(CommonName(UniversalTagNumber.UTF8String, "legacy.test\0\0"u8.ToArray()), null, "legacy.test");
            Compare(CommonName(UniversalTagNumber.UTF8String, "legacy.test\0x"u8.ToArray()), null, "legacy.test");
            Compare(CommonName(UniversalTagNumber.BMPString, Encoding.BigEndianUnicode.GetBytes("legacy.test\0")),
                null, "legacy.test");
            probe.Send("certificate", "");
            Console.WriteLine($"  {count} hostname comparisons");
        });
    }
}
