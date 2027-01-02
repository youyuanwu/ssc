static partial class Checks
{
    public static int Certificates(string executable, string[] paths)
    {
        int failures = 0;
        foreach (string path in paths)
        {
            using var cert = X509CertificateLoader.LoadCertificateFromFile(path);
            var expected = Describe(cert);
            var inputs = new List<string> { path };
            var collection = new X509Certificate2Collection(cert);
            string bundle, pkcs7;
            try
            {
                foreach (string other in paths)
                {
                    if (other == path) continue;
                    var candidate = X509CertificateLoader.LoadCertificateFromFile(other);
                    if (collection.Any(c => c.RawDataMemory.Span.SequenceEqual(candidate.RawDataMemory.Span)))
                    {
                        candidate.Dispose();
                        continue;
                    }
                    collection.Add(candidate);
                    inputs.Add(other);
                }
                expected.Add("Find.Thumbprint", Ids(collection.FindByThumbprint(HashAlgorithmName.SHA256, expected["SHA256"])));
                expected.Add("Find.ShortThumbprint", Ids(collection.FindByThumbprint(HashAlgorithmName.SHA256, expected["SHA256"][..62])));
                expected.Add("Find.LegacyThumbprint", Ids(collection.FindByThumbprint(HashAlgorithmName.SHA1, cert.Thumbprint)));
                expected.Add("Find.ShortLegacyThumbprint", Ids(collection.FindByThumbprint(HashAlgorithmName.SHA1, cert.GetCertHash().AsSpan(0, 19))));
                expected.Add("Find.Serial", Ids(collection.Find(X509FindType.FindBySerialNumber, cert.SerialNumber, false)));
                expected.Add("Find.NotBefore", Ids(collection.Find(X509FindType.FindByTimeValid, cert.NotBefore, false)));
                expected.Add("Find.NotAfter", Ids(collection.Find(X509FindType.FindByTimeValid, cert.NotAfter, false)));
                var edited = new X509Certificate2Collection();
                edited.AddRange(collection);
                expected.Add("Collection.AddIndex", edited.Add(cert).ToString());
                edited.Remove(cert);
                expected.Add("Collection.AfterRemove", string.Join(",", edited.Select(c => c.GetCertHashString(HashAlgorithmName.SHA256))));
                edited.RemoveRange(collection);
                expected.Add("Collection.Remaining", edited.Count.ToString());
                var exported = collection.ExportCertificatePems();
                expected.Add("Bundle.Export", Text(exported));
                bundle = "notes\n-----BEGIN OTHER-----\nAQID\n-----END OTHER-----\n" + exported +
                    "\n-----BEGIN CERTIFICATE-----\n%%%\n-----END CERTIFICATE-----\n" +
                    cert.ExportCertificatePem() + "!!\n" + cert.ExportCertificatePem() + "\u00e9";
                var imported = new X509Certificate2Collection();
                try
                {
                    imported.ImportFromPem(bundle);
                    expected.Add("Bundle.Import", string.Join(",", imported.Select(c => c.GetCertHashString(HashAlgorithmName.SHA256))));
                    int before = imported.Count;
                    try
                    {
                        imported.ImportFromPem(exported + "\n-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----");
                        throw new InvalidDataException(".NET accepted a non-certificate DER block");
                    }
                    catch (CryptographicException) when (imported.Count == before)
                    {
                        expected.Add("Bundle.Rollback", expected["Bundle.Import"]);
                    }
                }
                finally
                {
                    foreach (var item in imported) item.Dispose();
                }
                pkcs7 = collection.ExportPkcs7Pem();
                var ids = Ids(collection);
                expected.Add("Pkcs7.Import", ids);
                expected.Add("Pkcs7.Export", ids);
                expected.Add("Pkcs7.ExportPem", ids);
            }
            finally
            {
                for (int i = 1; i < collection.Count; ++i) collection[i].Dispose();
            }

            Probe.Run(executable, "certificates", inputs, probe =>
            {
                probe.Send("bundle", bundle);
                probe.Send("pkcs7", pkcs7);
                var fields = new Dictionary<string, string>();
                foreach (var (name, value) in probe.ReadFields())
                {
                    fields.Add(name, name switch
                    {
                        "Pkcs7.Export" => ReadPkcs7(Convert.FromHexString(value)),
                        "Pkcs7.ExportPem" => ReadPkcs7Pem(Encoding.ASCII.GetString(Convert.FromHexString(value))),
                        _ => value
                    });
                }
                int before = failures;
                foreach (var key in expected.Keys.Union(fields.Keys))
                {
                    var reference = expected.GetValueOrDefault(key);
                    var observed = fields.GetValueOrDefault(key);
                    if (reference == observed) continue;
                    Console.Error.WriteLine($"{path} ({probe.Provider}) {key}: .NET={Preview(reference)}, SSC={Preview(observed)}");
                    failures++;
                }
                if (before == failures) Console.WriteLine($"{path} ({probe.Provider}): {expected.Count} fields matched");
            });
        }
        return failures == 0 ? 0 : 1;
    }

    static string Preview(string? s) => s == null ? "<missing>" : s.Length > 100 ? s[..100] + "..." : s;
    static string Text(string s) => Convert.ToHexString(Encoding.UTF8.GetBytes(s));
    static string Ids(X509Certificate2Collection matches) =>
        string.Join(",", matches.Select(c => c.GetCertHashString(HashAlgorithmName.SHA256)).Order(StringComparer.Ordinal));

    static string ReadPkcs7Pem(string pem)
    {
        var fields = PemEncoding.Find(pem);
        var der = Convert.FromBase64String(pem[fields.Base64Data]);
        if (pem != PemEncoding.WriteString("PKCS7", der)) throw new InvalidDataException("Noncanonical PKCS7 PEM");
        return ReadPkcs7(der);
    }

    static string ReadPkcs7(byte[] der)
    {
        if (X509Certificate2.GetCertContentType(der) != X509ContentType.Pkcs7)
            throw new InvalidDataException("Expected a PKCS7 collection");
        // Import accepts unsorted certificate sets. Check the actual DER before comparing IDs.
        var reader = new AsnReader(der, AsnEncodingRules.DER);
        var info = reader.ReadSequence();
        reader.ThrowIfNotEmpty();
        var explicitTag = new Asn1Tag(TagClass.ContextSpecific, 0, true);
        if (info.ReadObjectIdentifier() != "1.2.840.113549.1.7.2") throw new InvalidDataException("Expected SignedData");
        var wrapper = info.ReadSequence(explicitTag);
        info.ThrowIfNotEmpty();
        var signed = wrapper.ReadSequence();
        wrapper.ThrowIfNotEmpty();
        if (signed.ReadInteger() != 1) throw new InvalidDataException("Unexpected SignedData version");
        signed.ReadSetOf().ThrowIfNotEmpty();
        var content = signed.ReadSequence();
        if (content.ReadObjectIdentifier() != "1.2.840.113549.1.7.1") throw new InvalidDataException("Expected data");
        content.ThrowIfNotEmpty();
        if (signed.PeekTag().HasSameClassAndValue(explicitTag)) signed.ReadSetOf(explicitTag);
        signed.ReadSetOf().ThrowIfNotEmpty();
        signed.ThrowIfNotEmpty();
        var imported = new X509Certificate2Collection();
        try
        {
#pragma warning disable SYSLIB0057 // X509CertificateLoader has no PKCS7 collection loader.
            imported.Import(der);
#pragma warning restore SYSLIB0057
            return Ids(imported);
        }
        finally
        {
            foreach (var item in imported) item.Dispose();
        }
    }

    static Dictionary<string, string> Describe(X509Certificate2 c)
    {
        var spki = c.PublicKey.ExportSubjectPublicKeyInfo();
        var fields = new Dictionary<string, string>
        {
            ["DER"] = Convert.ToHexString(c.RawDataMemory.Span),
            ["PEM"] = Text(c.ExportCertificatePem()),
            ["Version"] = c.Version.ToString(),
            ["SignatureAlgorithm"] = c.SignatureAlgorithm.Value!,
            ["PublicKey.Oid"] = c.PublicKey.Oid.Value!,
            ["PublicKey.EncodedKeyValue"] = Convert.ToHexString(c.PublicKey.EncodedKeyValue.RawData),
            ["SPKI"] = Convert.ToHexString(spki),
            ["SPKI.PEM"] = Text(PemEncoding.WriteString("PUBLIC KEY", spki)),
            ["SPKI.SHA256"] = Convert.ToHexString(SHA256.HashData(spki)),
            ["SerialNumber"] = c.SerialNumber,
            ["SerialNumberBytes"] = Convert.ToHexString(c.SerialNumberBytes.Span),
            ["SHA256"] = c.GetCertHashString(HashAlgorithmName.SHA256),
            ["LegacyThumbprint"] = c.Thumbprint,
            ["NotBefore"] = new DateTimeOffset(c.NotBefore).ToUnixTimeSeconds().ToString(),
            ["NotAfter"] = new DateTimeOffset(c.NotAfter).ToUnixTimeSeconds().ToString(),
            ["Subject"] = Text(c.Subject),
            ["Issuer.SimpleName"] = Text(c.GetNameInfo(X509NameType.SimpleName, true)),
            ["Issuer"] = Text(c.Issuer)
        };
        if (c.PublicKey.EncodedParameters is { } parameters)
            fields.Add("PublicKey.EncodedParameters", Convert.ToHexString(parameters.RawData));
        using AsymmetricAlgorithm? publicKey = c.PublicKey.Oid.Value switch
        {
            "1.2.840.113549.1.1.1" => c.PublicKey.GetRSAPublicKey(),
            "1.2.840.10045.2.1" => c.PublicKey.GetECDsaPublicKey(),
            _ => null
        };
        if (publicKey != null) fields.Add("PublicKey.Size", publicKey.KeySize.ToString());
        foreach (var type in new[] { X509NameType.SimpleName, X509NameType.DnsName, X509NameType.EmailName, X509NameType.UrlName })
            fields.Add(type.ToString(), Text(c.GetNameInfo(type, false)));
        foreach (var ext in c.Extensions)
            fields.Add($"Extension.{ext.Oid!.Value}", $"{(ext.Critical ? 1 : 0)}:{Convert.ToHexString(ext.RawData)}");
        if (c.Extensions["2.5.29.19"] is X509BasicConstraintsExtension bc)
        {
            fields.Add("CA", bc.CertificateAuthority ? "1" : "0");
            if (bc.HasPathLengthConstraint) fields.Add("PathLength", bc.PathLengthConstraint.ToString());
        }
        if (c.Extensions["2.5.29.15"] is X509KeyUsageExtension ku)
            fields.Add("KeyUsage", ((int)ku.KeyUsages).ToString());
        if (c.Extensions["2.5.29.37"] is X509EnhancedKeyUsageExtension eku)
        {
            int index = 0;
            foreach (Oid oid in eku.EnhancedKeyUsages) fields.Add($"EKU.{index++}", oid.Value!);
        }
        if (c.Extensions["2.5.29.17"] is X509SubjectAlternativeNameExtension san)
        {
            int dns = 0, ip = 0;
            foreach (var name in san.EnumerateDnsNames()) fields.Add($"DNS.{dns++}", Text(name));
            foreach (var address in san.EnumerateIPAddresses())
                fields.Add($"IP.{ip++}", Convert.ToHexString(address.GetAddressBytes()));
        }
        if (c.Extensions["2.5.29.14"] is X509SubjectKeyIdentifierExtension ski)
            fields.Add("SKI", ski.SubjectKeyIdentifier!);
        if (c.Extensions["2.5.29.35"] is X509AuthorityKeyIdentifierExtension aki)
        {
            if (aki.KeyIdentifier is {} key) fields.Add("AKI", Convert.ToHexString(key.Span));
            if (aki.SerialNumber is {} serial) fields.Add("AKI.Serial", Convert.ToHexString(serial.Span));
            if (aki.RawIssuer is {} issuer) fields.Add("AKI.Issuer", Convert.ToHexString(issuer.Span));
            if (aki.NamedIssuer is {} name) fields.Add("AKI.Name", Text(name.Name));
        }
        return fields;
    }
}
