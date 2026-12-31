static partial class Checks
{
    static byte[] ReadIdentityFiles(Probe probe, X509Certificate2 leaf, string password)
    {
        var directory = Directory.CreateTempSubdirectory("ssc-\u00e9-");
        string pfx = Path.Combine(directory.FullName, "leaf.pfx");
        string pem = Path.Combine(directory.FullName, "leaf.pem");
        try
        {
            probe.Send("file-directory", directory.FullName);
            var encoded = probe.ReadBytes("pfx");
            foreach (string file in new[] { pfx, pem })
            {
                if (OperatingSystem.IsWindows())
                {
                    var acl = new FileInfo(file).GetAccessControl();
                    var rules = acl.GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier));
                    if (!acl.AreAccessRulesProtected || rules.Count != 1 || rules[0]?.IdentityReference.Value != "S-1-3-4")
                        throw new InvalidDataException("Expected a protected OWNER RIGHTS ACL");
                }
                else if (File.GetUnixFileMode(file) != (UnixFileMode.UserRead | UnixFileMode.UserWrite))
                    throw new InvalidDataException("Expected owner-only identity file permissions");
            }
            using var fromPfx = X509CertificateLoader.LoadPkcs12FromFile(pfx, null, X509KeyStorageFlags.EphemeralKeySet);
            using var fromPem = X509Certificate2.CreateFromEncryptedPemFile(pem, password);
            foreach (var loaded in new[] { fromPfx, fromPem })
            {
                if (!loaded.HasPrivateKey || !loaded.RawDataMemory.Span.SequenceEqual(leaf.RawDataMemory.Span))
                    throw new InvalidDataException("Unexpected SSC identity file");
                var signed = new SignedCms(new ContentInfo("identity file"u8.ToArray()));
                signed.ComputeSignature(new CmsSigner(loaded) { IncludeOption = X509IncludeOption.EndCertOnly }, silent: true);
                signed.CheckSignature(verifySignatureOnly: true);
            }
            return encoded;
        }
        finally
        {
            File.Delete(pfx);
            File.Delete(pem);
            directory.Delete();
        }
    }

    static void Pkcs12(Probe probe, Identity fixture)
    {
        var issuer = fixture.Certificate;
        var signer = fixture.Signer;
        using var leaf = fixture.IssueLeaf(probe);
        const string password = "SSC-\u00e9";
        var source = new X509Certificate2Collection { issuer, leaf };
        var outgoing = source.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, password);
        probe.Send("pfx", outgoing);
        var encoded = ReadIdentityFiles(probe, leaf, password);
        var info = Pkcs12Info.Decode(encoded, out int consumed);
        if (consumed != encoded.Length || !info.VerifyMac(password))
            throw new InvalidDataException("Invalid SSC PFX MAC");
        var loaded = X509CertificateLoader.LoadPkcs12Collection(encoded, password, X509KeyStorageFlags.EphemeralKeySet);
        using var identity = loaded.Single(c => c.HasPrivateKey);
        using var extra = loaded.Single(c => !c.HasPrivateKey);
        if (!identity.RawDataMemory.Span.SequenceEqual(leaf.RawDataMemory.Span) ||
            !extra.RawDataMemory.Span.SequenceEqual(issuer.RawDataMemory.Span))
            throw new InvalidDataException("Unexpected SSC PFX association");
        var message = new SignedCms(new ContentInfo("PFX"u8.ToArray()));
        message.ComputeSignature(new CmsSigner(identity) { IncludeOption = X509IncludeOption.EndCertOnly }, silent: true);
        message.CheckSignature(verifySignatureOnly: true);

        var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 71);
        foreach (var kind in new[] { "limits", "mismatch", "multiple", "legacy", "sha1-mac" })
        {
            var safe = new Pkcs12SafeContents();
            safe.AddCertificate(kind == "mismatch" ? leaf : issuer);
            safe.AddShroudedKey(signer, password, kind == "legacy" ?
                new PbeParameters(PbeEncryptionAlgorithm.TripleDes3KeyPkcs12, HashAlgorithmName.SHA1, 71) : pbe);
            if (kind == "multiple") safe.AddShroudedKey(signer, password, pbe);
            var builder = new Pkcs12Builder();
            builder.AddSafeContentsEncrypted(safe, password,
                new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 37));
            builder.SealWithMac(password, kind == "sha1-mac" ? HashAlgorithmName.SHA1 : HashAlgorithmName.SHA256, 29);
            probe.Send(kind, builder.Encode());
        }
        if (signer is ECDsa)
        {
            foreach (string? macPassword in new string?[] { null, "" })
            {
                var safe = new Pkcs12SafeContents();
                safe.AddCertificate(issuer);
                safe.AddShroudedKey(signer, "", pbe);
                var builder = new Pkcs12Builder();
                builder.AddSafeContentsUnencrypted(safe);
                builder.SealWithMac(macPassword, HashAlgorithmName.SHA256, 29);
                var data = builder.Encode();
                var mac = Pkcs12Info.Decode(data, out _);
                if (mac.VerifyMac("") != (macPassword != null) || mac.VerifyMac((string?)null) != (macPassword == null))
                    throw new InvalidDataException("Unexpected PKCS#12 password representation");
                using var imported = X509CertificateLoader.LoadPkcs12(data, "", X509KeyStorageFlags.EphemeralKeySet);
                if (!imported.HasPrivateKey) throw new InvalidDataException("Missing .NET empty-password identity");
                probe.Send(macPassword == null ? "null" : "empty", data);
            }
            foreach (var kind in new[] { "machine-key", "multi-key", "multi-cert" })
            {
                var safe = new Pkcs12SafeContents();
                var certificate = safe.AddCertificate(issuer);
                var key = safe.AddShroudedKey(signer, password, pbe);
                bool marker = kind == "machine-key";
                var oid = new Oid(marker ? "1.3.6.1.4.1.311.17.2" : "1.2.840.113549.1.9.21");
                var values = new AsnEncodedDataCollection();
                if (!marker)
                {
                    values.Add(new AsnEncodedData(oid, new byte[] { 4, 1, 1 }));
                    values.Add(new AsnEncodedData(oid, new byte[] { 4, 1, 2 }));
                }
                Pkcs12SafeBag bag = kind == "multi-cert" ? certificate : key;
                bag.Attributes.Add(new CryptographicAttributeObject(oid, values));
                var builder = new Pkcs12Builder();
                builder.AddSafeContentsUnencrypted(safe);
                builder.SealWithMac(password, HashAlgorithmName.SHA256, 29);
                var data = builder.Encode();
                try
                {
                    using var imported = X509CertificateLoader.LoadPkcs12(data, password, X509KeyStorageFlags.EphemeralKeySet);
                    if (!marker || !imported.HasPrivateKey) throw new InvalidDataException("Unexpected .NET PFX attributes");
                }
                catch (Pkcs12LoadLimitExceededException) when (!marker) { }
                probe.Send(kind, data);
            }
            using var other = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            var request = new CertificateRequest("CN=Unsupported curve", other, HashAlgorithmName.SHA384);
            var start = DateTimeOffset.UnixEpoch.AddYears(55);
            using var p384 = request.CreateSelfSigned(start, start.AddYears(1));
            probe.Send("p384", p384.ExportPkcs12(pbe, password));
        }
    }
}
