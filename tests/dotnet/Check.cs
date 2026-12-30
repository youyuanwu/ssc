#:property TargetFramework=net11.0
#:package System.Security.Cryptography.Pkcs@11.0.1
using System.Diagnostics;
using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;

if (args.Length < 2)
{
    Console.Error.WriteLine("Usage: dotnet run --file Check.cs -- <ssc_dotnet_probe> <public-certificate> [...] | --windows-stores");
    return 2;
}

Console.WriteLine($"{RuntimeInformation.FrameworkDescription} on {RuntimeInformation.OSDescription}");
if (args.Length == 2 && args[1] == "--windows-stores") return CheckStores(args[0]);

int failures = 0;
CheckEnveloped(args[0]);
CheckSignatures(args[0], "rsa");
CheckSignatures(args[0], "pkcs1");
CheckSignatures(args[0], "ec");
foreach (string path in args.Skip(1))
{
    using var cert = X509CertificateLoader.LoadCertificateFromFile(path);
    var expected = Describe(cert);
    var start = new ProcessStartInfo(Path.GetFullPath(args[0]))
    {
        UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardInput = true,
        StandardInputEncoding = new UTF8Encoding(false), ArgumentList = { "--exchange", path }
    };
    var collection = new X509Certificate2Collection(cert);
    string bundle, pkcs7;
    try
    {
        foreach (string other in args.Skip(1))
        {
            if (other == path) continue;
            var candidate = X509CertificateLoader.LoadCertificateFromFile(other);
            if (collection.Any(c => c.RawDataMemory.Span.SequenceEqual(candidate.RawDataMemory.Span)))
            {
                candidate.Dispose();
                continue;
            }
            collection.Add(candidate);
            start.ArgumentList.Add(other);
        }
        expected.Add("Find.Thumbprint", Ids(collection.FindByThumbprint(HashAlgorithmName.SHA256, expected["SHA256"])));
        expected.Add("Find.LegacyThumbprint", Ids(collection.FindByThumbprint(HashAlgorithmName.SHA1, cert.Thumbprint)));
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
    using var probe = Process.Start(start) ?? throw new InvalidOperationException("Cannot start SSC probe");
    probe.StandardInput.Write(bundle);
    probe.StandardInput.Write('\0');
    probe.StandardInput.Write(pkcs7);
    probe.StandardInput.Close();
    var providers = new Dictionary<string, Dictionary<string, string>>();
    Dictionary<string, string>? actual = null;
    while (probe.StandardOutput.ReadLine() is string line)
    {
        var parts = line.Split('=', 2);
        if (parts.Length != 2) throw new InvalidDataException($"Invalid probe line: {line}");
        if (parts[0] == "provider")
        {
            actual = new();
            providers.Add(parts[1], actual);
        }
        else if (actual != null) actual.Add(parts[0], parts[0] switch
        {
            "Pkcs7.Export" => ReadPkcs7(Convert.FromHexString(parts[1])),
            "Pkcs7.ExportPem" => ReadPkcs7Pem(Encoding.ASCII.GetString(Convert.FromHexString(parts[1]))),
            _ => parts[1]
        });
        else throw new InvalidDataException("Missing provider label");
    }
    probe.WaitForExit();
    if (probe.ExitCode != 0 || providers.Count == 0)
    {
        Console.Error.WriteLine($"{path}: SSC probe failed (exit {probe.ExitCode})");
        return 1;
    }
    foreach (var (provider, fields) in providers)
    {
        int before = failures;
        foreach (var key in expected.Keys.Union(fields.Keys))
        {
            var reference = expected.GetValueOrDefault(key);
            var observed = fields.GetValueOrDefault(key);
            if (reference == observed) continue;
            Console.Error.WriteLine($"{path} ({provider}) {key}: .NET={Preview(reference)}, SSC={Preview(observed)}");
            failures++;
        }
        if (before == failures) Console.WriteLine($"{path} ({provider}): {expected.Count} fields matched");
    }
}
return failures == 0 ? 0 : 1;

static void CheckEnveloped(string executable)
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
    using var probe = Process.Start(new ProcessStartInfo(Path.GetFullPath(executable))
    {
        UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardInput = true,
        StandardInputEncoding = new UTF8Encoding(false),
        ArgumentList = { "--cms", Encode(data, issuer, padding), Encode(data, ski, padding), Encode([], issuer, padding),
            Encode(data, issuer, RSAEncryptionPadding.Pkcs1), Encode(data, issuer, RSAEncryptionPadding.OaepSHA1) }
    }) ?? throw new InvalidOperationException("Cannot start SSC CMS probe");
    probe.StandardInput.Write(cert.ExportCertificatePem() + '\0');
    probe.StandardInput.Write(other.ExportCertificatePem() + '\0');
    probe.StandardInput.Write(key.ExportPkcs8PrivateKeyPem() + '\0');
    probe.StandardInput.Write(otherKey.ExportPkcs8PrivateKeyPem() + '\0');
    probe.StandardInput.Close();
    int count = 0;
    while (probe.StandardOutput.ReadLine() is string provider)
    {
        foreach (var (id, expected) in new[] { (issuer, data), (ski, data), (issuer, Array.Empty<byte>()) })
        {
            var encoded = Convert.FromHexString(probe.StandardOutput.ReadLine() ??
                throw new InvalidDataException("Missing SSC CMS envelope"));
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
        count++;
        Console.WriteLine($"cms ({provider}): RSA-OAEP SHA-256 and AES-256-CBC verified both ways");
    }
    probe.WaitForExit();
    if (probe.ExitCode != 0 || count == 0) throw new InvalidDataException("SSC CMS probe failed");
}

static void CheckSignedCms(Process probe, X509Certificate2 cert, byte[] issued, string profile)
{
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
        probe.StandardInput.Write(Convert.ToHexString(outgoing.Encode()) + '\0');
        probe.StandardInput.Flush();
        var incoming = detached ? new SignedCms(new ContentInfo(data), true) : new SignedCms();
        incoming.Decode(Convert.FromHexString(probe.StandardOutput.ReadLine() ??
            throw new InvalidDataException("Missing SSC SignedData")));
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
        probe.StandardInput.Write(Convert.ToHexString(unsupported.Encode()) + '\0');
        signer.IncludeOption = X509IncludeOption.EndCertOnly;
        unsupported.ComputeSignature(signer, silent: true);
        probe.StandardInput.Write(Convert.ToHexString(unsupported.Encode()) + '\0');
        probe.StandardInput.Flush();
    }
}

static void CheckPkcs12(Process probe, X509Certificate2 issuer, X509Certificate2 leaf, AsymmetricAlgorithm signer)
{
    const string password = "SSC-\u00e9";
    var source = new X509Certificate2Collection { issuer, leaf };
    var outgoing = source.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, password);
    probe.StandardInput.Write(Convert.ToHexString(outgoing) + '\0');
    probe.StandardInput.Flush();
    var encoded = Convert.FromHexString(probe.StandardOutput.ReadLine() ??
        throw new InvalidDataException("Missing SSC PFX"));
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
        probe.StandardInput.Write(Convert.ToHexString(builder.Encode()) + '\0');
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
            probe.StandardInput.Write(Convert.ToHexString(data) + '\0');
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
            probe.StandardInput.Write(Convert.ToHexString(data) + '\0');
        }
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var request = new CertificateRequest("CN=Unsupported curve", other, HashAlgorithmName.SHA384);
        var start = DateTimeOffset.UnixEpoch.AddYears(55);
        using var p384 = request.CreateSelfSigned(start, start.AddYears(1));
        probe.StandardInput.Write(Convert.ToHexString(p384.ExportPkcs12(pbe, password)) + '\0');
    }
    probe.StandardInput.Flush();
}

static void CheckSignatures(string executable, string profile)
{
    bool rsa = profile != "ec";
    var padding = profile == "pkcs1" ? RSASignaturePadding.Pkcs1 : RSASignaturePadding.Pss;
    byte[] data = "SSC\0signatures"u8.ToArray();
    var hash = HashAlgorithmName.SHA256;
    const DSASignatureFormat der = DSASignatureFormat.Rfc3279DerSequence;
    using AsymmetricAlgorithm signer = rsa ? RSA.Create(2048) : ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var request = signer is RSA r
        ? new CertificateRequest("CN=SSC RSA", r, hash, padding)
        : new CertificateRequest("CN=SSC EC", (ECDsa)signer, hash);
    var start = DateTimeOffset.UnixEpoch.AddYears(55);
    using var cert = request.CreateSelfSigned(start, start.AddYears(1));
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
    using var probe = Process.Start(new ProcessStartInfo(Path.GetFullPath(executable))
    {
        UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardInput = true,
        StandardInputEncoding = new UTF8Encoding(false),
        ArgumentList = { "--signature", profile, Convert.ToHexString(signature) }
    }) ?? throw new InvalidOperationException("Cannot start SSC signature probe");
    var generator = signer is RSA issuer
        ? X509SignatureGenerator.CreateForRSA(issuer, padding)
        : X509SignatureGenerator.CreateForECDsa((ECDsa)signer);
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
    probe.StandardInput.Write(certPem + '\0');
    probe.StandardInput.Write(keyPem.Insert(keyPem.IndexOf('\n') + 5, " \t\r\n") + '\0');
    probe.StandardInput.Write(legacy + '\0');
    probe.StandardInput.Write(combined + '\0');
    probe.StandardInput.Write(encrypted + '\0');
    probe.StandardInput.Flush();
    int count = 0;
    while (probe.StandardOutput.ReadLine() is string line)
    {
        var fields = line.Split(':');
        if (fields.Length != 2) throw new InvalidDataException("Invalid SSC public key response");
        byte[] spki = Convert.FromHexString(fields[1]);
        var subjectKey = PublicKey.CreateFromSubjectPublicKeyInfo(spki, out int read);
        var leafRequest = new CertificateRequest(new X500DistinguishedName("CN=SSC subject"), subjectKey, hash);
        using var leaf = leafRequest.Create(cert.SubjectName, generator, start, start.AddYears(1), new byte[] { (byte)(count + 1) });
        using AsymmetricAlgorithm verifier = rsa ? leaf.GetRSAPublicKey()! : leaf.GetECDsaPublicKey()!;
        if (leaf.HasPrivateKey || read != spki.Length || !spki.AsSpan().SequenceEqual(verifier.ExportSubjectPublicKeyInfo()))
            throw new InvalidDataException("SSC SPKI did not round-trip");
        probe.StandardInput.Write(leaf.ExportCertificatePem() + '\0');
        probe.StandardInput.Flush();
        byte[] signed = Convert.FromHexString(probe.StandardOutput.ReadLine() ?? throw new InvalidDataException("Missing SSC signature"));
        bool Verify(byte[] message) => verifier is RSA key
            ? key.VerifyData(message, signed, hash, padding)
            : ((ECDsa)verifier).VerifyData(message, signed, hash, der);
        if (!Verify(data) || Verify([])) throw new InvalidDataException("Invalid SSC signature result");
        byte[] wrapped = Convert.FromHexString(probe.StandardOutput.ReadLine() ?? throw new InvalidDataException("Missing encrypted PKCS#8"));
        using AsymmetricAlgorithm restored = rsa ? RSA.Create() : ECDsa.Create();
        restored.ImportEncryptedPkcs8PrivateKey(password, wrapped, out int consumed);
        if (consumed != wrapped.Length || !spki.AsSpan().SequenceEqual(restored.ExportSubjectPublicKeyInfo()))
            throw new InvalidDataException("Encrypted SSC key did not round-trip");
        byte[] issued = Convert.FromHexString(probe.StandardOutput.ReadLine() ?? throw new InvalidDataException("Missing self-signed certificate"));
        CheckSelfSigned(issued, restored, start, padding);
        CheckSignedCms(probe, cert, issued, profile);
        CheckPkcs12(probe, cert, leaf, signer);
        Console.WriteLine($"{profile} ({fields[0]}): self-signed certificate verified; encrypted PKCS#8, PFX, signatures and attached/detached SignedCms verified both ways");
        count++;
    }
    probe.WaitForExit();
    probe.StandardInput.Close();
    if (probe.ExitCode != 0 || count == 0) throw new InvalidDataException($"SSC {profile} signature probe failed");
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

static int CheckStores(string executable)
{
    if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows stores require Windows.");
    var start = new ProcessStartInfo(Path.GetFullPath(executable))
    {
        UseShellExecute = false, RedirectStandardOutput = true, ArgumentList = { "--windows-stores" }
    };
    using var probe = Process.Start(start) ?? throw new InvalidOperationException("Cannot start SSC probe");
    var output = probe.StandardOutput.ReadToEnd();
    probe.WaitForExit();
    if (probe.ExitCode != 0) return 1;
    using var lines = new StringReader(output);
    foreach (var location in new[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine })
    foreach (var name in new[] { StoreName.Root, StoreName.CertificateAuthority })
    {
        using var store = new X509Store(name, location);
        store.Open(OpenFlags.OpenExistingOnly | OpenFlags.ReadOnly);
        var snapshot = store.Certificates;
        try
        {
            var all = Ids(snapshot);
            var digest = Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(all)));
            int hits = snapshot.Count == 0 ? 0 : snapshot.FindByThumbprint(HashAlgorithmName.SHA256, all[..64]).Count;
            if (lines.ReadLine() != $"{location}.{name}={snapshot.Count}:{digest}:{hits}")
            {
                Console.Error.WriteLine($"{location}.{name}: enumeration or thumbprint search differed");
                return 1;
            }
            Console.WriteLine($"{location}.{name}: {snapshot.Count} certificates and thumbprint search matched");
        }
        finally
        {
            foreach (var cert in snapshot) cert.Dispose();
        }
    }
    if (lines.ReadLine() != null) throw new InvalidDataException("Unexpected store probe output");
    return 0;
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
