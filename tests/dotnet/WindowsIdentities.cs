using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

static partial class Checks
{
    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern bool CertRegisterSystemStore(string name, uint flags, IntPtr info, IntPtr reserved);

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern bool CertUnregisterSystemStore(string name, uint flags);

    public static void WindowsIdentities(string executable)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Requires Windows certificate stores");
        foreach (var profile in new[] { "rsa", "ec" }) CheckWindowsIdentity(executable, profile);
    }

    [SupportedOSPlatform("windows")]
    static void CheckImportedIdentity(string executable, string profile, string format, string id, CngKey existing)
    {
        string container = $"ssc-{format}-{id}", rollback = container + "-rollback";
        if (format == "pem") container = container.PadRight(257, 'z') + "\U0001F30E";
        var provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;
        const CngKeyOpenOptions options = CngKeyOpenOptions.Silent;
        bool rsa = profile == "rsa";
        using AsymmetricAlgorithm signer = rsa ? RSA.Create(2048) : ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = signer is RSA r
            ? new CertificateRequest("CN=SSC import", r, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)
            : new CertificateRequest("CN=SSC import", (ECDsa)signer, HashAlgorithmName.SHA256);
        using var leaf = request.CreateSelfSigned(Identity.Start, Identity.Start.AddYears(1));
        var original = signer.ExportSubjectPublicKeyInfo();
        if (CngKey.Exists(container, provider, options) || CngKey.Exists(rollback, provider, options))
            throw new InvalidDataException("Expected fresh import names");
        try
        {
            Probe.Run(executable, "windows-identities", [$"{format}-{profile}"], probe =>
            {
                probe.Send("id", id);
                probe.Send("leaf", leaf.RawData);
                const string password = "SSC-import";
                if (format == "pfx")
                {
                    probe.Send("pfx", leaf.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, password));
                }
                else
                {
                    probe.Send("encrypted-pem", signer.ExportEncryptedPkcs8PrivateKeyPem(password,
                        new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000)));
                }
            });
            if (CngKey.Exists(rollback, provider, options)) throw new InvalidDataException("Orphaned rollback key");
            using var unchanged = CngKey.Open(existing.KeyName!, provider, options);
            if (!PublicIdentity(existing).AsSpan().SequenceEqual(PublicIdentity(unchanged)))
                throw new InvalidDataException("Import replaced the existing key");
            using var imported = CngKey.Open(container, provider, options);
            var usage = rsa ? CngKeyUsages.Signing | CngKeyUsages.Decryption : CngKeyUsages.Signing;
            if (imported.IsMachineKey || imported.IsEphemeral || imported.KeyUsage != usage ||
                imported.ExportPolicy != CngExportPolicies.None || !original.AsSpan().SequenceEqual(PublicIdentity(imported)))
                throw new InvalidDataException("Unexpected imported key properties");
            using var store = new X509Store("SSC-Test-" + id, StoreLocation.CurrentUser);
            store.Open(OpenFlags.OpenExistingOnly | OpenFlags.ReadWrite);
            using var installed = store.Certificates.Single();
            if (!installed.HasPrivateKey || !installed.RawDataMemory.Span.SequenceEqual(leaf.RawDataMemory.Span))
                throw new InvalidDataException("Unexpected imported certificate");
            var signed = new SignedCms(new ContentInfo("imported"u8.ToArray()));
            signed.ComputeSignature(new CmsSigner(installed) { IncludeOption = X509IncludeOption.EndCertOnly }, silent: true);
            signed.CheckSignature(verifySignatureOnly: true);
            store.Remove(installed);
        }
        finally
        {
            try { DeleteTestKey(rollback, original); }
            finally { DeleteTestKey(container, original); }
        }
    }

    [SupportedOSPlatform("windows")]
    static void CheckWindowsIdentity(string executable, string profile)
    {
        const uint currentUser = 0x10000, createNew = 0x2000, deleteStore = 0x10;
        string id = Guid.NewGuid().ToString("N");
        string name = "SSC-Test-" + id;
        string container = "ssc-identity-" + id;
        bool rsa = profile == "rsa";
        Console.WriteLine($"{profile}: disposable CurrentUser store {name} and key {container}");
        if (!CertRegisterSystemStore(name, currentUser | createNew, IntPtr.Zero, IntPtr.Zero))
            throw new Win32Exception(Marshal.GetLastPInvokeError(), $"Cannot create {name}");
        try
        {
            var parameters = new CngKeyCreationParameters
            {
                KeyUsage = CngKeyUsages.Signing, ExportPolicy = CngExportPolicies.None
            };
            if (rsa)
            {
                parameters.KeyUsage = CngKeyUsages.Signing | CngKeyUsages.Decryption;
                parameters.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(2048), CngPropertyOptions.None));
            }
            using var key = CngKey.Create(rsa ? CngAlgorithm.Rsa : CngAlgorithm.ECDsaP256, container, parameters);
            bool deleted = false;
            try
            {
                CheckImportedIdentity(executable, profile, "pfx", id, key);
                CheckImportedIdentity(executable, profile, "pem", id, key);
                Probe.Run(executable, "windows-identities", [profile], probe =>
                {
                    probe.Send("id", id);
                    using var leaf = X509CertificateLoader.LoadCertificate(probe.ReadBytes("certificate"));
                    using (var store = new X509Store(name, StoreLocation.CurrentUser))
                    {
                        store.Open(OpenFlags.OpenExistingOnly | OpenFlags.ReadWrite);
                        using var installed = store.Certificates.Single();
                        if (!installed.HasPrivateKey || !installed.RawDataMemory.Span.SequenceEqual(leaf.RawDataMemory.Span))
                            throw new InvalidDataException("Missing SSC identity");
                        using AsymmetricAlgorithm signer = rsa ? installed.GetRSAPrivateKey()! : installed.GetECDsaPrivateKey()!;
                        if (!signer.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(PublicIdentity(key)))
                            throw new InvalidDataException("Unexpected installed key");
                        var signed = new SignedCms(new ContentInfo("installed"u8.ToArray()));
                        signed.ComputeSignature(new CmsSigner(installed) { IncludeOption = X509IncludeOption.EndCertOnly }, silent: true);
                        signed.CheckSignature(verifySignatureOnly: true);
                        store.Remove(installed);
                        using var associated = signer is RSA r ? leaf.CopyWithPrivateKey(r) : leaf.CopyWithPrivateKey((ECDsa)signer);
                        store.Add(associated);
                    }
                    var challenge = RandomNumberGenerator.GetBytes(32);
                    probe.Send("challenge", challenge);
                    var signature = probe.ReadBytes("signature");
                    using AsymmetricAlgorithm verifier = rsa ? leaf.GetRSAPublicKey()! : leaf.GetECDsaPublicKey()!;
                    bool valid = verifier is RSA publicRsa
                        ? publicRsa.VerifyData(challenge, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)
                        : ((ECDsa)verifier).VerifyData(challenge, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
                    if (!valid) throw new InvalidDataException("Invalid signature after removal");
                    using var empty = new X509Store(name, StoreLocation.CurrentUser);
                    empty.Open(OpenFlags.OpenExistingOnly | OpenFlags.ReadOnly);
                    if (empty.Certificates.Count != 0 || !CngKey.Exists(container))
                        throw new InvalidDataException("Removal must leave an empty store and the existing key");
                    key.Delete();
                    deleted = true;
                    probe.Send("key-deleted", id);
                });
            }
            finally
            {
                if (!deleted) key.Delete();
                if (CngKey.Exists(container)) throw new InvalidDataException($"Key cleanup failed: {container}");
            }
        }
        finally
        {
            if (!CertUnregisterSystemStore(name, currentUser | deleteStore))
                throw new Win32Exception(Marshal.GetLastPInvokeError(), $"Cannot delete {name}");
            using var removed = new X509Store(name, StoreLocation.CurrentUser);
            try
            {
                removed.Open(OpenFlags.OpenExistingOnly | OpenFlags.ReadOnly);
                throw new InvalidDataException($"Store still exists: {name}");
            }
            catch (CryptographicException e) when ((uint)e.HResult is 0x80070002 or 0x80092004) { }
            Console.WriteLine($"{profile}: verified removal of {name}");
        }
    }
}
