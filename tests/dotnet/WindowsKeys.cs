using System.Runtime.Versioning;

static partial class Checks
{
    public static void WindowsKeys(string executable)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Named CNG keys require Windows.");
        foreach (var profile in new[] { "rsa", "ec", "dotnet-ecdh", "agreement-only",
            "named-ecdsa", "named-ecdh", "secp256r1", "secp256k1", "p384" })
            CheckWindowsKey(executable, profile);
    }

    [SupportedOSPlatform("windows")]
    static byte[] PublicIdentity(CngKey key)
    {
        using AsymmetricAlgorithm algorithm = key.AlgorithmGroup == CngAlgorithmGroup.Rsa ? new RSACng(key)
            : key.AlgorithmGroup == CngAlgorithmGroup.ECDiffieHellman ? new ECDiffieHellmanCng(key)
            : new ECDsaCng(key);
        return algorithm.ExportSubjectPublicKeyInfo();
    }

    [SupportedOSPlatform("windows")]
    static void DeleteTestKey(string name, byte[] original)
    {
        var provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;
        const CngKeyOpenOptions options = CngKeyOpenOptions.Silent;
        if (!CngKey.Exists(name, provider, options)) return;
        using var key = CngKey.Open(name, provider, options);
        if (key.IsMachineKey || key.KeyName != name || !original.AsSpan().SequenceEqual(PublicIdentity(key)))
            throw new InvalidDataException($"Refusing to delete a different CurrentUser key: {name}");
        key.Delete();
        if (CngKey.Exists(name, provider, options)) throw new InvalidDataException($"Key still present: {name}");
    }

    [SupportedOSPlatform("windows")]
    static byte[] CreateWindowsKey(string profile, string name, CngProvider provider)
    {
        var algorithm = profile switch
        {
            "agreement-only" or "dotnet-ecdh" => CngAlgorithm.ECDiffieHellmanP256,
            "named-ecdh" => CngAlgorithm.ECDiffieHellman,
            "named-ecdsa" or "secp256r1" or "secp256k1" => CngAlgorithm.ECDsa,
            "p384" => CngAlgorithm.ECDsaP384,
            _ => throw new ArgumentException("Unknown CNG fixture", nameof(profile))
        };
        var parameters = new CngKeyCreationParameters
        {
            Provider = provider, ExportPolicy = CngExportPolicies.None,
            KeyUsage = profile == "agreement-only" ? CngKeyUsages.KeyAgreement : CngKeyUsages.Signing
        };
        if (algorithm == CngAlgorithm.ECDsa || algorithm == CngAlgorithm.ECDiffieHellman)
        {
            string curve = profile is "secp256r1" or "secp256k1" ? profile : "nistP256";
            parameters.Parameters.Add(new CngProperty("ECCCurveName", Encoding.Unicode.GetBytes(curve + '\0'),
                CngPropertyOptions.None));
        }
        using var key = CngKey.Create(algorithm, name, parameters);
        byte[]? original = null;
        try
        {
            original = PublicIdentity(key);
            return original;
        }
        finally
        {
            if (original == null) key.Delete();
        }
    }

    [SupportedOSPlatform("windows")]
    static void CheckWindowsKey(string executable, string profile)
    {
        string name = $"ssc-test-\u00e9-{Guid.NewGuid():N}";
        var provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;
        const CngKeyOpenOptions options = CngKeyOpenOptions.Silent;
        Console.WriteLine($"{profile}: disposable CurrentUser key {name}");
        byte[]? original = null;
        try
        {
            if (profile is not ("rsa" or "ec")) original = CreateWindowsKey(profile, name, provider);
            Probe.Run(executable, "windows-keys", [profile], probe =>
            {
                probe.Send("name", name);
                original ??= probe.ReadBytes("original");
                if (profile is "agreement-only" or "secp256k1" or "p384") return;
                var spki = probe.ReadBytes("spki");
                using var key = CngKey.Open(name, provider, options);
                bool rsa = profile == "rsa";
                var usage = rsa ? CngKeyUsages.Signing | CngKeyUsages.Decryption : CngKeyUsages.Signing;
                if (key.IsMachineKey || key.IsEphemeral || key.KeyName != name || key.KeyUsage != usage ||
                    key.ExportPolicy != CngExportPolicies.None || key.KeySize != (rsa ? 2048 : 256))
                    throw new InvalidDataException("Unexpected persisted key properties");
                using AsymmetricAlgorithm signer = rsa ? new RSACng(key) : new ECDsaCng(key);
                if (!spki.AsSpan().SequenceEqual(signer.ExportSubjectPublicKeyInfo()) ||
                    !spki.AsSpan().SequenceEqual(original))
                    throw new InvalidDataException("Reopened key changed");
                var data = RandomNumberGenerator.GetBytes(32);
                var hash = HashAlgorithmName.SHA256;
                var padding = RSASignaturePadding.Pss;
                const DSASignatureFormat der = DSASignatureFormat.Rfc3279DerSequence;
                probe.Send("challenge", data);
                probe.Send("signature", signer is RSA r ? r.SignData(data, hash, padding) :
                    ((ECDsa)signer).SignData(data, hash, der));
                var signature = probe.ReadBytes("signature");
                bool valid = signer is RSA verifier ? verifier.VerifyData(data, signature, hash, padding) :
                    ((ECDsa)signer).VerifyData(data, signature, hash, der);
                if (!valid) throw new InvalidDataException("Invalid SSC persisted signature");
                if (profile is "rsa" or "ec")
                {
                    var originalOid = PublicKey.CreateFromSubjectPublicKeyInfo(spki, out _).Oid.Value;
                    foreach (var field in new[] { "replacement", "cross-algorithm" })
                    {
                        probe.Read("deleted");
                        VerifyAbsent();
                        probe.Send("absent", name);
                        original = probe.ReadBytes(field);
                        var replacement = PublicKey.CreateFromSubjectPublicKeyInfo(original, out int read);
                        bool sameAlgorithm = replacement.Oid.Value == originalOid;
                        if (read != original.Length || sameAlgorithm != (field == "replacement"))
                            throw new InvalidDataException("Unexpected replacement algorithm");
                    }
                }
            });
            if (profile is "rsa" or "ec") VerifyAbsent();
        }
        finally
        {
            if (original != null) DeleteTestKey(name, original);
            else VerifyAbsent();
            Console.WriteLine($"{profile}: disposable CurrentUser key removed");
        }

        void VerifyAbsent()
        {
            if (CngKey.Exists(name, provider, options)) throw new InvalidDataException($"Key still present: {name}");
        }
    }
}
