static partial class Checks
{
    static X509Extension Policies(string extension, string purpose, bool qualifier = false)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.PushSequence();
        writer.PushSequence();
        writer.WriteObjectIdentifier(purpose);
        if (qualifier)
        {
            // .NET treats the optional qualifier as opaque, even for a known qualifier OID.
            writer.PushSequence();
            writer.PushSequence();
            writer.WriteObjectIdentifier("1.3.6.1.5.5.7.2.1");
            writer.WriteCharacterString(UniversalTagNumber.UTF8String, "informational");
            writer.PopSequence();
            writer.PopSequence();
        }
        writer.PopSequence();
        writer.PopSequence();
        return new X509Extension(extension, writer.Encode(), false);
    }

    public static void Chains(string executable)
    {
        var start = new DateTimeOffset(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var from = start.AddYears(-1);
        var until = start.AddYears(1);
        static CertificateRequest Request(string name, RSA key, int? pathLength, X509KeyUsageFlags? usage = null)
        {
            var request = new CertificateRequest("CN=SSC " + name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(pathLength.HasValue,
                pathLength.HasValue, pathLength ?? 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(usage ?? (pathLength.HasValue
                ? X509KeyUsageFlags.KeyCertSign : X509KeyUsageFlags.DigitalSignature), true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            return request;
        }
        using var rootKey = RSA.Create(2048);
        using var root = Request("Root", rootKey, 2).CreateSelfSigned(from, until);
        using var limited = Request("Root", rootKey, 0).CreateSelfSigned(from, until);
        using var issuerKey = RSA.Create(2048);
        using var issuer = Request("Issuer", issuerKey, 1).Create(root, from, until, new byte[] { 1 });
        using var signer = issuer.CopyWithPrivateKey(issuerKey);
        using var leafKey = RSA.Create(2048);
        using var leaf = Request("Leaf", leafKey, null).Create(signer, start, start.AddDays(1), new byte[] { 2 });
        var corrupt = leaf.RawData;
        corrupt[^1] ^= 1;
        using var invalid = X509CertificateLoader.LoadCertificate(corrupt);
        using var lowerKey = RSA.Create(2048);
        using var lower = Request("Lower", lowerKey, 0).Create(signer, from, until, new byte[] { 3 });
        using var lowerSigner = lower.CopyWithPrivateKey(lowerKey);
        using var deepLeaf = Request("Deep", leafKey, null).Create(lowerSigner, start, start.AddDays(1), new byte[] { 4 });
        using var wrongUsage = Request("Issuer", issuerKey, 1, X509KeyUsageFlags.DigitalSignature)
            .Create(root, from, until, new byte[] { 5 });
        using var previousKey = RSA.Create(2048);
        using var previous = Request("Issuer", previousKey, 1).Create(root, from, until, new byte[] { 6 });
        var keyed = Request("Keyed", leafKey, null);
        keyed.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false));
        using var keyedLeaf = keyed.Create(signer, start, start.AddDays(1), new byte[] { 7 });
        using var unrelated = Request("Unrelated", previousKey, 0).CreateSelfSigned(from, until);

        void Check(Probe probe, string? systemCase = null)
        {
            var policy = new X509ChainPolicy();
            policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            policy.RevocationMode = X509RevocationMode.NoCheck;
            policy.DisableCertificateDownloads = true;
            policy.VerificationTime = start.AddHours(12).UtcDateTime;
            void SendStore(string field, X509Certificate2Collection store)
            {
                foreach (var cert in store) probe.Send(field, cert.RawData);
                probe.Send(field, "");
            }
            bool Compare(string label, X509Certificate2 target, X509ChainStatusFlags expected,
                (X509ChainStatusFlags Status, int Depth, X509Certificate2? Issuer)? openssl = null,
                bool useDefaultBundle = false, X509Certificate2? systemIssuer = null, string[]? purposes = null,
                bool ambiguousAnchors = false)
            {
                using var chain = new X509Chain { ChainPolicy = policy.Clone() };
                foreach (var id in purposes ?? []) chain.ChainPolicy.ApplicationPolicy.Add(new Oid(id));
                bool trusted = chain.Build(target);
                var status = chain.ChainStatus.Aggregate(X509ChainStatusFlags.NoError, (s, x) => s | x.Status);
                var timestamp = new DateTimeOffset(policy.VerificationTime).ToUnixTimeSeconds();
                probe.Send("verification-time", timestamp.ToString(System.Globalization.CultureInfo.InvariantCulture));
                bool reference = ambiguousAnchors && probe.Provider == "openssl";
                probe.Send("trust-mode", reference ? "AnchorRollover" : useDefaultBundle ? "System" : policy.TrustMode.ToString());
                foreach (Oid purpose in chain.ChainPolicy.ApplicationPolicy) probe.Send("application-policy", purpose.Value!);
                probe.Send("application-policy", "");
                if (useDefaultBundle) probe.Send("root", "");
                else SendStore("root", policy.CustomTrustStore);
                if (systemIssuer == null) SendStore("extra", policy.ExtraStore);
                else SendStore("extra", new X509Certificate2Collection(systemIssuer));
                probe.Send("leaf", target.RawData);
                if (reference)
                {
                    var verdict = probe.Read("openssl-trusted") switch
                    {
                        "1" => X509ChainStatusFlags.NoError,
                        "0" => X509ChainStatusFlags.UntrustedRoot,
                        _ => throw new InvalidDataException($"{label}: invalid OpenSSL reference verdict")
                    };
                    openssl = (verdict, 0, null);
                }
                var actualTrusted = probe.Read("trusted");
                var actual = (X509ChainStatusFlags)uint.Parse(probe.Read("status"));
                int count = int.Parse(probe.Read("count"));
                var managedExpected = OperatingSystem.IsWindows() ? expected : openssl?.Status ?? expected;
                var nativeExpected = probe.Provider == "openssl" ? openssl?.Status ?? expected : expected;
                if (trusted != (managedExpected == 0) || status != managedExpected ||
                    actualTrusted != (nativeExpected == 0 ? "1" : "0") || actual != nativeExpected ||
                    count != chain.ChainElements.Count)
                    throw new InvalidDataException($"{label}: .NET {trusted}/{status}/{chain.ChainElements.Count}, " +
                        $"SSC {actualTrusted}/{actual}/{count}");
                for (int i = 0; i < count; ++i)
                {
                    var element = chain.ChainElements[i];
                    var der = probe.ReadBytes("certificate");
                    var flags = (X509ChainStatusFlags)uint.Parse(probe.Read("element-status"));
                    var expectedCert = element.Certificate;
                    var expectedFlags = element.ChainElementStatus.Aggregate(X509ChainStatusFlags.NoError, (s, x) => s | x.Status);
                    if (probe.Provider == "openssl")
                    {
                        // Crypt32 reports PartialChain only on the path; OpenSSL identifies the last element.
                        if (expected.HasFlag(X509ChainStatusFlags.PartialChain) && i == count - 1)
                            expectedFlags |= X509ChainStatusFlags.PartialChain;
                        if (openssl is { } alternate)
                        {
                            if (i == 1 && alternate.Issuer != null) expectedCert = alternate.Issuer;
                            expectedFlags = i == alternate.Depth ? alternate.Status : X509ChainStatusFlags.NoError;
                        }
                    }
                    if (!der.SequenceEqual(expectedCert.RawData) || expectedFlags != flags)
                        throw new InvalidDataException($"{label} depth {i}: expected {expectedFlags}, SSC {flags}");
                }
                return actualTrusted == "1";
            }
            if (systemCase != null)
            {
                if (probe.Provider == "openssl")
                {
                    policy.ExtraStore.Add(issuer);
                    if (systemCase == "empty paths")
                    {
                        Compare(systemCase, leaf, X509ChainStatusFlags.PartialChain, useDefaultBundle: true);
                    }
                    else
                    {
                        policy.CustomTrustStore.Add(root);
                        policy.ExtraStore.Add(lower);
                        Compare(systemCase, deepLeaf, X509ChainStatusFlags.NoError, useDefaultBundle: true, systemIssuer: issuer);
                    }
                }
                probe.Send("verification-time", "");
                return;
            }
            policy.CustomTrustStore.Add(root);
            Compare("missing issuer", leaf, X509ChainStatusFlags.PartialChain);
            policy.ExtraStore.Add(issuer);
            Compare("trusted", leaf, X509ChainStatusFlags.NoError);
            CheckApplications();
            if (probe.Provider == "openssl")
            {
                // Only the native child sees the default CA file. .NET uses the same root explicitly.
                Compare("OpenSSL system trust", leaf, X509ChainStatusFlags.NoError, useDefaultBundle: true);
            }
            Compare("signature", invalid, X509ChainStatusFlags.NotSignatureValid);
            policy.VerificationTime = start.AddSeconds(-1).UtcDateTime;
            Compare("early", leaf, X509ChainStatusFlags.NotTimeValid);
            policy.VerificationTime = start.AddDays(1).AddSeconds(1).UtcDateTime;
            Compare("expired", leaf, X509ChainStatusFlags.NotTimeValid);
            policy.VerificationTime = start.AddHours(12).UtcDateTime;
            policy.CustomTrustStore.Add(lower);
            Compare("interleaved issuer stores", deepLeaf, X509ChainStatusFlags.NoError);
            policy.ExtraStore.Add(lower);
            Compare("duplicate lower issuer", deepLeaf, X509ChainStatusFlags.NoError);
            policy.CustomTrustStore.Remove(lower);
            policy.ExtraStore.Clear();
            policy.ExtraStore.Add(previous);
            policy.ExtraStore.Add(issuer);
            Compare("rotation with authority key identifier", keyedLeaf, X509ChainStatusFlags.NoError);
            Compare("rotation without AKI, previous issuer first", leaf, X509ChainStatusFlags.NoError,
                (X509ChainStatusFlags.NotSignatureValid, 0, previous));
            policy.ExtraStore.Clear();
            policy.ExtraStore.Add(issuer);
            policy.ExtraStore.Add(previous);
            Compare("rotation without AKI, current issuer first", leaf, X509ChainStatusFlags.NoError);
            policy.ExtraStore.Clear();
            policy.ExtraStore.Add(wrongUsage);
            Compare("missing keyCertSign", leaf, X509ChainStatusFlags.NotValidForUsage,
                (X509ChainStatusFlags.InvalidBasicConstraints, 1, null));
            policy.ExtraStore.Clear();
            policy.ExtraStore.Add(issuer);
            policy.CustomTrustStore.Clear();
            policy.CustomTrustStore.Add(limited);
            Compare("path length", leaf, X509ChainStatusFlags.InvalidBasicConstraints);
            policy.CustomTrustStore.Clear();
            policy.CustomTrustStore.Add(issuer);
            Compare("intermediate is not a root", leaf, X509ChainStatusFlags.PartialChain);
            policy.CustomTrustStore.Clear();
            policy.ExtraStore.Add(root);
            Compare("untrusted", leaf, X509ChainStatusFlags.UntrustedRoot);
            policy.ExtraStore.Clear();
            CheckAnchorRollover();
            policy.TrustMode = X509ChainTrustMode.System;
            policy.ExtraStore.Add(unrelated);
            Compare("system rejects extra root", unrelated, X509ChainStatusFlags.UntrustedRoot);
            probe.Send("verification-time", "");

            void CheckAnchorRollover()
            {
                const X509ChainStatusFlags ok = X509ChainStatusFlags.NoError, rejected = X509ChainStatusFlags.UntrustedRoot;
                X509Certificate2 Anchor(string name, RSA key, bool withAki, int days)
                {
                    var request = Request(name, key, null);
                    if (withAki)
                    {
                        var ski = request.CertificateExtensions.OfType<X509SubjectKeyIdentifierExtension>().Single();
                        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(ski));
                    }
                    using var identity = request.CreateSelfSigned(from, until.AddDays(days));
                    return X509CertificateLoader.LoadCertificate(identity.RawData);
                }

                foreach (bool withAki in new[] { false, true })
                {
                    using var original = Anchor("Peer", leafKey, withAki, 0);
                    using var renewed = Anchor("Peer", leafKey, withAki, 1);
                    using var rotated = Anchor("Peer", previousKey, withAki, 1);
                    using var distinct = Anchor("Other peer", previousKey, withAki, 1);
                    CheckPair("same key", renewed, ambiguous: true);
                    CheckPair("new key", rotated, ambiguous: !withAki);
                    CheckPair("different subject", distinct, ambiguous: false);

                    void CheckPair(string change, X509Certificate2 next, bool ambiguous)
                    {
                        foreach (bool reverse in new[] { false, true })
                        {
                            var (first, second) = reverse ? (next, original) : (original, next);
                            string label = $"self-signed {change}, AKI={withAki}, reverse={reverse}";
                            policy.CustomTrustStore.Add(first);
                            Compare($"{label}, absent", second, rejected);
                            policy.CustomTrustStore.Add(second);
                            bool firstTrusted = Compare($"{label}, first", first, ok, ambiguousAnchors: ambiguous);
                            bool secondTrusted = Compare($"{label}, second", second, ok, ambiguousAnchors: ambiguous);
                            if (ambiguous && probe.Provider == "openssl" && firstTrusted == secondTrusted)
                                throw new InvalidDataException($"{label}: expected exactly one matching OpenSSL anchor");
                            policy.CustomTrustStore.Clear();
                        }
                    }
                }
            }

            void CheckApplications()
            {
                const string server = "1.3.6.1.5.5.7.3.1", client = "1.3.6.1.5.5.7.3.2";
                const string any = "2.5.29.37.0", custom = "1.3.6.1.4.1.55555.1";
                const X509ChainStatusFlags ok = X509ChainStatusFlags.NoError, denied = X509ChainStatusFlags.NotValidForUsage;
                static X509EnhancedKeyUsageExtension Eku(params string[] ids)
                {
                    var oids = new OidCollection();
                    foreach (var id in ids) oids.Add(new Oid(id));
                    return new X509EnhancedKeyUsageExtension(oids, false);
                }
                X509Certificate2 Issue(byte serial, params X509Extension[] extensions)
                {
                    var request = Request("Leaf", leafKey, null);
                    foreach (var extension in extensions) request.CertificateExtensions.Add(extension);
                    return request.Create(signer, start, start.AddDays(1), new byte[] { serial });
                }
                using var serverLeaf = Issue(8, Eku(server));
                using var multi = Issue(9, Eku(client, server, custom));
                using var wildcard = Issue(10, Eku(any));
                Compare("absent EKU", leaf, ok, purposes: [client, custom]);
                Compare("server auth", serverLeaf, ok, purposes: [server]);
                Compare("client auth denied", serverLeaf, denied, purposes: [client]);
                Compare("all required", serverLeaf, denied, purposes: [server, client]);
                Compare("all present", multi, ok, purposes: [client, custom, server]);
                Compare("any EKU extension", wildcard, ok, purposes: [custom, client]);
                Compare("any EKU requested", serverLeaf, denied, purposes: [any]);
                using var empty = Issue(13, new X509Extension("2.5.29.37", new byte[] { 0x30, 0 }, false));
                Compare("empty EKU", empty, denied, purposes: [server]);
                if (probe.Provider == "openssl")
                    Compare("system application policy", serverLeaf, denied, useDefaultBundle: true, purposes: [client]);
                const string applications = "1.3.6.1.4.1.311.21.10";
                const X509ChainStatusFlags invalidPolicy = X509ChainStatusFlags.InvalidExtension |
                    X509ChainStatusFlags.InvalidPolicyConstraints;
                using var overridden = Issue(11, Eku(server), Policies(applications, client));
                Compare("application policy permits", overridden, ok, purposes: [client]);
                Compare("application policy overrides EKU", overridden, denied, purposes: [server]);
                using var malformed = Issue(14, Eku(server), new X509Extension(applications, new byte[] { 5, 0 }, false));
                Compare("malformed application policy", malformed, invalidPolicy, purposes: [server]);
                using var qualified = Issue(15, Eku(client), Policies(applications, server, qualifier: true));
                Compare("opaque qualifier", qualified, ok);
                Compare("qualified policy permits", qualified, ok, purposes: [server]);
                Compare("qualified policy denies", qualified, denied, purposes: [client]);
                byte serial = 16;
                foreach (var oid in new[] { "2.5.29.32", "2.5.29.33", "2.5.29.36", "2.5.29.54" })
                {
                    using var invalid = Issue(serial++, Eku(server), new X509Extension(oid, new byte[] { 5, 0 }, false));
                    Compare($"malformed {oid}", invalid, invalidPolicy);
                    Compare($"malformed {oid}, matching EKU", invalid, invalidPolicy, purposes: [server]);
                    Compare($"malformed {oid}, wrong EKU", invalid, invalidPolicy | denied, purposes: [client]);
                }
                using var issuance = Issue(20, Eku(server), Policies("2.5.29.32", client, qualifier: true));
                Compare("issuance policy does not restrict EKU", issuance, ok, purposes: [server]);
                Compare("issuance policy does not grant EKU", issuance, denied, purposes: [client]);
                using var valid = Issue(21, Eku(server),
                    new X509Extension("2.5.29.33", Convert.FromHexString("300A300806022A0306022A04"), false),
                    new X509Extension("2.5.29.36", Convert.FromHexString("3006800101810102"), false),
                    new X509Extension("2.5.29.54", Convert.FromHexString("020101"), false));
                Compare("valid issuance policy fields", valid, ok, purposes: [server]);
                using var missingSubject = Issue(22, Policies("2.5.29.33", custom));
                Compare("incomplete policy mapping", missingSubject, invalidPolicy, purposes: [server]);
                using var badOrder = Issue(23, new X509Extension("2.5.29.36", Convert.FromHexString("3006810102800101"), false));
                Compare("out-of-order policy constraints", badOrder, invalidPolicy);
                using var trailing = Issue(24, new X509Extension(applications, Convert.FromHexString("300A300806022A0305000500"), false));
                Compare("multiple qualifier fields", trailing, invalidPolicy);

                var original = policy;
                policy = original.Clone();
                policy.ExtraStore.Clear();
                Compare("missing issuer and wrong usage", serverLeaf, denied | X509ChainStatusFlags.PartialChain, purposes: [client]);
                var ca = Request("Issuer", issuerKey, 1);
                ca.CertificateExtensions.Add(Eku(client));
                using var restrictedIssuer = ca.Create(root, from, until, new byte[] { 12 });
                policy.ExtraStore.Add(restrictedIssuer);
                Compare("issuer constraint", multi, denied, purposes: [server]);
                Compare("issuer permits", multi, ok, purposes: [client]);
                policy = original.Clone();
                var anchor = Request("Root", rootKey, 2);
                anchor.CertificateExtensions.Add(Eku(server));
                using var restrictedRoot = anchor.CreateSelfSigned(from, until);
                policy.CustomTrustStore.Clear();
                policy.CustomTrustStore.Add(restrictedRoot);
                Compare("root constraint", multi, denied, purposes: [client]);
                policy = original;
            }
        }

        var directory = Directory.CreateTempSubdirectory("ssc-chain-");
        string bundle = Path.Combine(directory.FullName, "roots.pem");
        string plain = Path.Combine(directory.FullName, "issuer.crt");
        // openssl x509 -subject_hash for the fixed CN=SSC Root subject.
        string hashed = Path.Combine(directory.FullName, "41662d41.0");
        try
        {
            File.WriteAllText(bundle, root.ExportCertificatePem());
            Probe.Run(executable, "chains", [], probe => Check(probe), bundle);
            Probe.Run(executable, "chains", [], probe => Check(probe, "empty paths"), "", "");
            File.WriteAllText(bundle, root.ExportCertificatePem() + "\n" + lower.ExportCertificatePem() + "\n");
            Probe.Run(executable, "chains", [], probe => Check(probe, "mixed CA bundle"), bundle, "");
            File.Delete(bundle);
            File.WriteAllText(plain, lower.ExportCertificatePem() + "\n-----BEGIN CERTIFICATE-----\nbad\n-----END CERTIFICATE-----\n");
            File.WriteAllText(hashed, root.ExportCertificatePem());
            Probe.Run(executable, "chains", [], probe => Check(probe, "CA directory"), "", directory.FullName);
        }
        finally
        {
            File.Delete(hashed);
            File.Delete(plain);
            File.Delete(bundle);
            directory.Delete();
        }
    }
}
