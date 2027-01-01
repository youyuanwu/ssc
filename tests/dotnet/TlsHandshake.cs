using System.Net.Security;
using System.Runtime.Versioning;
using System.Security.Authentication;

static partial class Checks
{
    static void CheckTlsHandshakes(Probe probe)
    {
        var now = DateTimeOffset.UtcNow;
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = Authority("Root", rootKey).CreateSelfSigned(now.AddDays(-2), now.AddDays(2));
        using var issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var issuer = Authority("Issuer", issuerKey).Create(root, now.AddDays(-1), now.AddDays(1), [1]);
        var subject = ReadTlsPublicKey(probe);
        var request = new CertificateRequest(new X500DistinguishedName("CN=old.test"), subject, HashAlgorithmName.SHA256);
        AddUsage(request, client: false, profile: "portable");
        var signer = X509SignatureGenerator.CreateForECDsa(issuerKey);
        using var leaf = request.Create(issuer.SubjectName, signer, now.AddHours(-1), now.AddHours(1), [2]);
        using var expired = request.Create(issuer.SubjectName, signer, now.AddHours(-3), now.AddHours(-2), [3]);
        using var future = request.Create(issuer.SubjectName, signer, now.AddHours(2), now.AddHours(3), [4]);
        var criticalRequest = new CertificateRequest(new X500DistinguishedName("CN=service.test"), subject, HashAlgorithmName.SHA256);
        AddUsage(criticalRequest, client: false, profile: "critical");
        using var critical = criticalRequest.Create(issuer.SubjectName, signer, now.AddHours(-1), now.AddHours(1), [9]);
        var cnRequest = new CertificateRequest(new X500DistinguishedName("CN=service.test"), subject, HashAlgorithmName.SHA256);
        AddUsage(cnRequest, client: false, profile: "cn-only");
        using var cnOnly = cnRequest.Create(issuer.SubjectName, signer, now.AddHours(-1), now.AddHours(1), [6]);
        var restricted = Authority("Client CA", issuerKey);
        restricted.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
        using var clientCA = restricted.Create(root, now.AddDays(-1), now.AddDays(1), [7]);
        using var restrictedLeaf = request.Create(clientCA.SubjectName, signer, now.AddHours(-1), now.AddHours(1), [8]);
        // Schannel needs a named server key. Only the opt-in Windows matrix creates one.
        using var serverKey = OperatingSystem.IsLinux() ? ECDsa.Create(ECCurve.NamedCurves.nistP256) : null;
        using var server = serverKey == null ? null : ServerIdentity(serverKey);
        var clientRequest = new CertificateRequest(new X500DistinguishedName("CN=SSC Client"), subject, HashAlgorithmName.SHA256);
        AddUsage(clientRequest, client: true);
        using var clientLeaf = clientRequest.Create(issuer.SubjectName, signer, now.AddHours(-1), now.AddHours(1), [5]);

        foreach (var protocol in new[] { SslProtocols.Tls12, SslProtocols.Tls13 })
        {
            Check("one-way", leaf);
            Check("cn-only", cnOnly);
            Check("trailing-dots", leaf, "service.test..");
            Check("ip-dot", leaf, "192.0.2.1.");
            if (OperatingSystem.IsLinux()) Check("numeric-dns", leaf, "192.0.2.2.");
            Check("wrong-host", leaf, "wrong.test");
            Check("san-over-cn", leaf, "old.test");
            Check("untrusted-server", leaf);
            Check("wrong-host-untrusted", leaf, "wrong.test");
            Check("accept-combined-errors", leaf, "wrong.test");
            Check("expired-untrusted", expired, "wrong.test");
            Check("critical", critical);
            Check("accept-critical", critical);
            Check("missing-issuer", leaf);
            Check("expired", expired);
            Check("future", future);
            Check("wrong-purpose", leaf);
            Check("restricted-issuer", restrictedLeaf);
            if (server != null)
            {
                Check("optional-client", clientLeaf, serverIdentity: server);
                Check("missing-client", clientLeaf, serverIdentity: server);
                Check("mutual", clientLeaf, serverIdentity: server);
                Check("untrusted-client", clientLeaf, serverIdentity: server);
            }

            void Check(string profile, X509Certificate2 certificate, string host = "service.test",
                X509Certificate2? serverIdentity = null)
            {
                bool client = serverIdentity == null;
                bool anonymous = profile is "optional-client" or "missing-client";
                probe.Send("protocol", protocol == SslProtocols.Tls12 ? "12" : "13");
                probe.Send("endpoint", client ? "server" : anonymous ? "anonymous-client" : "client");
                if (serverIdentity != null) probe.Send("peer", serverIdentity.RawData);
                probe.Send("leaf", certificate.RawData);
                var parent = profile == "restricted-issuer" ? clientCA : issuer;
                if (profile != "missing-issuer") probe.Send("issuer", parent.RawData);
                probe.Send("issuer", "");
                bool mutual = !client && profile != "optional-client";
                var expected = profile is "one-way" or "cn-only" or "trailing-dots" or "ip-dot" or "optional-client" or "mutual" or "accept-combined-errors" or "accept-critical"
                    ? "accepted" : "rejected";
                CompareManaged(probe, serverIdentity, root, parent, certificate, client, protocol, profile, host, mutual,
                    expected, compareNativeClient: client);
            }
        }
        probe.Send("protocol", "");

        X509Certificate2 ServerIdentity(ECDsa key)
        {
            var req = new CertificateRequest("CN=service.test", key, HashAlgorithmName.SHA256);
            AddUsage(req, client: false);
            return req.CreateSelfSigned(now.AddHours(-1), now.AddHours(1));
        }
    }

    static PublicKey ReadTlsPublicKey(Probe probe)
    {
        byte[] spki = probe.ReadBytes("spki");
        var subject = PublicKey.CreateFromSubjectPublicKeyInfo(spki, out int read);
        if (read != spki.Length) throw new InvalidDataException("Trailing OpenSSL public key data");
        return subject;
    }

    public static void WindowsTls(string executable)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 20348))
            throw new PlatformNotSupportedException("Schannel TLS 1.3 requires Windows 11 or Server 2022 or newer");
        RunWindowsTls(executable);
    }

    [SupportedOSPlatform("windows")]
    static void RunWindowsTls(string executable)
    {
        var directory = Directory.CreateTempSubdirectory("ssc-tls-");
        string bundle = Path.Combine(directory.FullName, "roots.pem");
        try
        {
            File.WriteAllText(bundle, "");
            Probe.Run(executable, "windows-tls", [], probe => CheckWindowsTls(probe, bundle), bundle, "");
        }
        finally
        {
            File.Delete(bundle);
            directory.Delete();
        }
    }

    [SupportedOSPlatform("windows")]
    static void CheckWindowsTls(Probe probe, string bundle)
    {
        bool client = probe.Provider == "cng";
        string name = $"SSC-Test-{Guid.NewGuid():N}";
        Console.WriteLine($"Disposable CurrentUser {(client ? "P-256 client" : "RSA server")} key {name}");
        var parameters = new CngKeyCreationParameters
        {
            Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
            ExportPolicy = CngExportPolicies.None,
            KeyUsage = client ? CngKeyUsages.Signing : CngKeyUsages.Signing | CngKeyUsages.Decryption
        };
        if (!client) parameters.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(2048), CngPropertyOptions.None));
        using var key = CngKey.Create(client ? CngAlgorithm.ECDsaP256 : CngAlgorithm.Rsa, name, parameters);
        byte[]? original = null;
        try
        {
            original = PublicIdentity(key);
            using AsymmetricAlgorithm signer = client ? new ECDsaCng(key) : new RSACng(key);
            var request = signer is RSA rsa
                ? new CertificateRequest("CN=service.test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                : new CertificateRequest("CN=SSC Client", (ECDsa)signer, HashAlgorithmName.SHA256);
            AddUsage(request, client);
            var now = DateTimeOffset.UtcNow;
            var start = now.AddHours(-1);
            using var older = request.CreateSelfSigned(start, now.AddHours(1));
            using var renewal = request.CreateSelfSigned(start, now.AddHours(2));
            using var sameExpiry = request.CreateSelfSigned(start, now.AddHours(2));
            using var future = request.CreateSelfSigned(now.AddHours(1), now.AddHours(3));
            using var expired = request.CreateSelfSigned(now.AddHours(-2), start);
            var identities = new[] { older, future, renewal, expired, sameExpiry };
            probe.Send("name", name);
            foreach (var candidate in identities) probe.Send("windows", candidate.RawData);
            probe.Send("windows", "");

            using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var root = Authority("Root", rootKey).CreateSelfSigned(now.AddDays(-2), now.AddDays(2));
            using var issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var issuer = Authority("Issuer", issuerKey).Create(root, now.AddDays(-1), now.AddDays(1), [1]);
            var subject = ReadTlsPublicKey(probe);
            probe.Send("root", root.RawData);

            // SslStream takes an explicit identity. Apply SSC's renewal policy to the .NET certificates.
            var ranked = identities.Where(c => c.NotBefore.ToUniversalTime() <= now.UtcDateTime &&
                    now.UtcDateTime < c.NotAfter.ToUniversalTime())
                .OrderByDescending(c => c.NotAfter.ToUniversalTime())
                .ThenBy(c => c.GetCertHashString(HashAlgorithmName.SHA256), StringComparer.Ordinal).ToArray();
            if (int.Parse(probe.Read("count")) != ranked.Length) throw new InvalidDataException("Wrong TLS candidate count");
            foreach (var candidate in ranked)
                if (!probe.ReadBytes("ranked").AsSpan().SequenceEqual(candidate.RawData))
                    throw new InvalidDataException("Unexpected TLS renewal order");
            var identity = ranked[0];
            if (!client)
            {
                if (probe.Read("system-trust") != "untrusted") throw new InvalidDataException("Expected empty trust");
                File.WriteAllText(bundle, identity.ExportCertificatePem());
                probe.Send("refresh", "ready");
                if (probe.Read("system-trust") != "trusted") throw new InvalidDataException("Trust refresh failed");
            }

            foreach (var protocol in new[] { SslProtocols.Tls12, SslProtocols.Tls13 })
            {
                if (!client) Check("one-way-original", "accepted", originalIdentity: true);
                Check("one-way", "accepted");
                Check("mutual-original", "accepted", mutual: true, originalIdentity: true);
                Check("mutual", "accepted", mutual: true);
                Check("any-eku", "accepted", mutual: true);
                Check("wrong-host", client ? "windows-rejected" : "openssl-name", host: "wrong.test");
                Check("untrusted-server", client ? "windows-rejected" : "openssl-trust");
                Check("untrusted-client", client ? "openssl-trust" : "windows-rejected", mutual: true);
                if (client)
                {
                    Check("optional-request", "accepted");
                    Check("wrong-host-untrusted", "windows-rejected", host: "wrong.test");
                    Check("accept-combined-errors", "accepted", host: "wrong.test");
                    Check("expired-untrusted", "windows-rejected", host: "wrong.test");
                    Check("critical", "windows-rejected");
                    Check("accept-critical", "accepted");
                    Check("missing-issuer", "windows-rejected");
                    Check("client-policy", "windows-rejected");
                    Check("wildcard-cn", "accepted", host: "service.example.test");
                    Check("trailing-dot-cn", "accepted", host: "service.test.");
                    Check("ip-cn-dns-san", "windows-rejected", host: "192.0.2.1");
                    Check("ipv6-bracket", "accepted", host: "[2001:db8::1]");
                    Check("ipv6-zero-scope", "accepted", host: "2001:db8::1%0.");
                    Check("ipv6-wrong", "windows-rejected", host: "[2001:db8::2]");
                    Check("long-dns", "accepted", host: LongDnsName + "..");
                }

                void Check(string profile, string expected, bool mutual = false, string host = "service.test",
                    bool originalIdentity = false)
                {
                    var cn = profile switch
                    {
                        "wildcard-cn" => "*.example.test",
                        "ip-cn-dns-san" => "192.0.2.1",
                        _ => client ? "service.test" : "SSC Client"
                    };
                    var peer = new CertificateRequest(new X500DistinguishedName("CN=" + cn), subject, HashAlgorithmName.SHA256);
                    AddUsage(peer, !client, profile);
                    var end = profile == "expired-untrusted" ? now.AddHours(-1) : now.AddHours(1);
                    using var leaf = peer.Create(issuer.SubjectName, X509SignatureGenerator.CreateForECDsa(issuerKey),
                        end.AddHours(-2), end, RandomNumberGenerator.GetBytes(16));
                    probe.Send("protocol", protocol == SslProtocols.Tls12 ? "12" : "13");
                    probe.Send("generation", originalIdentity ? "original" : "renewal");
                    probe.Send("authentication", mutual ? "mutual" : profile == "optional-request" ? "optional" : "one-way");
                    probe.Send("host", host);
                    probe.Send("policy", TlsPolicy(profile));
                    probe.Send("trust", profile switch
                    {
                        "untrusted-client" => "server",
                        "untrusted-server" or "wrong-host-untrusted" or "accept-combined-errors" or "expired-untrusted" => "client",
                        _ => "both"
                    });
                    probe.Send("leaf", leaf.RawData);
                    if (profile != "missing-issuer") probe.Send("issuer", issuer.RawData);
                    probe.Send("issuer", "");
                    var native = probe.Read("native");
                    if (native != expected)
                        throw new InvalidDataException($"{profile}: expected {expected}, SSC {native}");
                    CompareManaged(probe, originalIdentity ? older : identity, root, issuer, leaf, client, protocol, profile, host, mutual,
                        expected == "windows-rejected" ? "rejected" : expected, compareSchannel: !native.StartsWith("openssl-"));
                }
            }
            probe.Send("protocol", "");
        }
        finally
        {
            if (original == null) key.Delete();
            else DeleteTestKey(name, original);
            Console.WriteLine($"Removed {name}");
        }
    }

    static CertificateRequest Authority(string label, ECDsa key)
    {
        var req = new CertificateRequest($"CN=SSC TLS {label}", key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        return req;
    }

    static readonly string LongDnsName = string.Join('.', new string('a', 63), new string('b', 63),
        new string('c', 63), new string('d', 61));

    static void AddUsage(CertificateRequest req, bool client, string profile = "")
    {
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        const string clientAuth = "1.3.6.1.5.5.7.3.2", serverAuth = "1.3.6.1.5.5.7.3.1";
        var purpose = new Oid(profile == "any-eku" ? "2.5.29.37.0" : client ? clientAuth : serverAuth);
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { purpose }, false));
        if (profile == "client-policy") req.CertificateExtensions.Add(Policies("1.3.6.1.4.1.311.21.10", clientAuth));
        if (profile is "critical" or "accept-critical")
            req.CertificateExtensions.Add(new X509Extension("1.3.6.1.4.1.55555.99", new byte[] { 5, 0 }, true));
        if (client || profile is "wildcard-cn" or "trailing-dot-cn" or "cn-only") return;
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("service.test");
        if (profile == "long-dns") san.AddDnsName(LongDnsName);
        if (profile.StartsWith("ipv6-", StringComparison.Ordinal)) san.AddIpAddress(System.Net.IPAddress.Parse("2001:db8::1"));
        if (profile == "portable")
        {
            san.AddIpAddress(System.Net.IPAddress.Parse("192.0.2.1"));
            san.AddDnsName("192.0.2.2");
        }
        req.CertificateExtensions.Add(san.Build());
    }

    static string TlsPolicy(string profile) => profile switch
    {
        "accept-combined-errors" or "expired-untrusted" => "custom",
        "accept-critical" => "critical",
        _ => "default"
    };

    static void CompareManaged(Probe probe, X509Certificate2? identity, X509Certificate2 root, X509Certificate2 issuer,
        X509Certificate2 leaf, bool client, SslProtocols protocol, string profile, string host, bool mutual, string expected,
        bool compareNativeClient = false, bool compareSchannel = false)
    {
        Console.WriteLine($"  {protocol} {profile}");
        bool custom = profile is "accept-combined-errors" or "accept-critical";
        bool trusted = profile != (client ? "untrusted-server" : "untrusted-client") &&
            profile is not ("wrong-host-untrusted" or "accept-combined-errors" or "expired-untrusted");
        string purpose = profile == "wrong-purpose" ? "1.3.6.1.5.5.7.3.2" : "";
        SslPolicyErrors nativeErrors = default;
        X509ChainStatusFlags nativeChain = default;
        bool nameIncomplete = false;
        if (compareNativeClient)
        {
            probe.Send("target", host);
            if (trusted) probe.Send("anchor", root.RawData);
            probe.Send("anchor", "");
            probe.Send("purpose", purpose);
            probe.Send("policy", TlsPolicy(profile));
        }
        if (compareNativeClient || compareSchannel)
        {
            string accepted = probe.Read("accepted");
            nativeErrors = (SslPolicyErrors)int.Parse(probe.Read("errors"));
            nameIncomplete = probe.Read("name-incomplete") == "1";
            nativeChain = (X509ChainStatusFlags)uint.Parse(probe.Read("chain"));
            if (accepted != (expected == "accepted" ? "1" : "0"))
                throw new InvalidDataException($"{profile}: expected {expected}, SSC accepted={accepted}, {nativeErrors}/{nativeChain}");
        }
        SslPolicyErrors? observed = null;
        foreach (string mode in new[] { "default", "diagnostic" })
        {
            if (probe.Read("mode") != mode) throw new InvalidDataException("Unexpected SslStream verification mode");
            var verdict = custom && mode == "default" ? "rejected" : expected;
            var actual = Authenticate(mode == "diagnostic", verdict);
            if (actual != verdict)
                throw new InvalidDataException($"{profile}: expected {verdict}, SslStream {mode} {actual}");
        }

        bool Validate(object sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors)
        {
            if (observed != null) throw new InvalidDataException("Repeated SslStream validation callback");
            if (!client && (!mutual || profile == "missing-client"))
            {
                if (certificate != null || errors != SslPolicyErrors.RemoteCertificateNotAvailable ||
                    (compareSchannel && (nativeErrors != errors || nativeChain != X509ChainStatusFlags.NoError)))
                    throw new InvalidDataException($"{profile}: expected an absent client certificate, got {errors}");
                observed = errors;
                Console.WriteLine($"    {errors}; required={mutual}");
                return !mutual;
            }
            if (certificate == null || chain == null || !certificate.GetRawCertData().AsSpan().SequenceEqual(leaf.RawData))
                throw new InvalidDataException("Unexpected OpenSSL peer certificate");
            var statuses = chain.ChainStatus.Aggregate(X509ChainStatusFlags.NoError, (flags, entry) => flags | entry.Status);
            var expectedStatus = profile switch
            {
                "missing-issuer" => X509ChainStatusFlags.PartialChain,
                "expired" or "future" => X509ChainStatusFlags.NotTimeValid,
                "expired-untrusted" => X509ChainStatusFlags.NotTimeValid | X509ChainStatusFlags.PartialChain,
                "critical" or "accept-critical" => X509ChainStatusFlags.HasNotSupportedCriticalExtension |
                    (OperatingSystem.IsWindows() ? X509ChainStatusFlags.InvalidExtension : X509ChainStatusFlags.NoError),
                "client-policy" or "wrong-purpose" or "restricted-issuer" => X509ChainStatusFlags.NotValidForUsage,
                _ when !trusted => X509ChainStatusFlags.PartialChain,
                _ => X509ChainStatusFlags.NoError
            };
            var expectedErrors = expectedStatus == X509ChainStatusFlags.NoError
                ? SslPolicyErrors.None : SslPolicyErrors.RemoteCertificateChainErrors;
            if (client && profile is ("wrong-host" or "ip-cn-dns-san" or "san-over-cn" or "wrong-host-untrusted" or
                "accept-combined-errors" or "expired-untrusted" or "numeric-dns" or "ipv6-wrong"))
                expectedErrors |= SslPolicyErrors.RemoteCertificateNameMismatch;
            if (errors != expectedErrors || statuses != expectedStatus)
                throw new InvalidDataException($"{profile}: expected {expectedErrors}/{expectedStatus}, got {errors}/{statuses}");
            var expectedNative = compareNativeClient && profile is ("critical" or "accept-critical")
                ? X509ChainStatusFlags.HasNotSupportedCriticalExtension : statuses;
            if ((compareNativeClient || compareSchannel) && (nativeChain != expectedNative || nativeErrors != errors || nameIncomplete))
                throw new InvalidDataException($"{profile}: SSC {nativeErrors}/{nativeChain}, SslStream {errors}/{statuses}");
            X509Certificate2[] path = profile == "missing-issuer" ? [leaf] : trusted ? [leaf, issuer, root] : [leaf, issuer];
            if (chain.ChainElements.Count != path.Length) throw new InvalidDataException($"{profile}: unexpected path length");
            for (int i = 0; i < path.Length; ++i)
            {
                if (!chain.ChainElements[i].Certificate.RawData.AsSpan().SequenceEqual(path[i].RawData))
                    throw new InvalidDataException($"{profile}: unexpected certificate at depth {i}");
            }
            observed = errors;
            Console.WriteLine($"    {errors}; chain={statuses}; depth={path.Length - 1}");
            return custom || errors == SslPolicyErrors.None;
        }

        string Authenticate(bool diagnostic, string verdict)
        {
            var policy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust, DisableCertificateDownloads = true,
                RevocationMode = X509RevocationMode.NoCheck
            };
            if (trusted) policy.CustomTrustStore.Add(root);
            if (purpose.Length != 0) policy.ApplicationPolicy.Add(new Oid(purpose));
            using var wire = new TlsWire(probe);
            using var stream = new SslStream(wire, true, diagnostic ? Validate : null);
            try
            {
                if (client)
                {
                    var options = new SslClientAuthenticationOptions
                    {
                        TargetHost = host, CertificateChainPolicy = policy,
                        EnabledSslProtocols = protocol, AllowTlsResume = false
                    };
                    if (mutual) options.ClientCertificates = new X509CertificateCollection
                        { identity ?? throw new InvalidDataException("Missing client identity") };
                    stream.AuthenticateAsClient(options);
                }
                else
                {
                    if (identity == null) throw new InvalidDataException("Missing server identity");
                    stream.AuthenticateAsServer(new SslServerAuthenticationOptions
                    {
                        ServerCertificateContext = SslStreamCertificateContext.Create(identity, null, offline: true),
                        ClientCertificateRequired = mutual, CertificateChainPolicy = policy,
                        EnabledSslProtocols = protocol, AllowTlsResume = false
                    });
                }
                wire.FinishHandshake();
                if (diagnostic && observed == null) throw new InvalidDataException("Missing SslStream validation callback");
                if (stream.SslProtocol != protocol || stream.IsMutuallyAuthenticated != mutual)
                    throw new InvalidDataException("Unexpected SslStream protocol or mutual authentication");
                stream.WriteByte(42);
                wire.SendRecord();
                return "accepted";
            }
            catch (AuthenticationException) when (verdict == "rejected" &&
                (!diagnostic || observed is not (null or SslPolicyErrors.None)))
            {
                probe.Send("action", "end");
                return "rejected";
            }
            catch (IOException) when (wire.Status.StartsWith("openssl-", StringComparison.Ordinal))
            {
                probe.Send("action", "end");
                return wire.Status;
            }
        }
    }

    // SslStream may split a flight across writes or read a single TLS record in several pieces.
    sealed class TlsWire(Probe probe) : Stream
    {
        readonly MemoryStream pending = new();
        ReadOnlyMemory<byte> reply;
        public string Status { get; private set; } = "pending";
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => pending.Write(buffer, offset, count);

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (count == 0) return 0;
            if (reply.IsEmpty) Exchange();
            if (reply.IsEmpty) throw new InvalidDataException("Empty OpenSSL handshake flight");
            int size = Math.Min(count, reply.Length);
            reply.Span[..size].CopyTo(buffer.AsSpan(offset, size));
            reply = reply[size..];
            return size;
        }

        void Exchange()
        {
            if (Status != "pending") throw new InvalidDataException($"Unexpected TLS read: {Status}");
            probe.Send("action", "step");
            probe.Send("input", pending.ToArray());
            pending.SetLength(0);
            Status = probe.Read("status");
            reply = probe.ReadBytes("output");
            if (Status.StartsWith("openssl-", StringComparison.Ordinal)) throw new IOException(Status);
        }

        public void FinishHandshake()
        {
            if (Status == "pending") Exchange();
            if (Status != "accepted" || !reply.IsEmpty) throw new InvalidDataException("Incomplete OpenSSL handshake");
        }

        public void SendRecord()
        {
            probe.Send("action", "record");
            probe.Send("input", pending.ToArray());
        }
    }
}
