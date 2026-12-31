using System.Net.Security;
using System.Runtime.Versioning;
using System.Security.Authentication;

static partial class Checks
{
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
            byte[] spki = probe.ReadBytes("spki");
            var subject = PublicKey.CreateFromSubjectPublicKeyInfo(spki, out int read);
            if (read != spki.Length) throw new InvalidDataException("Trailing OpenSSL public key data");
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
                Check("one-way", "accepted");
                Check("mutual", "accepted", mutual: true);
                Check("any-eku", "accepted", mutual: true);
                Check("wrong-host", client ? "windows-rejected" : "openssl-name", host: "wrong.test");
                Check("untrusted-server", client ? "windows-rejected" : "openssl-trust");
                Check("untrusted-client", client ? "openssl-trust" : "windows-rejected", mutual: true);
                if (client)
                {
                    Check("missing-issuer", "windows-rejected");
                    Check("client-policy", "windows-rejected");
                    Check("wildcard-cn", "accepted", host: "service.example.test");
                    Check("trailing-dot-cn", "accepted", host: "service.test.");
                    Check("ip-cn-dns-san", "windows-rejected", host: "192.0.2.1");
                }

                void Check(string profile, string expected, bool mutual = false, string host = "service.test")
                {
                    Console.WriteLine($"  {protocol} {profile}");
                    var cn = profile switch
                    {
                        "wildcard-cn" => "*.example.test",
                        "ip-cn-dns-san" => "192.0.2.1",
                        _ => client ? "service.test" : "SSC Client"
                    };
                    var peer = new CertificateRequest(new X500DistinguishedName("CN=" + cn), subject, HashAlgorithmName.SHA256);
                    AddUsage(peer, !client, profile);
                    using var leaf = peer.Create(issuer.SubjectName, X509SignatureGenerator.CreateForECDsa(issuerKey),
                        now.AddHours(-1), now.AddHours(1), RandomNumberGenerator.GetBytes(16));
                    probe.Send("protocol", protocol == SslProtocols.Tls12 ? "12" : "13");
                    probe.Send("authentication", mutual ? "mutual" : "one-way");
                    probe.Send("host", host);
                    probe.Send("trust", profile switch
                    {
                        "untrusted-client" => "server",
                        "untrusted-server" => "client",
                        _ => "both"
                    });
                    probe.Send("leaf", leaf.RawData);
                    if (profile != "missing-issuer") probe.Send("issuer", issuer.RawData);
                    probe.Send("issuer", "");
                    var native = probe.Read("native");
                    var managed = Authenticate(probe, identity, root, leaf, client, protocol, profile, host, mutual);
                    if (native != expected || managed != expected)
                        throw new InvalidDataException($"{profile}: expected {expected}, SSC {native}, SslStream {managed}");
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

        static CertificateRequest Authority(string label, ECDsa key)
        {
            var req = new CertificateRequest($"CN=SSC TLS {label}", key, HashAlgorithmName.SHA256);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
            return req;
        }

        static void AddUsage(CertificateRequest req, bool client, string profile = "")
        {
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            const string clientAuth = "1.3.6.1.5.5.7.3.2", serverAuth = "1.3.6.1.5.5.7.3.1";
            var purpose = new Oid(profile == "any-eku" ? "2.5.29.37.0" : client ? clientAuth : serverAuth);
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { purpose }, false));
            if (profile == "client-policy") req.CertificateExtensions.Add(Policies("1.3.6.1.4.1.311.21.10", clientAuth));
            if (client || profile is "wildcard-cn" or "trailing-dot-cn") return;
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName("service.test");
            req.CertificateExtensions.Add(san.Build());
        }
    }

    static string Authenticate(Probe probe, X509Certificate2 identity, X509Certificate2 root, X509Certificate2 leaf,
        bool client, SslProtocols protocol, string profile, string host, bool mutual)
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust, DisableCertificateDownloads = true,
            RevocationMode = X509RevocationMode.NoCheck
        };
        if (profile != (client ? "untrusted-server" : "untrusted-client")) policy.CustomTrustStore.Add(root);
        using var wire = new TlsWire(probe);
        SslPolicyErrors? rejected = null;
        using var stream = new SslStream(wire, true, (_, certificate, chain, errors) =>
        {
            if (!client && !mutual && certificate == null) return true;
            if (certificate == null || !certificate.GetRawCertData().AsSpan().SequenceEqual(leaf.RawData))
                throw new InvalidDataException("Unexpected OpenSSL peer certificate");
            if (profile == "client-policy" && !chain!.ChainStatus.Any(s => s.Status == X509ChainStatusFlags.NotValidForUsage))
                throw new InvalidDataException("Expected a client-only policy rejection");
            if (errors != SslPolicyErrors.None) rejected = errors;
            return errors == SslPolicyErrors.None;
        });
        try
        {
            if (client)
            {
                stream.AuthenticateAsClient(new SslClientAuthenticationOptions
                {
                    TargetHost = host,
                    ClientCertificates = mutual ? new X509CertificateCollection { identity } : null,
                    CertificateChainPolicy = policy, EnabledSslProtocols = protocol, AllowTlsResume = false
                });
            }
            else
            {
                stream.AuthenticateAsServer(new SslServerAuthenticationOptions
                {
                    ServerCertificateContext = SslStreamCertificateContext.Create(identity, null, offline: true),
                    ClientCertificateRequired = mutual, CertificateChainPolicy = policy,
                    EnabledSslProtocols = protocol, AllowTlsResume = false
                });
            }
            wire.FinishHandshake();
            if (stream.SslProtocol != protocol || stream.IsMutuallyAuthenticated != mutual)
                throw new InvalidDataException("Unexpected SslStream protocol or mutual authentication");
            stream.WriteByte(42);
            wire.SendRecord();
            return "accepted";
        }
        catch (AuthenticationException) when (rejected != null)
        {
            var expected = profile is "wrong-host" or "ip-cn-dns-san" ? SslPolicyErrors.RemoteCertificateNameMismatch :
                SslPolicyErrors.RemoteCertificateChainErrors;
            if (rejected != expected) throw new InvalidDataException($"Unexpected SslStream rejection: {rejected}");
            probe.Send("action", "end");
            return "windows-rejected";
        }
        catch (IOException) when (wire.Status.StartsWith("openssl-", StringComparison.Ordinal))
        {
            probe.Send("action", "end");
            return wire.Status;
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
