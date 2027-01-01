using Flag = System.Security.Cryptography.X509Certificates.X509RevocationFlag;
using Mode = System.Security.Cryptography.X509Certificates.X509RevocationMode;
using Status = System.Security.Cryptography.X509Certificates.X509ChainStatusFlags;

static partial class Checks
{
    public static void Revocation(string executable)
    {
        var at = new DateTimeOffset(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var from = at.AddDays(-1);
        var until = at.AddDays(1);
        const X509KeyUsageFlags ca = X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign;
        static CertificateRequest Request(string name, RSA key, X509KeyUsageFlags usage, bool ski = true)
        {
            var request = new CertificateRequest("CN=SSC " + name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(usage.HasFlag(X509KeyUsageFlags.KeyCertSign),
                false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(usage, true));
            if (ski) request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            return request;
        }
        using var rootKey = RSA.Create(2048);
        var rootRequest = Request("Root", rootKey, ca);
        rootRequest.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([RootCrlUrl]));
        using var root = rootRequest.CreateSelfSigned(from, until);
        using var issuerKey = RSA.Create(2048);
        using var issuer = Request("Issuer", issuerKey, ca).Create(root, from, until, [0x80]);
        using var signer = issuer.CopyWithPrivateKey(issuerKey);
        using var restricted = Request("Issuer", issuerKey, X509KeyUsageFlags.KeyCertSign).Create(root, from, until, [3]);
        using var noSki = Request("Issuer", issuerKey, ca, ski: false).Create(root, from, until, [6]);
        using var leafKey = RSA.Create(2048);
        // Same sign-padded serial under two different issuers.
        using var leaf = Request("Leaf", leafKey, X509KeyUsageFlags.DigitalSignature).Create(signer, from, at.AddHours(2), [0x80]);
        var request = Request("Distribution point", leafKey, X509KeyUsageFlags.DigitalSignature);
        request.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension(
            ["http://ssc.example.invalid/issuer.crl"]));
        using var advertised = request.Create(signer, from, until, [4]);
        var directRequest = Request("Direct", leafKey, X509KeyUsageFlags.DigitalSignature);
        directRequest.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([RootCrlUrl]));
        using var direct = directRequest.Create(root, from, until, [6]);
        var ocspRequest = Request("Responder", leafKey, X509KeyUsageFlags.DigitalSignature);
        ocspRequest.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(
            ["http://ssc.example.invalid/ocsp"], null));
        using var ocsp = ocspRequest.Create(signer, from, until, [5]);

        byte[] List(X509Certificate2 authority, X509Certificate2? revoked = null, int start = 0, int end = 3600,
            int effective = 0, bool duplicate = false)
        {
            var builder = new CertificateRevocationListBuilder();
            if (revoked != null) builder.AddEntry(revoked, at.AddSeconds(effective));
            if (duplicate) builder.AddEntry(revoked!, at.AddSeconds(1));
            return builder.Build(authority, 1, at.AddSeconds(end), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1,
                at.AddSeconds(start));
        }
        byte[] Custom(X509AuthorityKeyIdentifierExtension id, RSA key) =>
            new CertificateRevocationListBuilder().Build(issuer.SubjectName,
                X509SignatureGenerator.CreateForRSA(key, RSASignaturePadding.Pss), 2, until, HashAlgorithmName.SHA256, id, at);

        // The .NET builder always includes nextUpdate and an AKI. Issue v1 lists independently.
        byte[] V1(X500DistinguishedName name, bool nextUpdate = true, X509Certificate2? revoked = null, RSA? key = null)
        {
            var generator = X509SignatureGenerator.CreateForRSA(key ?? issuerKey, RSASignaturePadding.Pkcs1);
            var algorithm = generator.GetSignatureAlgorithmIdentifier(HashAlgorithmName.SHA256);
            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
            {
                writer.WriteEncodedValue(algorithm);
                writer.WriteEncodedValue(name.RawData);
                writer.WriteUtcTime(at);
                if (nextUpdate) writer.WriteUtcTime(until);
                if (revoked != null)
                {
                    using (writer.PushSequence())
                    using (writer.PushSequence())
                    {
                        writer.WriteInteger(revoked.SerialNumberBytes.Span);
                        writer.WriteUtcTime(at);
                    }
                }
            }
            var tbs = writer.Encode();
            writer.Reset();
            using (writer.PushSequence())
            {
                writer.WriteEncodedValue(tbs);
                writer.WriteEncodedValue(algorithm);
                writer.WriteBitString(generator.SignData(tbs, HashAlgorithmName.SHA256));
            }
            return writer.Encode();
        }

        var good = List(signer);
        var parent = List(root);
        var revoked = List(signer, leaf);
        var revokedRoot = List(root, root);
        var revokedDirect = List(root, direct);
        var bad = (byte[])revoked.Clone();
        bad[^1] ^= 1;
        var keyId = X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false);
        var bySerial = X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, false, true);
        const Status offline = Status.RevocationStatusUnknown | Status.OfflineRevocation;
        const Status ok = Status.NoError;
        const Flag endOnly = Flag.EndCertificateOnly;
        const Flag all = Flag.EntireChain;
        void Run(Probe probe)
        {
            var unknown = probe.Provider == "openssl" ? offline : Status.RevocationStatusUnknown;
            void Check(string label, byte[][] lists, string[] diagnostics, Status[] flags,
                Flag flag = Flag.ExcludeRoot, Mode mode = Mode.Offline, X509Certificate2? intermediate = null,
                bool rootOnly = false, int offset = 0, X509Certificate2? target = null, bool untrusted = false)
            {
                var time = at.AddSeconds(offset);
                using var chain = new X509Chain();
                var policy = chain.ChainPolicy;
                policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                if (!untrusted) policy.CustomTrustStore.Add(root);
                else if (!rootOnly) policy.ExtraStore.Add(root);
                if (!rootOnly && target != direct) policy.ExtraStore.Add(intermediate ?? issuer);
                policy.DisableCertificateDownloads = true;
                policy.VerificationTime = time.UtcDateTime;
                policy.RevocationFlag = flag;
                // X509ChainPolicy has no supplied CRL collection. Compare the path in
                // NoCheck mode for signed fixtures, and actual Offline flags without evidence.
                policy.RevocationMode = lists.Length == 0 ? mode : Mode.NoCheck;
                target ??= rootOnly ? root : leaf;
                bool trusted = chain.Build(target);
                var expected = flags.Aggregate(ok, (a, b) => a | b);
                Status Reference(int i)
                {
                    if (lists.Length != 0) return flags[i] & ~(Status.Revoked | offline);
                    if (!flags[i].HasFlag(Status.RevocationStatusUnknown)) return flags[i];
                    return !OperatingSystem.IsWindows() || untrusted || (i == 0 && (target == advertised || target == ocsp))
                        ? offline : Status.RevocationStatusUnknown;
                }
                var reference = Enumerable.Range(0, flags.Length).Aggregate(ok, (s, i) => s | Reference(i));
                var managed = chain.ChainStatus.Aggregate(ok, (s, entry) => s | entry.Status);
                if (trusted != (reference == ok) || managed != reference || chain.ChainElements.Count != flags.Length)
                    throw new InvalidDataException($"{label}: .NET {trusted}/{managed}, expected {reference}");

                probe.Send("verification-time", time.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture));
                probe.Send("trust-mode", policy.TrustMode.ToString());
                probe.Send("application-policy", "");
                if (!untrusted) probe.Send("root", root.RawData);
                probe.Send("root", "");
                foreach (var cert in policy.ExtraStore) probe.Send("extra", cert.RawData);
                probe.Send("extra", "");
                probe.Send("revocation-mode", mode.ToString());
                probe.Send("revocation-flag", flag.ToString());
                foreach (var list in lists) probe.Send("crl", list);
                probe.Send("crl", "");
                probe.Send("leaf", target.RawData);
                var verdict = probe.Read("trusted");
                var status = (Status)uint.Parse(probe.Read("status"));
                int count = int.Parse(probe.Read("count"));
                if (verdict != (expected == ok ? "1" : "0") || status != expected || count != flags.Length)
                    throw new InvalidDataException($"{label}: SSC {verdict}/{status}/{count}, expected {expected}/{flags.Length}");
                for (int i = 0; i < count; ++i)
                {
                    var element = chain.ChainElements[i];
                    var der = probe.ReadBytes("certificate");
                    var actual = (Status)uint.Parse(probe.Read("element-status"));
                    var outcome = probe.Read("revocation");
                    var native = element.ChainElementStatus.Aggregate(ok, (s, entry) => s | entry.Status);
                    if (!der.SequenceEqual(element.Certificate.RawData) || flags[i] != actual || diagnostics[i] != outcome ||
                        native != Reference(i))
                        throw new InvalidDataException($"{label} depth {i}: .NET {native}, SSC {actual}/{outcome}, " +
                            $"expected {flags[i]}/{diagnostics[i]}");
                }
                if (OperatingSystem.IsLinux() && rootOnly && lists.Length == 1 && flag == all)
                    CompareCachedCrl(label, root, root, lists[0], time, expected);
            }

            const string skip = "not_checked", missing = "missing_evidence", valid = "good:0";
            Check("disabled", [revoked], [skip, skip, skip], [ok, ok, ok], mode: Mode.NoCheck);
            Check("missing", [], [missing, missing, skip], [unknown, unknown, ok]);
            Check("missing end only", [], [missing, skip, skip], [unknown, ok, ok], endOnly);
            Check("advertised CRL", [], [missing, skip, skip], [offline, ok, ok], endOnly, target: advertised);
            Check("advertised OCSP", [], [missing, skip, skip], [offline, ok, ok], endOnly, target: ocsp);
            Check("supplied despite URL", [good], [valid, skip, skip], [ok, ok, ok], endOnly, target: advertised);
            if (OperatingSystem.IsLinux())
            {
                Check("cached only", [], [missing, skip], [offline, ok], endOnly, target: direct);
                Check("supplied despite cached revocation", [parent], [valid, skip], [ok, ok], endOnly, target: direct);
                Check("cached list supplied explicitly", [revokedDirect], ["revoked:0", skip], [Status.Revoked, ok],
                    endOnly, target: direct);
            }
            Check("missing entire chain", [], [missing, missing, missing], [unknown, unknown, ok], all);
            Check("trusted root", [], [missing], [ok], all, rootOnly: true);
            Check("untrusted self-signed", [], [skip], [Status.UntrustedRoot], rootOnly: true, untrusted: true);
            Check("untrusted whole", [], [missing], [Status.UntrustedRoot], all, rootOnly: true, untrusted: true);
            Check("untrusted issuer path", [], [missing, missing, skip], [offline, offline, Status.UntrustedRoot], untrusted: true);
            Check("untrusted issuer end only", [], [missing, skip, skip], [offline, ok, Status.UntrustedRoot], endOnly, untrusted: true);
            Check("root as end certificate", [], [missing], [ok], endOnly, rootOnly: true);
            Check("excluded root", [revokedRoot], [skip], [ok], rootOnly: true);
            Check("revoked root alone", [revokedRoot], ["revoked:0"], [Status.Revoked], all, rootOnly: true);
            Check("good root", [parent], [valid], [ok], all, rootOnly: true);
            var utf8Root = new X500DistinguishedName("CN=SSC Root", X500DistinguishedNameFlags.ForceUTF8Encoding);
            void RevokedRoot(string label, byte[] list) =>
                Check(label, [list], ["revoked:0"], [Status.Revoked], all, rootOnly: true);
            RevokedRoot("root name encoding", V1(utf8Root, revoked: root, key: rootKey));
            RevokedRoot("root without nextUpdate", V1(root.SubjectName, false, root, rootKey));
            RevokedRoot("expired root CRL", List(root, root, -60, -1, -120));
            RevokedRoot("not-yet-current root CRL", List(root, root, start: 1));
            RevokedRoot("future root entry", List(root, root, effective: 1));
            Check("trusted path", [good, parent], [valid, "good:1", skip], [ok, ok, ok]);
            Check("trusted entire chain", [good, parent], [valid, "good:1", "good:1"], [ok, ok, ok], all);
            Check("missing parent", [good], [valid, missing, skip], [ok, unknown, ok]);
            Check("missing leaf", [parent], [missing, valid, skip], [unknown, ok, ok]);
            Check("revoked leaf", [revoked, parent], ["revoked:0", "good:1", skip], [Status.Revoked, ok, ok]);
            Check("revoked intermediate", [good, List(root, issuer)], ["revoked_issuer", "revoked:1", skip],
                [unknown, Status.Revoked, ok]);
            Check("exclude revoked root", [good, revokedRoot], [valid, "good:1", skip], [ok, ok, ok]);
            Check("include revoked root", [good, revokedRoot], ["revoked_issuer", "revoked_issuer", "revoked:1"],
                [unknown, unknown, Status.Revoked], all);
            Check("no CRL signing usage", [good], ["unauthorized_issuer", skip, skip], [unknown, ok, ok],
                endOnly, intermediate: restricted);
            Check("no issuer SKI", [good], [valid, skip, skip], [ok, ok, ok], endOnly, intermediate: noSki);
            Check("no issuer SKI wrong key", [Custom(keyId, leafKey)], ["invalid_signature", skip, skip],
                [unknown, ok, ok], endOnly, intermediate: noSki);
            Check("expiration plus stale evidence", [good], ["stale:0", skip, skip],
                [unknown | Status.NotTimeValid, ok, ok], endOnly, offset: 7201);

            void End(string label, string diagnostic, Status status, params byte[][] lists) =>
                Check(label, lists, [diagnostic, skip, skip], [status, ok, ok], endOnly);
            End("thisUpdate inclusive", valid, ok, good);
            End("v1 without AKI", valid, ok, V1(issuer.SubjectName));
            End("wrong name with correct key", missing, unknown, V1(root.SubjectName));
            End("missing nextUpdate", "missing_next_update:0", unknown, V1(issuer.SubjectName, false));
            End("nextUpdate exclusive", "stale:0", unknown, List(signer, start: -60, end: 0));
            End("future CRL", "not_yet_valid:0", unknown, List(signer, start: 1));
            End("future entry", "revoked:0", Status.Revoked, List(signer, leaf, effective: 1));
            End("expired revocation with current good", "revoked:1", Status.Revoked, good, List(signer, leaf, -60, 0));
            End("future CRL with revoked serial", "revoked:0", Status.Revoked, List(signer, leaf, start: 1), good);
            End("no nextUpdate with revoked serial", "revoked:0", Status.Revoked, V1(issuer.SubjectName, false, leaf));
            End("equivalent issuer", valid, ok, V1(new X500DistinguishedName("CN=ssc  issuer")));
            End("different RDNs", missing, unknown, V1(new X500DistinguishedName("CN=SSC Issuer, O=Other")));
            var alternate = new X500DistinguishedName("CN=SSC Issuer", X500DistinguishedNameFlags.ForceUTF8Encoding);
            End("revoked with alternate encoding", "revoked:0", Status.Revoked, V1(alternate, revoked: leaf));
            End("alternate AKI issuer", valid, ok, Custom(X509AuthorityKeyIdentifierExtension.CreateFromIssuerNameAndSerialNumber(
                utf8Root, issuer.SerialNumberBytes.Span), issuerKey));
            End("duplicate", "revoked:0", Status.Revoked, List(signer, leaf, duplicate: true));
            End("newest", "good:1", ok, List(signer, start: -1), good);
            End("conflicting good", "revoked:1", Status.Revoked, good, List(signer, leaf, -1));
            End("conflicting revoked", "revoked:0", Status.Revoked, revoked, good);
            End("invalid signature", "invalid_signature", unknown, bad);
            End("unusable then current", "good:1", ok, bad, good);
            End("wrong key", "invalid_signature", unknown, Custom(keyId, leafKey));
            End("issuer and serial", valid, ok, Custom(bySerial, issuerKey));
            End("wrong serial", "wrong_issuer", unknown,
                Custom(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(restricted, false, true), issuerKey));
            End("wrong AKI", "wrong_issuer", unknown,
                Custom(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(root, true, false), issuerKey));
            probe.Send("verification-time", "");
        }

        if (OperatingSystem.IsLinux())
        {
            // Only the isolated .NET reference and the native child see this cached revocation.
            CompareCachedCrl("cached leaf", root, direct, revokedDirect, at, Status.Revoked,
                home => Probe.Run(executable, "revocation", [], Run, home: home));
        }
        else
        {
            Probe.Run(executable, "revocation", [], Run);
        }
    }
}
