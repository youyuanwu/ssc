using System.Diagnostics;

sealed class Probe(Process process, string provider)
{
    public string Provider => provider;

    public static void Run(string executable, string suite, IReadOnlyList<string> args, Action<Probe> check,
        string? opensslTrustFile = null, string? opensslTrustDirectory = null, string? home = null)
    {
        var start = new ProcessStartInfo(Path.GetFullPath(executable))
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            StandardInputEncoding = new UTF8Encoding(false),
            ArgumentList = { "--" + suite }
        };
        if (home != null) start.Environment["HOME"] = home;
        if (opensslTrustFile != null)
        {
            start.Environment["SSL_CERT_FILE"] = opensslTrustFile;
            start.Environment["SSL_CERT_DIR"] = opensslTrustDirectory ?? Path.GetDirectoryName(opensslTrustFile);
        }
        foreach (var arg in args) start.ArgumentList.Add(arg);
        string label = args.Count == 0 ? suite : $"{suite}/{args[0]}";
        using var process = Process.Start(start) ?? throw new InvalidOperationException($"Cannot start {label} probe");
        try
        {
            var providers = new HashSet<string>();
            while (process.StandardOutput.ReadLine() is string line)
            {
                if (line is not ("provider=cng" or "provider=openssl") || !providers.Add(line))
                    throw new InvalidDataException($"{label}: invalid or repeated provider header");
                var probe = new Probe(process, line["provider=".Length..]);
                Console.WriteLine($"{label} ({probe.Provider})");
                check(probe);
                probe.Expect("done");
            }
            process.StandardInput.Close();
            process.WaitForExit();
            if (process.ExitCode != 0 || providers.Count == 0)
                throw new InvalidDataException($"{label}: SSC probe failed (exit {process.ExitCode})");
            if (suite == "windows-tls" && !providers.SetEquals(["provider=cng", "provider=openssl"]))
                throw new InvalidDataException($"{label}: expected both CNG and OpenSSL client roles");
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill();
                process.WaitForExit();
            }
        }
    }

    // The probe asks for each value before we write. A mismatched sequence fails
    // at the field boundary rather than leaving both processes waiting for input.
    void Expect(string marker)
    {
        if (process.StandardOutput.ReadLine() != marker)
            throw new InvalidDataException($"{Provider}: expected probe marker {marker}");
    }

    public void Send(string name, string value)
    {
        if (value.Contains('\0')) throw new InvalidDataException($"Embedded NUL in {name}");
        Expect("?" + name);
        process.StandardInput.Write(value);
        process.StandardInput.Write('\0');
        process.StandardInput.Flush();
    }

    public void Send(string name, byte[] value) => Send(name, Convert.ToHexString(value));

    public string Read(string name)
    {
        var line = process.StandardOutput.ReadLine();
        if (line == null || !line.StartsWith(name + "=", StringComparison.Ordinal))
            throw new InvalidDataException($"{Provider}: expected probe field {name}");
        return line[(name.Length + 1)..];
    }

    public byte[] ReadBytes(string name) => Convert.FromHexString(Read(name));

    public IEnumerable<(string, string)> ReadFields()
    {
        while (process.StandardOutput.ReadLine() is string line)
        {
            if (line == "end-fields") yield break;
            int split = line.IndexOf('=');
            if (split <= 0) throw new InvalidDataException($"{Provider}: invalid certificate field");
            yield return (line[..split], line[(split + 1)..]);
        }
        throw new InvalidDataException($"{Provider}: incomplete certificate response");
    }
}
