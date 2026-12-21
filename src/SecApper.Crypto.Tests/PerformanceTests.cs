// Performance budgets from the SRS, measured on the build machine (numbers in the test report).
using System.Diagnostics;
using System.Security.Cryptography;
using SecApper.Crypto;
using Xunit.Abstractions;

namespace SecApper.Crypto.Tests;

public class PerformanceTests(ITestOutputHelper output)
{
    /// <summary>NFR-PER-01: opening the vault (Argon2id, 64 MiB, 3 passes) takes under 2 seconds on a PC.</summary>
    [Fact]
    public void OpeningTheVault_TakesUnderTwoSeconds()
    {
        var vault = VaultKeys.Create("user-1", "four random bench words");
        var times = new List<double>();
        for (int i = 0; i < 5; i++)
        {
            var sw = Stopwatch.StartNew();
            VaultKeys.UnlockWithPassphrase("user-1", vault.Bundle, "four random bench words");
            times.Add(sw.Elapsed.TotalMilliseconds);
        }
        times.Sort();
        output.WriteLine($"Unlock: median {times[2]:F0} ms, max {times[^1]:F0} ms");
        Assert.True(times[2] < 2000, $"median unlock {times[2]:F0} ms");
    }

    /// <summary>NFR-PER-02: sealing a file is fast enough to add under 20% at 100 Mbit/s.</summary>
    [Fact]
    public void SealingAFile_AddsUnderTwentyPercentAt100Mbit()
    {
        const int size = 32 * 1024 * 1024, chunk = 4 * 1024 * 1024;
        byte[] data = RandomNumberGenerator.GetBytes(size), key = RandomNumberGenerator.GetBytes(32), dedup = RandomNumberGenerator.GetBytes(32);
        string versionId = Guid.NewGuid().ToString();
        FileCrypto.EncryptChunk(key, versionId, 0, false, data.AsSpan(0, chunk)); // warm up

        // Best of three runs: the first pays for allocating the buffers.
        double ms = double.MaxValue, hashMs = 0;
        for (int run = 0; run < 3; run++)
        {
            var sw = Stopwatch.StartNew();
            FileCrypto.DedupHash(dedup, data);
            double h = sw.Elapsed.TotalMilliseconds;
            for (int i = 0; i < size / chunk; i++)
                FileCrypto.EncryptChunk(key, versionId, i, i == size / chunk - 1, data.AsSpan(i * chunk, chunk));
            double t = sw.Elapsed.TotalMilliseconds;
            output.WriteLine($"Run {run + 1}: hash {h:F0} ms, total {t:F0} ms");
            if (t < ms) (ms, hashMs) = (t, h);
        }

        double sendMs = size * 8.0 / 100e6 * 1000; // the same bytes at 100 Mbit/s
        double overhead = ms / sendMs * 100;
        output.WriteLine($"Sealing 32 MiB: {ms:F0} ms, of which the dedup hash {hashMs:F0} ms ({size / 1048576.0 / (ms / 1000):F0} MiB/s), {overhead:F1}% of sending it at 100 Mbit/s");
        Assert.True(overhead < 20, $"overhead {overhead:F1}%");
    }
}
