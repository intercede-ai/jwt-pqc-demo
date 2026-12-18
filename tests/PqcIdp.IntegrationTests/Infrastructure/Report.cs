using System.Text.Json;

namespace PqcIdp.IntegrationTests.Infrastructure;

/// <summary>
/// Measurements and observations from a test run, written as JSON lines to
/// artifacts/phase5/measurements.jsonl for docs/results.md. Never holds tokens.
/// </summary>
public static class Report
{
    private static readonly object Gate = new();
    private static readonly string FilePath = Path.Combine(Shell.RepoRoot, "artifacts", "phase5", "measurements.jsonl");

    public static void Write(string test, object data, ITestOutputHelper? output = null)
    {
        var line = JsonSerializer.Serialize(new { test, at = DateTimeOffset.UtcNow, data });
        lock (Gate)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            File.AppendAllText(FilePath, line + Environment.NewLine);
        }
        output?.WriteLine(line);
    }
}
