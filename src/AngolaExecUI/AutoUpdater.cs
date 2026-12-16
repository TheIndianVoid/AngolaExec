using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;

namespace AngolaExec;

internal sealed class UpdateConfig
{
    public bool Enabled { get; set; } = true;
    public string ManifestUrl { get; set; } = "https://raw.githubusercontent.com/TheIndianVoid/AngolaExec/main/release/manifest.json";
    public string CurrentVersion { get; set; } = "1.0.0";
}

internal sealed class UpdateManifest
{
    public string Version { get; set; } = "1.0.0";
    public List<UpdateFileEntry> Files { get; set; } = new();
}

internal sealed class UpdateFileEntry
{
    public string Name { get; set; } = "";
    public string Url { get; set; } = "";
    public string Sha256 { get; set; } = "";
}

internal static class AutoUpdater
{
    private static readonly HttpClient Client = new() { Timeout = TimeSpan.FromSeconds(15) };
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = true
    };

    public static async Task CheckAndApplyAsync(Action<string> log)
    {
        try
        {
            var baseDir = AppDomain.CurrentDomain.BaseDirectory;
            var cfgPath = Path.Combine(baseDir, "update_config.json");
            UpdateConfig cfg;
            if (File.Exists(cfgPath))
            {
                cfg = JsonSerializer.Deserialize<UpdateConfig>(File.ReadAllText(cfgPath), JsonOpts) ?? new UpdateConfig();
            }
            else
            {
                cfg = new UpdateConfig();
                File.WriteAllText(cfgPath, JsonSerializer.Serialize(cfg, JsonOpts));
            }

            if (!cfg.Enabled || string.IsNullOrWhiteSpace(cfg.ManifestUrl) ||
                cfg.ManifestUrl.Contains("SEU_USUARIO", StringComparison.OrdinalIgnoreCase) ||
                cfg.ManifestUrl.Contains("YOUR_GITHUB_USER", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            var json = await Client.GetStringAsync(cfg.ManifestUrl);
            var manifest = JsonSerializer.Deserialize<UpdateManifest>(json, JsonOpts);
            if (manifest is null || manifest.Files.Count == 0)
                return;

            var stagingDir = Path.Combine(baseDir, "_update_staging");
            Directory.CreateDirectory(stagingDir);
            var changedFiles = new List<(string Staged, string Dest, string Name)>();

            foreach (var entry in manifest.Files)
            {
                if (string.IsNullOrWhiteSpace(entry.Name) || string.IsNullOrWhiteSpace(entry.Url))
                    continue;

                var destPath = Path.Combine(baseDir, entry.Name);
                var localHash = File.Exists(destPath) ? ComputeSha256(destPath) : "";
                if (!string.IsNullOrWhiteSpace(entry.Sha256) &&
                    localHash.Equals(entry.Sha256, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var bytes = await Client.GetByteArrayAsync(entry.Url);
                var stagedPath = Path.Combine(stagingDir, entry.Name);
                Directory.CreateDirectory(Path.GetDirectoryName(stagedPath)!);
                await File.WriteAllBytesAsync(stagedPath, bytes);

                if (!string.IsNullOrWhiteSpace(entry.Sha256) &&
                    !ComputeSha256(stagedPath).Equals(entry.Sha256, StringComparison.OrdinalIgnoreCase))
                {
                    log($"AutoUpdate: SHA256 mismatch for {entry.Name}, skipped.");
                    File.Delete(stagedPath);
                    continue;
                }

                changedFiles.Add((stagedPath, destPath, entry.Name));
            }

            if (changedFiles.Count == 0)
            {
                if (!string.Equals(cfg.CurrentVersion, manifest.Version, StringComparison.OrdinalIgnoreCase))
                {
                    cfg.CurrentVersion = manifest.Version;
                    File.WriteAllText(cfgPath, JsonSerializer.Serialize(cfg, JsonOpts));
                }
                return;
            }

            bool needsRestart = false;
            var batchLines = new List<string>
            {
                "@echo off",
                "timeout /t 1 /nobreak >nul"
            };

            foreach (var (staged, dest, name) in changedFiles)
            {
                if (name.Equals("AngolaExec.exe", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("AngolaExec.dll", StringComparison.OrdinalIgnoreCase))
                {
                    needsRestart = true;
                    batchLines.Add($"move /y \"{staged}\" \"{dest}\" >nul");
                }
                else
                {
                    try
                    {
                        Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                        File.Copy(staged, dest, overwrite: true);
                        File.Delete(staged);
                    }
                    catch
                    {
                        needsRestart = true;
                        batchLines.Add($"move /y \"{staged}\" \"{dest}\" >nul");
                    }
                }
            }

            cfg.CurrentVersion = manifest.Version;
            File.WriteAllText(cfgPath, JsonSerializer.Serialize(cfg, JsonOpts));
            log($"AutoUpdate: updated {changedFiles.Count} file(s) to v{manifest.Version}.");

            if (needsRestart)
            {
                var exePath = Path.Combine(baseDir, "AngolaExec.exe");
                var batPath = Path.Combine(stagingDir, "apply_update.cmd");
                batchLines.Add($"start \"\" \"{exePath}\"");
                batchLines.Add($"rmdir /s /q \"{stagingDir}\"");
                await File.WriteAllLinesAsync(batPath, batchLines);

                Process.Start(new ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = $"/c \"{batPath}\"",
                    CreateNoWindow = true,
                    UseShellExecute = false
                });
                Environment.Exit(0);
            }
        }
        catch (Exception ex)
        {
            log($"AutoUpdate check skipped: {ex.Message}");
        }
    }

    private static string ComputeSha256(string path)
    {
        using var fs = File.OpenRead(path);
        var hash = SHA256.HashData(fs);
        return Convert.ToHexString(hash);
    }
}
