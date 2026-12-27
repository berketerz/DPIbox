using System.Diagnostics;

namespace DPIbox.App;

/// <summary>
/// Manages Windows logon auto-start via Task Scheduler (/RL HIGHEST) so DPIbox starts
/// silently with WinDivert admin privileges on every boot without a UAC prompt.
/// </summary>
public static class StartupManager
{
    private const string TaskName = "DPIbox_AutoStart";

    public static bool IsEnabled()
    {
        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = "schtasks.exe",
                Arguments = $"/Query /TN \"{TaskName}\"",
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            proc?.WaitForExit(3000);
            return proc?.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    public static bool SetEnabled(bool enable, out string error)
    {
        error = string.Empty;
        try
        {
            string exePath = Environment.ProcessPath ?? Application.ExecutablePath;
            string args = enable
                ? $"/Create /TN \"{TaskName}\" /TR \"\\\"{exePath}\\\" --autostart\" /SC ONLOGON /RL HIGHEST /F"
                : $"/Delete /TN \"{TaskName}\" /F";

            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = "schtasks.exe",
                Arguments = args,
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });

            if (proc == null)
            {
                error = "schtasks.exe baslatilamadi.";
                return false;
            }

            string stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit(5000);

            if (proc.ExitCode != 0)
            {
                error = string.IsNullOrWhiteSpace(stderr) ? $"Hata kodu: {proc.ExitCode}" : stderr.Trim();
                return false;
            }

            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }
}
