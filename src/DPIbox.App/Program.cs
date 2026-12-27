namespace DPIbox.App;

internal static class Program
{
    public const string ShowWindowEventName = "DPIbox_ShowWindow_Event";

    [STAThread]
    private static void Main(string[] args)
    {
        ApplicationConfiguration.Initialize();

        using var mutex = new Mutex(true, "DPIbox_SingleInstance_Mutex", out bool createdNew);
        if (!createdNew)
        {
            // Bring existing DPIbox window to front instead of showing an error popup
            try
            {
                using var showEvent = EventWaitHandle.OpenExisting(ShowWindowEventName);
                showEvent.Set();
            }
            catch
            {
                MessageBox.Show(
                    "DPIbox zaten calisiyor (sistem tepsisini kontrol edin).",
                    "DPIbox",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information);
            }
            return;
        }

        bool autoStart = args.Any(a => a.Equals("--autostart", StringComparison.OrdinalIgnoreCase));
        Application.Run(new MainForm(autoStart));
    }
}
