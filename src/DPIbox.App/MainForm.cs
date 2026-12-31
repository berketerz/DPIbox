using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text.Json;
using DPIbox.Core.Engine;
using DPIbox.Core.Models;
using DPIbox.Core.Network;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace DPIbox.App;

public sealed class MainForm : Form
{
    private readonly DpiEngine _engine = new();
    private readonly FallbackTunnelManager _tunnel = new();
    private DpiConfig _config;

    private bool IsProtectionRunning => _engine.IsRunning || _tunnel.IsRunning;
    private static bool IsFallbackTunnelMode(BypassMode mode) =>
        mode is BypassMode.FallbackWarpMasque or BypassMode.FallbackWarpHttp2;

    private WebView2? _webView;
    private bool _webReady;
    private readonly Queue<string> _logHistory = new();

    private readonly NotifyIcon _trayIcon;
    private readonly System.Windows.Forms.Timer _statsTimer;
    private readonly EventWaitHandle _showWindowEvent;
    private readonly Thread _showWindowListener;
    private readonly Icon? _appIcon;

    private bool _exiting;
    private readonly bool _autoStart;
    private bool _allowVisible;
    private bool _isAutoTuning;
    private string _lastNetworkId = string.Empty;
    private CancellationTokenSource? _netChangeCts;

    public MainForm(bool autoStart = false)
    {
        _autoStart = autoStart;
        _allowVisible = !autoStart;
        _config = ConfigStore.Load();

        Text = "DPIbox";
        FormBorderStyle = FormBorderStyle.None;
        BackColor = Color.FromArgb(11, 11, 14);
        ClientSize = new Size(780, 540);
        StartPosition = FormStartPosition.CenterScreen;

        _appIcon = LoadEmbeddedIcon("DPIbox.App.Assets.dpibox.ico");
        if (_appIcon != null)
            Icon = _appIcon;

        var trayMenu = new ContextMenuStrip();
        trayMenu.Items.Add("DPIbox'i Ac", null, (_, _) => RestoreFromTray());
        trayMenu.Items.Add("Baslat / Durdur", null, (_, _) => ToggleEngine());
        trayMenu.Items.Add(new ToolStripSeparator());
        trayMenu.Items.Add("Cikis", null, (_, _) => ExitApplication());

        _trayIcon = new NotifyIcon
        {
            Text = "DPIbox - Kapali",
            Icon = _appIcon ?? SystemIcons.Shield,
            ContextMenuStrip = trayMenu,
            Visible = true
        };
        _trayIcon.DoubleClick += (_, _) => RestoreFromTray();

        _engine.OnLog += OnEngineLog;
        _engine.OnStateChanged += OnEngineStateChangedSafe;
        _engine.OnTargetIpv4Resolved += ip => _tunnel.AddHostRoute(ip);
        _tunnel.OnLog += OnEngineLog;

        _statsTimer = new System.Windows.Forms.Timer { Interval = 1000 };
        _statsTimer.Tick += (_, _) => PushStatsToUi();
        _statsTimer.Start();

        _showWindowEvent = new EventWaitHandle(false, EventResetMode.AutoReset, Program.ShowWindowEventName);
        _showWindowListener = new Thread(() =>
        {
            while (!_exiting)
            {
                if (_showWindowEvent.WaitOne(500) && !_exiting && !IsDisposed)
                {
                    try { BeginInvoke(RestoreFromTray); } catch { }
                }
            }
        })
        {
            IsBackground = true,
            Name = "DPIbox-ShowWindowListener"
        };
        _showWindowListener.Start();

        _lastNetworkId = NetworkIdentity.GetCurrentNetworkId();
        ApplySavedPresetIfAvailable(_lastNetworkId);
        NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;

        if (_autoStart)
        {
            ShowInTaskbar = false;
            WindowState = FormWindowState.Minimized;
            CreateHandle();
            ToggleEngine();
        }
        else
        {
            Shown += async (_, _) => await EnsureWebViewInitializedAsync();
        }
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        // Native Windows 11 rounded corners + dark frame
        int cornerPref = 2; // DWMWCP_ROUND
        DwmSetWindowAttribute(Handle, 33, ref cornerPref, sizeof(int));
        int dark = 1;
        DwmSetWindowAttribute(Handle, 20, ref dark, sizeof(int));
    }

    protected override void SetVisibleCore(bool value)
    {
        if (!_allowVisible)
        {
            value = false;
            if (!IsHandleCreated)
                CreateHandle();
        }
        base.SetVisibleCore(value);
    }

    private async Task EnsureWebViewInitializedAsync()
    {
        if (_webView != null) return;

        _webView = new WebView2
        {
            Dock = DockStyle.Fill,
            DefaultBackgroundColor = Color.FromArgb(11, 11, 14)
        };
        Controls.Add(_webView);

        try
        {
            string userDataDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "DPIbox",
                "WebView2");
            var env = await CoreWebView2Environment.CreateAsync(null, userDataDir);
            await _webView.EnsureCoreWebView2Async(env);

            var settings = _webView.CoreWebView2.Settings;
            settings.AreDefaultContextMenusEnabled = false;
            settings.AreDevToolsEnabled = false;
            settings.IsStatusBarEnabled = false;
            settings.IsZoomControlEnabled = false;

            _webView.CoreWebView2.WebMessageReceived += OnWebMessageReceived;

            string html = LoadEmbeddedText("DPIbox.App.Assets.ui.html") ?? "<html><body>UI missing</body></html>";
            string logoDataUri = LoadEmbeddedPngDataUri("DPIbox.App.Assets.dpibox.png");
            html = html.Replace("__DPIBOX_LOGO__", logoDataUri);

            _webView.NavigateToString(html);
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                $"WebView2 baslatilamadi: {ex.Message}",
                "DPIbox",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
        }
    }

    private void OnWebMessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        try
        {
            using var doc = JsonDocument.Parse(e.WebMessageAsJson);
            var root = doc.RootElement;
            string type = root.GetProperty("type").GetString() ?? string.Empty;

            switch (type)
            {
                case "ready":
                    _webReady = true;
                    PushFullStateToUi();
                    PushStatsToUi();
                    foreach (var line in _logHistory)
                        PushLogLineToUi(line);
                    break;

                case "drag":
                    ReleaseCapture();
                    SendMessage(Handle, 0xA1, 0x2, 0); // WM_NCLBUTTONDOWN, HT_CAPTION
                    break;

                case "minimize":
                    WindowState = FormWindowState.Minimized;
                    break;

                case "close":
                    Close();
                    break;

                case "togglePower":
                    ToggleEngine();
                    break;

                case "autoTune":
                    _ = RunAutoTuneAsync(NetworkIdentity.GetCurrentNetworkId());
                    break;

                case "toggleProfile":
                {
                    string id = root.GetProperty("id").GetString() ?? "";
                    bool enabled = root.GetProperty("enabled").GetBoolean();
                    var p = _config.Profiles.FirstOrDefault(x => x.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
                    if (p != null)
                    {
                        p.Enabled = enabled;
                        SaveAndApplyConfig();
                        PushFullStateToUi();
                    }
                    break;
                }

                case "setMode":
                {
                    int val = root.GetProperty("value").GetInt32();
                    if (Enum.IsDefined(typeof(BypassMode), val))
                    {
                        bool wasRunning = IsProtectionRunning;
                        bool wasTunnel = IsFallbackTunnelMode(_config.Mode);
                        _config.Mode = (BypassMode)val;
                        bool nowTunnel = IsFallbackTunnelMode(_config.Mode);
                        SaveCurrentNetworkPreset();
                        SaveAndApplyConfig();
                        if (wasRunning && (wasTunnel != nowTunnel || nowTunnel))
                            RestartProtection();
                        PushFullStateToUi();
                    }
                    break;
                }

                case "setTtl":
                {
                    byte val = (byte)Math.Clamp(root.GetProperty("value").GetInt32(), 1, 64);
                    _config.FakeTtl = val;
                    SaveCurrentNetworkPreset();
                    SaveAndApplyConfig();
                    PushFullStateToUi();
                    break;
                }

                case "setDns":
                {
                    int val = root.GetProperty("value").GetInt32();
                    switch (val)
                    {
                        case 1:
                            _config.DnsMode = DnsRedirectMode.YandexUdp1253;
                            _config.RedirectDnsIp = "77.88.8.8";
                            _config.RedirectDnsPort = 1253;
                            break;
                        case 2:
                            _config.DnsMode = DnsRedirectMode.OpenDnsUdp5353;
                            _config.RedirectDnsIp = "208.67.222.222";
                            _config.RedirectDnsPort = 5353;
                            break;
                        case 3:
                            _config.DnsMode = DnsRedirectMode.GoogleDoH;
                            break;
                        default:
                            _config.DnsMode = DnsRedirectMode.CloudflareDoH;
                            break;
                    }
                    SaveCurrentNetworkPreset();
                    SaveAndApplyConfig();
                    RestartEngineIfRunning();
                    PushFullStateToUi();
                    break;
                }

                case "setAutoStart":
                {
                    bool enable = root.GetProperty("value").GetBoolean();
                    if (!StartupManager.SetEnabled(enable, out string err))
                    {
                        MessageBox.Show($"Otomatik baslatma ayarlanamadi: {err}", "DPIbox", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                    PushFullStateToUi();
                    break;
                }

                case "setAutoTuneNewNet":
                    _config.AutoTuneOnNewNetwork = root.GetProperty("value").GetBoolean();
                    SaveAndApplyConfig();
                    PushFullStateToUi();
                    break;

                case "setDnsEnabled":
                    _config.EnableSelectiveDnsRedirect = root.GetProperty("value").GetBoolean();
                    SaveAndApplyConfig();
                    RestartEngineIfRunning();
                    PushFullStateToUi();
                    break;

                case "setBlockQuic":
                    _config.BlockQuicForCustomTargets = root.GetProperty("value").GetBoolean();
                    SaveAndApplyConfig();
                    PushFullStateToUi();
                    break;

                case "setMinimizeToTray":
                    _config.MinimizeToTray = root.GetProperty("value").GetBoolean();
                    SaveAndApplyConfig();
                    PushFullStateToUi();
                    break;

                case "setLanguage":
                {
                    string lang = root.GetProperty("value").GetString() ?? "en";
                    _config.Language = lang.Equals("tr", StringComparison.OrdinalIgnoreCase) ? "tr" : "en";
                    SaveAndApplyConfig();
                    PushFullStateToUi();
                    break;
                }

                case "uninstall":
                    PerformUninstall();
                    break;

                case "openGithub":
                    try
                    {
                        Process.Start(new ProcessStartInfo
                        {
                            FileName = "https://github.com/berketerz/DPIbox",
                            UseShellExecute = true
                        });
                    }
                    catch { }
                    break;

                case "getRunningApps":
                    PushRunningAppsToUi();
                    break;

                case "browseApp":
                    BrowseForApp();
                    break;

                case "addApp":
                {
                    var clean = TargetMatcher.NormalizeExe(root.GetProperty("value").GetString() ?? "");
                    if (!string.IsNullOrEmpty(clean) && !_config.CustomApps.Any(a => a.Equals(clean, StringComparison.OrdinalIgnoreCase)))
                    {
                        _config.CustomApps.Add(clean);
                        SaveAndApplyConfig();
                        PushFullStateToUi();
                    }
                    break;
                }

                case "removeApp":
                {
                    var target = root.GetProperty("value").GetString() ?? "";
                    _config.CustomApps.RemoveAll(a => a.Equals(target, StringComparison.OrdinalIgnoreCase));
                    SaveAndApplyConfig();
                    PushFullStateToUi();
                    break;
                }

                case "addDomain":
                {
                    var clean = TargetMatcher.NormalizeDomain(root.GetProperty("value").GetString() ?? "");
                    if (!string.IsNullOrEmpty(clean) && !_config.CustomDomains.Any(d => d.Equals(clean, StringComparison.OrdinalIgnoreCase)))
                    {
                        _config.CustomDomains.Add(clean);
                        SaveAndApplyConfig();
                        PushFullStateToUi();
                    }
                    break;
                }

                case "removeDomain":
                {
                    var target = root.GetProperty("value").GetString() ?? "";
                    _config.CustomDomains.RemoveAll(d => d.Equals(target, StringComparison.OrdinalIgnoreCase));
                    SaveAndApplyConfig();
                    PushFullStateToUi();
                    break;
                }
            }
        }
        catch
        {
            // Ignore malformed messages
        }
    }

    private void BrowseForApp()
    {
        using var ofd = new OpenFileDialog
        {
            Title = "Uygulama (.exe) Sec",
            Filter = "Uygulamalar (*.exe)|*.exe"
        };

        if (ofd.ShowDialog(this) == DialogResult.OK)
        {
            var clean = TargetMatcher.NormalizeExe(ofd.FileName);
            if (!string.IsNullOrEmpty(clean) && !_config.CustomApps.Any(a => a.Equals(clean, StringComparison.OrdinalIgnoreCase)))
            {
                _config.CustomApps.Add(clean);
                SaveAndApplyConfig();
                PushFullStateToUi();
            }
        }
    }

    private void PushRunningAppsToUi()
    {
        if (!_webReady || _webView?.CoreWebView2 == null) return;
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                if (!string.IsNullOrWhiteSpace(p.ProcessName))
                    names.Add(p.ProcessName + ".exe");
            }
            catch { }
            finally { p.Dispose(); }
        }
        string json = JsonSerializer.Serialize(names.OrderBy(n => n).ToList());
        _webView.CoreWebView2.ExecuteScriptAsync($"window.dpiboxRunningApps({json})");
    }

    private void PushFullStateToUi()
    {
        if (IsDisposed) return;
        if (InvokeRequired)
        {
            BeginInvoke(PushFullStateToUi);
            return;
        }
        if (!_webReady || _webView?.CoreWebView2 == null) return;

        var payload = new
        {
            running = IsProtectionRunning,
            tuning = _isAutoTuning,
            mode = (int)_config.Mode,
            ttl = (int)_config.FakeTtl,
            dnsMode = (int)_config.DnsMode,
            autoStart = StartupManager.IsEnabled(),
            autoTuneNewNet = _config.AutoTuneOnNewNetwork,
            dnsEnabled = _config.EnableSelectiveDnsRedirect,
            blockQuic = _config.BlockQuicForCustomTargets,
            minimizeToTray = _config.MinimizeToTray,
            language = _config.Language,
            profiles = _config.Profiles.Select(p => new { id = p.Id, name = p.Name, enabled = p.Enabled }),
            customApps = _config.CustomApps,
            customDomains = _config.CustomDomains
        };

        string json = JsonSerializer.Serialize(payload);
        _webView.CoreWebView2.ExecuteScriptAsync($"window.dpiboxUpdateState({json})");
    }

    private void PushStatsToUi()
    {
        if (!_webReady || _webView?.CoreWebView2 == null || !Visible) return;
        var stats = _engine.GetStats();
        long bypassed = stats.BypassedConnections;
        long extraBytes = stats.ExtraOverheadBytes;
        if (_tunnel.IsRunning)
        {
            var tun = _tunnel.GetStats();
            bypassed += tun.RoutedTargets;
            extraBytes += tun.BytesTransferred;
        }

        var payload = new
        {
            bypassed,
            dns = stats.RedirectedDnsQueries,
            quic = stats.BlockedQuicPackets,
            extraFormatted = FormatBytes(extraBytes)
        };
        string json = JsonSerializer.Serialize(payload);
        _webView.CoreWebView2.ExecuteScriptAsync($"window.dpiboxUpdateStats({json})");
    }

    private void OnEngineLog(string line)
    {
        if (IsDisposed) return;
        if (InvokeRequired)
        {
            BeginInvoke(() => OnEngineLog(line));
            return;
        }

        _logHistory.Enqueue(line);
        while (_logHistory.Count > 150)
            _logHistory.Dequeue();

        PushLogLineToUi(line);
    }

    private void PushLogLineToUi(string line)
    {
        if (!_webReady || _webView?.CoreWebView2 == null) return;
        string json = JsonSerializer.Serialize(line);
        _webView.CoreWebView2.ExecuteScriptAsync($"window.dpiboxAppendLog({json})");
    }

    private void ToggleEngine()
    {
        if (_isAutoTuning) return;

        if (IsProtectionRunning)
        {
            StopProtection();
            return;
        }

        var matcher = new TargetMatcher(_config);
        if (!matcher.HasAnyTargets)
        {
            MessageBox.Show("En az bir profil, uygulama veya web adresi secmelisiniz.", "DPIbox", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        string netId = NetworkIdentity.GetCurrentNetworkId();
        _lastNetworkId = netId;

        if (ApplySavedPresetIfAvailable(netId))
        {
            OnEngineLog($"[{DateTime.Now:HH:mm:ss}] [Ag] Kayitli ayar yuklendi ({_config.Mode}, TTL={_config.FakeTtl}, {_config.DnsMode}).");
        }

        StartProtection();
    }

    private void StartProtection()
    {
        try
        {
            if (IsFallbackTunnelMode(_config.Mode))
            {
                _engine.Stop();
                _tunnel.Start(_config, useHttp2: _config.Mode == BypassMode.FallbackWarpHttp2);
                _engine.Start(_config); // DNS-only live split-tunnel route injection
                OnEngineStateChangedSafe(true);
            }
            else
            {
                _tunnel.Stop();
                _engine.Start(_config);
            }
        }
        catch (Exception ex)
        {
            OnEngineStateChangedSafe(IsProtectionRunning);
            MessageBox.Show(ex.Message, "DPIbox Baslatma Hatasi", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void StopProtection()
    {
        _tunnel.Stop();
        _engine.Stop();
        OnEngineStateChangedSafe(false);
    }

    private void RestartProtection()
    {
        if (!IsProtectionRunning) return;
        StopProtection();
        StartProtection();
    }

    private async Task RunAutoTuneAsync(string networkId)
    {
        if (_isAutoTuning) return;
        _isAutoTuning = true;
        _tunnel.Stop();
        _trayIcon.Text = "DPIbox - Otomatik ayar...";
        PushFullStateToUi();

        try
        {
            var result = await AutoTuner.RunAsync(_engine, _config, OnEngineLog, CancellationToken.None, _tunnel);

            _config.Mode = result.Mode;
            _config.FakeTtl = result.FakeTtl;
            _config.DnsMode = result.DnsMode;
            _config.RedirectDnsIp = result.RedirectDnsIp;
            _config.RedirectDnsPort = result.RedirectDnsPort;

            if (result.Success)
                SaveNetworkPreset(networkId);

            SaveAndApplyConfig();
        }
        catch (Exception ex)
        {
            OnEngineLog($"[{DateTime.Now:HH:mm:ss}] [Oto-Ayar] Hata: {ex.Message}");
            if (!_autoStart)
                MessageBox.Show(ex.Message, "DPIbox Otomatik Ayar Hatasi", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally
        {
            _isAutoTuning = false;
            OnEngineStateChangedSafe(IsProtectionRunning);
        }
    }

    private void OnEngineStateChangedSafe(bool running)
    {
        if (IsDisposed) return;
        if (InvokeRequired)
        {
            BeginInvoke(() => OnEngineStateChangedSafe(running));
            return;
        }

        _trayIcon.Text = running ? "DPIbox - Aktif" : "DPIbox - Kapali";
        PushFullStateToUi();
    }

    private void SaveAndApplyConfig()
    {
        ConfigStore.Save(_config);
        _engine.UpdateConfig(_config);
        _tunnel.UpdateConfig(_config);
    }

    private void RestartEngineIfRunning()
    {
        if (_engine.IsRunning)
        {
            _engine.Stop();
            _engine.Start(_config);
        }
    }

    private bool ApplySavedPresetIfAvailable(string networkId)
    {
        if (string.IsNullOrWhiteSpace(networkId)) return false;
        if (!_config.NetworkPresets.TryGetValue(networkId, out var preset))
            return false;

        _config.Mode = preset.Mode;
        _config.FakeTtl = preset.FakeTtl;
        _config.DnsMode = preset.DnsMode;
        _config.RedirectDnsIp = preset.RedirectDnsIp;
        _config.RedirectDnsPort = preset.RedirectDnsPort;
        return true;
    }

    private void SaveCurrentNetworkPreset() => SaveNetworkPreset(NetworkIdentity.GetCurrentNetworkId());

    private void SaveNetworkPreset(string networkId)
    {
        if (string.IsNullOrWhiteSpace(networkId)) return;
        _config.NetworkPresets[networkId] = new NetworkPreset
        {
            Mode = _config.Mode,
            FakeTtl = _config.FakeTtl,
            DnsMode = _config.DnsMode,
            RedirectDnsIp = _config.RedirectDnsIp,
            RedirectDnsPort = _config.RedirectDnsPort,
            SavedAtUtc = DateTime.UtcNow
        };
    }

    private void OnNetworkAddressChanged(object? sender, EventArgs e)
    {
        if (_exiting || !_engine.IsRunning || _isAutoTuning) return;

        _netChangeCts?.Cancel();
        _netChangeCts = new CancellationTokenSource();
        var token = _netChangeCts.Token;

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(3500, token).ConfigureAwait(false);
                if (_exiting || !_engine.IsRunning || _isAutoTuning) return;

                string newNetId = NetworkIdentity.GetCurrentNetworkId();
                if (newNetId.Equals(_lastNetworkId, StringComparison.OrdinalIgnoreCase)) return;

                _lastNetworkId = newNetId;
                OnEngineLog($"[{DateTime.Now:HH:mm:ss}] [Ag] Ag degisikligi algilandi.");

                if (ApplySavedPresetIfAvailable(newNetId))
                {
                    OnEngineLog($"[{DateTime.Now:HH:mm:ss}] [Ag] Bu ag icin kayitli ayar uygulandi ({_config.Mode}, TTL={_config.FakeTtl}).");
                    SaveAndApplyConfig();
                    RestartEngineIfRunning();
                    PushFullStateToUi();
                }
                else if (_config.AutoTuneOnNewNetwork)
                {
                    await RunAutoTuneAsync(newNetId).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) { }
        }, token);
    }

    private async void RestoreFromTray()
    {
        _allowVisible = true;
        ShowInTaskbar = true;
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
        await EnsureWebViewInitializedAsync();
        PushFullStateToUi();
        PushStatsToUi();
    }

    private void ExitApplication()
    {
        _exiting = true;
        _tunnel.Stop();
        _engine.Stop();
        _trayIcon.Visible = false;
        Close();
    }

    private void PerformUninstall()
    {
        bool tr = _config.Language.Equals("tr", StringComparison.OrdinalIgnoreCase);
        string msg = tr
            ? "DPIbox kaldirilacak:\n\n• WinDivert surucusu durdurulup silinecek\n• Windows otomatik baslatma kaldirilacak\n• DPIbox ayarlari, onbellegi ve uygulama dosyalari silinecek\n\nDevam etmek istiyor musunuz?"
            : "DPIbox will be completely uninstalled:\n\n• WinDivert driver service will be stopped and removed\n• Windows auto-start task will be removed\n• DPIbox settings, cache, and app files will be deleted\n\nDo you want to continue?";
        string title = tr ? "DPIbox'i Kaldir" : "Uninstall DPIbox";

        if (MessageBox.Show(this, msg, title, MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
            return;

        // 1. Stop engine/tunnel and remove auto-start task
        _tunnel.Stop();
        FallbackTunnelManager.CleanupSystemPac();
        _engine.Stop();
        StartupManager.SetEnabled(false, out _);

        // 2. Stop & delete WinDivert kernel service
        TryRunHidden("sc.exe", "stop WinDivert");
        TryRunHidden("sc.exe", "delete WinDivert");

        // 3. Delete LocalAppData WebView2 cache
        try
        {
            string appDataDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "DPIbox");
            if (Directory.Exists(appDataDir))
                Directory.Delete(appDataDir, recursive: true);
        }
        catch { }

        // 4. Delete config file
        try
        {
            if (File.Exists(ConfigStore.DefaultConfigPath))
                File.Delete(ConfigStore.DefaultConfigPath);
        }
        catch { }

        // 5. Schedule deletion of ONLY DPIbox's own files in BaseDirectory after process exits (never touches unrelated files)
        try
        {
            string baseDir = AppContext.BaseDirectory.TrimEnd('\\');
            string[] ownFiles =
            {
                "DPIbox.exe", "DPIbox.dll", "DPIbox.pdb", "DPIbox.deps.json", "DPIbox.runtimeconfig.json",
                "DPIbox.Core.dll", "DPIbox.Core.pdb", "WinDivert.dll", "WinDivert64.sys",
                "WebView2Loader.dll", "usque.exe", "dpibox.config.json"
            };
            string delCmds = string.Join(" & ", ownFiles.Select(f => $"del /f /q \"{Path.Combine(baseDir, f)}\" 2>nul"));
            Process.Start(new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = $"/c timeout /t 2 /nobreak >nul & {delCmds}",
                CreateNoWindow = true,
                UseShellExecute = false
            });
        }
        catch { }

        ExitApplication();
    }

    private static void TryRunHidden(string fileName, string args)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = args,
                CreateNoWindow = true,
                UseShellExecute = false
            });
            p?.WaitForExit(3000);
        }
        catch { }
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!_exiting && _config.MinimizeToTray && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
            return;
        }

        _exiting = true;
        NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged;
        _netChangeCts?.Cancel();
        _netChangeCts?.Dispose();
        _showWindowEvent.Set();
        _statsTimer.Stop();
        _tunnel.Dispose();
        _engine.Dispose();
        _trayIcon.Dispose();
        _showWindowEvent.Dispose();
        _webView?.Dispose();
        _appIcon?.Dispose();
        base.OnFormClosing(e);
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:F1} KB";
        return $"{bytes / (1024.0 * 1024.0):F2} MB";
    }

    private static Icon? LoadEmbeddedIcon(string resourceName)
    {
        try
        {
            using var stream = typeof(MainForm).Assembly.GetManifestResourceStream(resourceName);
            return stream != null ? new Icon(stream) : null;
        }
        catch { return null; }
    }

    private static string? LoadEmbeddedText(string resourceName)
    {
        try
        {
            using var stream = typeof(MainForm).Assembly.GetManifestResourceStream(resourceName);
            if (stream == null) return null;
            using var reader = new StreamReader(stream);
            return reader.ReadToEnd();
        }
        catch { return null; }
    }

    private static string LoadEmbeddedPngDataUri(string resourceName)
    {
        try
        {
            using var stream = typeof(MainForm).Assembly.GetManifestResourceStream(resourceName);
            if (stream == null) return string.Empty;
            using var ms = new MemoryStream();
            stream.CopyTo(ms);
            return "data:image/png;base64," + Convert.ToBase64String(ms.ToArray());
        }
        catch { return string.Empty; }
    }

    [DllImport("user32.dll")]
    private static extern bool ReleaseCapture();

    [DllImport("user32.dll")]
    private static extern IntPtr SendMessage(IntPtr hWnd, int msg, int wParam, int lParam);

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
}
