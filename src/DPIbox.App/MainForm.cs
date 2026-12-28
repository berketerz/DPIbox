using System.Net.NetworkInformation;
using DPIbox.Core.Engine;
using DPIbox.Core.Models;
using DPIbox.Core.Network;

namespace DPIbox.App;

public sealed class MainForm : Form
{
    private readonly DpiEngine _engine = new();
    private DpiConfig _config;

    private readonly Button _btnToggle;
    private readonly Button _btnAutoTune;
    private readonly Label _lblStatus;
    private readonly Label _lblStats;
    private readonly ComboBox _cmbMode;
    private readonly ComboBox _cmbDnsServer;
    private readonly NumericUpDown _numTtl;
    private readonly CheckBox _chkBlockQuicCustom;
    private readonly CheckBox _chkDnsRedirect;
    private readonly CheckBox _chkAutoStart;
    private readonly CheckBox _chkAutoTuneNewNet;

    private readonly CheckedListBox _lstProfiles;
    private readonly TextBox _txtProfileDetails;

    private readonly ListBox _lstApps;
    private readonly ListBox _lstDomains;
    private readonly TextBox _txtDomainInput;
    private readonly TextBox _txtLog;

    private readonly NotifyIcon _trayIcon;
    private readonly System.Windows.Forms.Timer _statsTimer;
    private readonly EventWaitHandle _showWindowEvent;
    private readonly Thread _showWindowListener;
    private readonly Icon? _appIcon;
    private readonly Image? _appLogo;

    private bool _exiting;
    private readonly bool _autoStart;
    private bool _allowVisible;
    private bool _suppressAutoStartEvent;
    private bool _suppressControlEvents;
    private bool _isAutoTuning;
    private string _lastNetworkId = string.Empty;
    private CancellationTokenSource? _netChangeCts;

    public MainForm(bool autoStart = false)
    {
        _autoStart = autoStart;
        _allowVisible = !autoStart;
        _config = ConfigStore.Load();

        Text = "DPIbox";
        Size = new Size(640, 540);
        MinimumSize = new Size(560, 460);
        StartPosition = FormStartPosition.CenterScreen;

        _appIcon = LoadEmbeddedIcon("DPIbox.App.Assets.dpibox.ico");
        _appLogo = LoadEmbeddedImage("DPIbox.App.Assets.dpibox.png");
        if (_appIcon != null)
            Icon = _appIcon;

        // Top control panel (classic native Windows look)
        var topPanel = new Panel
        {
            Dock = DockStyle.Top,
            Height = 152,
            Padding = new Padding(10)
        };

        var picLogo = new PictureBox
        {
            Location = new Point(12, 10),
            Size = new Size(46, 46),
            SizeMode = PictureBoxSizeMode.Zoom,
            Image = _appLogo
        };

        _btnToggle = new Button
        {
            Text = "Baslat",
            Location = new Point(70, 16),
            Size = new Size(105, 34)
        };
        _btnToggle.Click += (_, _) => ToggleEngine();

        _btnAutoTune = new Button
        {
            Text = "Otomatik Ayarla",
            Location = new Point(182, 16),
            Size = new Size(122, 34)
        };
        _btnAutoTune.Click += async (_, _) => await RunAutoTuneAsync(NetworkIdentity.GetCurrentNetworkId());

        _lblStatus = new Label
        {
            Text = "Durum: Kapali",
            Location = new Point(314, 24),
            AutoSize = true,
            Font = new Font(Font, FontStyle.Bold)
        };

        var lblMode = new Label
        {
            Text = "Mod:",
            Location = new Point(12, 68),
            AutoSize = true
        };

        _cmbMode = new ComboBox
        {
            Location = new Point(52, 64),
            Width = 310,
            DropDownStyle = ComboBoxStyle.DropDownList
        };
        _cmbMode.Items.Add("Turkiye Ozel (WrongSeq + 2-Bayt Bolme)");
        _cmbMode.Items.Add("Turkiye Ozel 2 (WrongSeq + Ters Sira Bolme)");
        _cmbMode.Items.Add("Turkiye Agresif (Bozuk Checksum + 2-Bayt Bolme)");
        _cmbMode.Items.Add("Turkiye Agresif 2 (Bozuk Checksum + Ters Sira)");
        _cmbMode.Items.Add("Temiz 2-Bayt Bolme (Sahte Paketsiz)");
        _cmbMode.Items.Add("Ters Sira 2-Bayt Bolme (Disorder)");
        int modeIdx = (int)_config.Mode;
        _cmbMode.SelectedIndex = modeIdx >= 0 && modeIdx < _cmbMode.Items.Count ? modeIdx : 2;
        _cmbMode.SelectedIndexChanged += (_, _) => OnModeChanged();

        var lblTtl = new Label
        {
            Text = "TTL:",
            Location = new Point(372, 68),
            AutoSize = true
        };

        _numTtl = new NumericUpDown
        {
            Location = new Point(406, 64),
            Width = 48,
            Minimum = 1,
            Maximum = 15,
            Value = Math.Clamp(_config.FakeTtl, (byte)1, (byte)15)
        };
        _numTtl.ValueChanged += (_, _) =>
        {
            if (_suppressControlEvents) return;
            _config.FakeTtl = (byte)_numTtl.Value;
            SaveCurrentNetworkPreset();
            SaveAndApplyConfig();
        };

        _chkBlockQuicCustom = new CheckBox
        {
            Text = "QUIC (UDP 443) engelle",
            Location = new Point(464, 66),
            AutoSize = true,
            Checked = _config.BlockQuicForCustomTargets
        };
        _chkBlockQuicCustom.CheckedChanged += (_, _) =>
        {
            _config.BlockQuicForCustomTargets = _chkBlockQuicCustom.Checked;
            SaveAndApplyConfig();
        };

        _chkDnsRedirect = new CheckBox
        {
            Text = "Secili siteler icin DNS yonlendir:",
            Location = new Point(12, 96),
            AutoSize = true,
            Checked = _config.EnableSelectiveDnsRedirect
        };
        _chkDnsRedirect.CheckedChanged += (_, _) =>
        {
            _config.EnableSelectiveDnsRedirect = _chkDnsRedirect.Checked;
            SaveAndApplyConfig();
            RestartEngineIfRunning();
        };

        _cmbDnsServer = new ComboBox
        {
            Location = new Point(214, 92),
            Width = 265,
            DropDownStyle = ComboBoxStyle.DropDownList
        };
        _cmbDnsServer.Items.Add("Cloudflare DoH (1.1.1.1 - Onerilen / IPv4+IPv6)");
        _cmbDnsServer.Items.Add("Yandex UDP (77.88.8.8:1253)");
        _cmbDnsServer.Items.Add("OpenDNS UDP (208.67.222.222:5353)");
        _cmbDnsServer.SelectedIndex = (int)_config.DnsMode;
        _cmbDnsServer.SelectedIndexChanged += (_, _) => OnDnsServerChanged();

        _chkAutoStart = new CheckBox
        {
            Text = "Windows acilisinda otomatik baslat",
            Location = new Point(12, 122),
            AutoSize = true,
            Checked = StartupManager.IsEnabled()
        };
        _chkAutoStart.CheckedChanged += (_, _) => OnAutoStartChanged();

        _chkAutoTuneNewNet = new CheckBox
        {
            Text = "Yeni agda otomatik ayarla",
            Location = new Point(250, 122),
            AutoSize = true,
            Checked = _config.AutoTuneOnNewNetwork
        };
        _chkAutoTuneNewNet.CheckedChanged += (_, _) =>
        {
            _config.AutoTuneOnNewNetwork = _chkAutoTuneNewNet.Checked;
            SaveAndApplyConfig();
        };

        topPanel.Controls.AddRange(new Control[]
        {
            picLogo, _btnToggle, _btnAutoTune, _lblStatus, lblMode, _cmbMode, lblTtl, _numTtl, _chkBlockQuicCustom, _chkDnsRedirect, _cmbDnsServer, _chkAutoStart, _chkAutoTuneNewNet
        });

        // Bottom stats bar
        var bottomPanel = new Panel
        {
            Dock = DockStyle.Bottom,
            Height = 28,
            Padding = new Padding(10, 5, 10, 4)
        };

        _lblStats = new Label
        {
            Text = "Bypass: 0  |  DNS: 0  |  QUIC Engel: 0  |  Ekstra Veri: 0 B",
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleLeft
        };
        bottomPanel.Controls.Add(_lblStats);

        // Tabs
        var tabs = new TabControl { Dock = DockStyle.Fill };

        // Tab 1: Built-in Profiles (Roblox, Discord)
        var tabProfiles = new TabPage("Hazir Profiller");
        var profileSplit = new SplitContainer
        {
            Dock = DockStyle.Fill,
            Orientation = Orientation.Horizontal,
            SplitterDistance = 150
        };

        _lstProfiles = new CheckedListBox
        {
            Dock = DockStyle.Fill,
            CheckOnClick = true
        };
        _lstProfiles.ItemCheck += OnProfileItemCheck;
        _lstProfiles.SelectedIndexChanged += (_, _) => ShowSelectedProfileDetails();

        _txtProfileDetails = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical
        };

        profileSplit.Panel1.Controls.Add(_lstProfiles);
        profileSplit.Panel2.Controls.Add(_txtProfileDetails);
        tabProfiles.Controls.Add(profileSplit);

        // Tab 2: Custom Apps
        var tabApps = new TabPage("Secili Uygulamalar");
        var appBtnBar = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            Height = 38,
            Padding = new Padding(6, 5, 6, 4)
        };
        var btnBrowseApp = new Button { Text = ".exe Sec...", Width = 95 };
        btnBrowseApp.Click += (_, _) => BrowseForApp();
        var btnRunningApp = new Button { Text = "Calisan Uygulamadan Sec...", Width = 175 };
        btnRunningApp.Click += (_, _) => PickRunningApp();
        var btnRemoveApp = new Button { Text = "Kaldir", Width = 80 };
        btnRemoveApp.Click += (_, _) => RemoveSelectedApp();
        appBtnBar.Controls.AddRange(new Control[] { btnBrowseApp, btnRunningApp, btnRemoveApp });

        _lstApps = new ListBox { Dock = DockStyle.Fill };
        tabApps.Controls.Add(_lstApps);
        tabApps.Controls.Add(appBtnBar);

        // Tab 3: Custom Domains
        var tabDomains = new TabPage("Secili Web Adresleri");
        var domTopBar = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            Height = 38,
            Padding = new Padding(6, 6, 6, 4)
        };
        _txtDomainInput = new TextBox { Width = 280, PlaceholderText = "ornek.com" };
        _txtDomainInput.KeyDown += (_, e) =>
        {
            if (e.KeyCode == Keys.Enter)
            {
                e.SuppressKeyPress = true;
                AddCustomDomain();
            }
        };
        var btnAddDomain = new Button { Text = "Ekle", Width = 75 };
        btnAddDomain.Click += (_, _) => AddCustomDomain();
        var btnRemoveDomain = new Button { Text = "Kaldir", Width = 75 };
        btnRemoveDomain.Click += (_, _) => RemoveSelectedDomain();
        domTopBar.Controls.AddRange(new Control[] { _txtDomainInput, btnAddDomain, btnRemoveDomain });

        _lstDomains = new ListBox { Dock = DockStyle.Fill };
        tabDomains.Controls.Add(_lstDomains);
        tabDomains.Controls.Add(domTopBar);

        // Tab 4: Live Log
        var tabLog = new TabPage("Canli Gunluk");
        var logTopBar = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            Height = 36,
            Padding = new Padding(6, 5, 6, 4)
        };
        _txtLog = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            Font = new Font("Consolas", 9f)
        };

        var btnClearLog = new Button { Text = "Temizle", Width = 80 };
        btnClearLog.Click += (_, _) => _txtLog.Clear();
        logTopBar.Controls.Add(btnClearLog);

        tabLog.Controls.Add(_txtLog);
        tabLog.Controls.Add(logTopBar);

        tabs.TabPages.AddRange(new[] { tabProfiles, tabApps, tabDomains, tabLog });

        Controls.Add(tabs);
        Controls.Add(topPanel);
        Controls.Add(bottomPanel);

        // System tray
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

        // Engine events & stats timer
        _engine.OnLog += AppendLogSafe;
        _engine.OnStateChanged += OnEngineStateChangedSafe;

        _statsTimer = new System.Windows.Forms.Timer { Interval = 1000 };
        _statsTimer.Tick += (_, _) => UpdateStatsLabel();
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

        PopulateListsFromConfig();
        _lastNetworkId = NetworkIdentity.GetCurrentNetworkId();
        ApplySavedPresetIfAvailable(_lastNetworkId);
        NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;

        if (_autoStart)
        {
            ShowInTaskbar = false;
            WindowState = FormWindowState.Minimized;
            // Start engine silently without ever showing the window
            CreateHandle();
            ToggleEngine();
        }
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

    private void PopulateListsFromConfig()
    {
        _lstProfiles.Items.Clear();
        foreach (var profile in _config.Profiles)
            _lstProfiles.Items.Add(profile.Name, profile.Enabled);

        if (_lstProfiles.Items.Count > 0)
            _lstProfiles.SelectedIndex = 0;

        _lstApps.Items.Clear();
        foreach (var app in _config.CustomApps)
            _lstApps.Items.Add(app);

        _lstDomains.Items.Clear();
        foreach (var dom in _config.CustomDomains)
            _lstDomains.Items.Add(dom);
    }

    private void ShowSelectedProfileDetails()
    {
        int idx = _lstProfiles.SelectedIndex;
        if (idx < 0 || idx >= _config.Profiles.Count)
        {
            _txtProfileDetails.Text = string.Empty;
            return;
        }

        var p = _config.Profiles[idx];
        _txtProfileDetails.Text =
            $"Profil: {p.Name}{Environment.NewLine}" +
            $"QUIC (UDP 443) Engelleme: {(p.BlockQuic ? "Acik (onerilen)" : "Kapali")}{Environment.NewLine}" +
            $"Uygulamalar: {string.Join(", ", p.Executables)}{Environment.NewLine}" +
            $"Web / CDN Adresleri: {string.Join(", ", p.Domains)}";
    }

    private void OnProfileItemCheck(object? sender, ItemCheckEventArgs e)
    {
        if (e.Index < 0 || e.Index >= _config.Profiles.Count)
            return;

        _config.Profiles[e.Index].Enabled = e.NewValue == CheckState.Checked;
        SaveAndApplyConfig();
    }

    private void OnModeChanged()
    {
        if (_suppressControlEvents || _cmbMode.SelectedIndex < 0) return;
        _config.Mode = (BypassMode)_cmbMode.SelectedIndex;
        SaveCurrentNetworkPreset();
        SaveAndApplyConfig();
    }

    private void OnAutoStartChanged()
    {
        if (_suppressAutoStartEvent) return;
        bool wantEnable = _chkAutoStart.Checked;
        if (!StartupManager.SetEnabled(wantEnable, out string err))
        {
            _suppressAutoStartEvent = true;
            _chkAutoStart.Checked = !wantEnable;
            _suppressAutoStartEvent = false;
            MessageBox.Show(
                $"Otomatik baslatma ayarlanamadi: {err}",
                "DPIbox",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
        }
    }

    private void OnDnsServerChanged()
    {
        if (_suppressControlEvents) return;
        switch (_cmbDnsServer.SelectedIndex)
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
            default:
                _config.DnsMode = DnsRedirectMode.CloudflareDoH;
                break;
        }
        SaveCurrentNetworkPreset();
        SaveAndApplyConfig();
        RestartEngineIfRunning();
    }

    private void RestartEngineIfRunning()
    {
        if (_engine.IsRunning)
        {
            _engine.Stop();
            _engine.Start(_config);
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
            AddCustomApp(Path.GetFileName(ofd.FileName));
    }

    private void PickRunningApp()
    {
        using var dlg = new RunningAppsDialog();
        if (dlg.ShowDialog(this) == DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.SelectedExe))
            AddCustomApp(dlg.SelectedExe);
    }

    private void AddCustomApp(string exeName)
    {
        var clean = TargetMatcher.NormalizeExe(exeName);
        if (string.IsNullOrEmpty(clean)) return;

        if (_config.CustomApps.Any(a => a.Equals(clean, StringComparison.OrdinalIgnoreCase)))
            return;

        _config.CustomApps.Add(clean);
        _lstApps.Items.Add(clean);
        SaveAndApplyConfig();
    }

    private void RemoveSelectedApp()
    {
        if (_lstApps.SelectedItem is not string selected) return;
        _config.CustomApps.RemoveAll(a => a.Equals(selected, StringComparison.OrdinalIgnoreCase));
        _lstApps.Items.Remove(selected);
        SaveAndApplyConfig();
    }

    private void AddCustomDomain()
    {
        var clean = TargetMatcher.NormalizeDomain(_txtDomainInput.Text);
        if (string.IsNullOrEmpty(clean)) return;

        if (!_config.CustomDomains.Any(d => d.Equals(clean, StringComparison.OrdinalIgnoreCase)))
        {
            _config.CustomDomains.Add(clean);
            _lstDomains.Items.Add(clean);
            SaveAndApplyConfig();
        }
        _txtDomainInput.Clear();
    }

    private void RemoveSelectedDomain()
    {
        if (_lstDomains.SelectedItem is not string selected) return;
        _config.CustomDomains.RemoveAll(d => d.Equals(selected, StringComparison.OrdinalIgnoreCase));
        _lstDomains.Items.Remove(selected);
        SaveAndApplyConfig();
    }

    private void SaveAndApplyConfig()
    {
        ConfigStore.Save(_config);
        _engine.UpdateConfig(_config);
    }

    private void ToggleEngine()
    {
        if (_isAutoTuning) return;

        if (_engine.IsRunning)
        {
            _engine.Stop();
            return;
        }

        var matcher = new TargetMatcher(_config);
        if (!matcher.HasAnyTargets)
        {
            MessageBox.Show(
                "En az bir profil, uygulama veya web adresi secmelisiniz.",
                "DPIbox",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            return;
        }

        string netId = NetworkIdentity.GetCurrentNetworkId();
        _lastNetworkId = netId;

        if (ApplySavedPresetIfAvailable(netId))
        {
            AppendLogSafe($"[{DateTime.Now:HH:mm:ss}] [Ag] Kayitli ayar yuklendi ({_config.Mode}, TTL={_config.FakeTtl}, {_config.DnsMode}).");
        }
        else if (_config.AutoTuneOnNewNetwork)
        {
            _ = RunAutoTuneAsync(netId);
            return;
        }

        try
        {
            _engine.Start(_config);
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                ex.Message,
                "DPIbox Baslatma Hatasi",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
        }
    }

    private async Task RunAutoTuneAsync(string networkId)
    {
        if (_isAutoTuning) return;
        _isAutoTuning = true;
        SetTuningUiState(true);

        try
        {
            var result = await AutoTuner.RunAsync(_engine, _config, AppendLogSafe);

            _config.Mode = result.Mode;
            _config.FakeTtl = result.FakeTtl;
            _config.DnsMode = result.DnsMode;
            _config.RedirectDnsIp = result.RedirectDnsIp;
            _config.RedirectDnsPort = result.RedirectDnsPort;

            if (result.Success)
                SaveNetworkPreset(networkId);

            SaveAndApplyConfig();
            SyncControlsFromConfig();
        }
        catch (Exception ex)
        {
            AppendLogSafe($"[{DateTime.Now:HH:mm:ss}] [Oto-Ayar] Hata: {ex.Message}");
            if (!_autoStart)
            {
                MessageBox.Show(
                    ex.Message,
                    "DPIbox Otomatik Ayar Hatasi",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error);
            }
        }
        finally
        {
            _isAutoTuning = false;
            SetTuningUiState(false);
        }
    }

    private void SetTuningUiState(bool tuning)
    {
        if (InvokeRequired)
        {
            BeginInvoke(() => SetTuningUiState(tuning));
            return;
        }

        _btnToggle.Enabled = !tuning;
        _btnAutoTune.Enabled = !tuning;
        _cmbMode.Enabled = !tuning;
        _numTtl.Enabled = !tuning;
        _cmbDnsServer.Enabled = !tuning;
        if (tuning)
        {
            _lblStatus.Text = "Durum: Otomatik ayar araniyor...";
            _trayIcon.Text = "DPIbox - Otomatik ayar...";
        }
        else
        {
            OnEngineStateChangedSafe(_engine.IsRunning);
        }
    }

    private void SyncControlsFromConfig()
    {
        if (InvokeRequired)
        {
            BeginInvoke(SyncControlsFromConfig);
            return;
        }

        _suppressControlEvents = true;
        try
        {
            int mIdx = (int)_config.Mode;
            if (mIdx >= 0 && mIdx < _cmbMode.Items.Count)
                _cmbMode.SelectedIndex = mIdx;
            _numTtl.Value = Math.Clamp(_config.FakeTtl, (byte)1, (byte)15);
            int dIdx = (int)_config.DnsMode;
            if (dIdx >= 0 && dIdx < _cmbDnsServer.Items.Count)
                _cmbDnsServer.SelectedIndex = dIdx;
            _chkDnsRedirect.Checked = _config.EnableSelectiveDnsRedirect;
        }
        finally
        {
            _suppressControlEvents = false;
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
        SyncControlsFromConfig();
        return true;
    }

    private void SaveCurrentNetworkPreset()
    {
        string netId = NetworkIdentity.GetCurrentNetworkId();
        SaveNetworkPreset(netId);
    }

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
        if (_exiting || !_engine.IsRunning || _isAutoTuning)
            return;

        _netChangeCts?.Cancel();
        _netChangeCts = new CancellationTokenSource();
        var token = _netChangeCts.Token;

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(3500, token).ConfigureAwait(false);
                if (_exiting || !_engine.IsRunning || _isAutoTuning)
                    return;

                string newNetId = NetworkIdentity.GetCurrentNetworkId();
                if (newNetId.Equals(_lastNetworkId, StringComparison.OrdinalIgnoreCase))
                    return;

                _lastNetworkId = newNetId;
                AppendLogSafe($"[{DateTime.Now:HH:mm:ss}] [Ag] Ag degisikligi algilandi.");

                if (ApplySavedPresetIfAvailable(newNetId))
                {
                    AppendLogSafe($"[{DateTime.Now:HH:mm:ss}] [Ag] Bu ag icin kayitli ayar uygulandi ({_config.Mode}, TTL={_config.FakeTtl}).");
                    SaveAndApplyConfig();
                    RestartEngineIfRunning();
                }
                else if (_config.AutoTuneOnNewNetwork)
                {
                    await RunAutoTuneAsync(newNetId).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
            }
        }, token);
    }

    private void OnEngineStateChangedSafe(bool running)
    {
        if (InvokeRequired)
        {
            BeginInvoke(() => OnEngineStateChangedSafe(running));
            return;
        }

        _btnToggle.Text = running ? "Durdur" : "Baslat";
        _lblStatus.Text = running ? "Durum: Aktif (Secili hedefler korunuyor)" : "Durum: Kapali";
        _trayIcon.Text = running ? "DPIbox - Aktif" : "DPIbox - Kapali";
    }

    private void UpdateStatsLabel()
    {
        var stats = _engine.GetStats();
        _lblStats.Text =
            $"Bypass: {stats.BypassedConnections}  |  DNS: {stats.RedirectedDnsQueries}  |  QUIC Engel: {stats.BlockedQuicPackets}  |  Ekstra Veri: {FormatBytes(stats.ExtraOverheadBytes)}";
    }

    private void AppendLogSafe(string line)
    {
        if (IsDisposed) return;
        if (InvokeRequired)
        {
            BeginInvoke(() => AppendLogSafe(line));
            return;
        }

        if (_txtLog.TextLength > 32000)
            _txtLog.Clear();

        _txtLog.AppendText(line + Environment.NewLine);
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:F1} KB";
        return $"{bytes / (1024.0 * 1024.0):F2} MB";
    }

    private void RestoreFromTray()
    {
        _allowVisible = true;
        ShowInTaskbar = true;
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
    }

    private void ExitApplication()
    {
        _exiting = true;
        _engine.Stop();
        _trayIcon.Visible = false;
        Close();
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
        _engine.Dispose();
        _trayIcon.Dispose();
        _showWindowEvent.Dispose();
        _appIcon?.Dispose();
        _appLogo?.Dispose();
        base.OnFormClosing(e);
    }

    private static Icon? LoadEmbeddedIcon(string resourceName)
    {
        try
        {
            using var stream = typeof(MainForm).Assembly.GetManifestResourceStream(resourceName);
            return stream != null ? new Icon(stream) : null;
        }
        catch
        {
            return null;
        }
    }

    private static Image? LoadEmbeddedImage(string resourceName)
    {
        try
        {
            using var stream = typeof(MainForm).Assembly.GetManifestResourceStream(resourceName);
            if (stream == null) return null;
            using var tmp = Image.FromStream(stream);
            return new Bitmap(tmp);
        }
        catch
        {
            return null;
        }
    }
}
