using System.Diagnostics;

namespace DPIbox.App;

public sealed class RunningAppsDialog : Form
{
    private readonly ListBox _listBox;
    public string? SelectedExe { get; private set; }

    public RunningAppsDialog()
    {
        Text = "Calisan Uygulamadan Sec";
        Size = new Size(380, 420);
        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;

        var infoLabel = new Label
        {
            Text = "DPI uygulanacak calisan uygulamayi secin:",
            Dock = DockStyle.Top,
            Height = 28,
            Padding = new Padding(8, 8, 8, 0)
        };

        _listBox = new ListBox
        {
            Dock = DockStyle.Fill,
            Sorted = true
        };
        _listBox.DoubleClick += (_, _) => ConfirmSelection();

        var btnPanel = new FlowLayoutPanel
        {
            Dock = DockStyle.Bottom,
            Height = 42,
            FlowDirection = FlowDirection.RightToLeft,
            Padding = new Padding(8, 6, 8, 6)
        };

        var btnCancel = new Button { Text = "Iptal", DialogResult = DialogResult.Cancel, Width = 80 };
        var btnOk = new Button { Text = "Ekle", Width = 80 };
        btnOk.Click += (_, _) => ConfirmSelection();

        btnPanel.Controls.Add(btnCancel);
        btnPanel.Controls.Add(btnOk);

        Controls.Add(_listBox);
        Controls.Add(infoLabel);
        Controls.Add(btnPanel);

        AcceptButton = btnOk;
        CancelButton = btnCancel;

        LoadProcesses();
    }

    private void LoadProcesses()
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                if (!string.IsNullOrWhiteSpace(p.ProcessName))
                    names.Add(p.ProcessName + ".exe");
            }
            catch
            {
                // Ignore inaccessible system processes
            }
            finally
            {
                p.Dispose();
            }
        }

        foreach (var name in names.OrderBy(n => n))
            _listBox.Items.Add(name);
    }

    private void ConfirmSelection()
    {
        if (_listBox.SelectedItem is string exe)
        {
            SelectedExe = exe;
            DialogResult = DialogResult.OK;
            Close();
        }
    }
}
