using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using LocalhostPortScanner.Core;
using LocalhostPortScanner.Sys;
using WUH.Shared;

namespace LocalhostPortScanner.UI
{
    public sealed class MainForm : UtilityForm
    {
        private const string AppName = "Localhost Port Scanner";
        private const int WatchSeconds = 5;

        private readonly bool _sample;
        private readonly StatusPanel _status;
        private readonly ComboBox _host;
        private readonly CheckBox _lan;
        private readonly ComboBox _preset;
        private readonly TextBox _custom;
        private readonly Button _scan;
        private readonly CheckBox _watch;
        private readonly ProgressBar _progress;
        private readonly ThemedListView _list;
        private readonly Label _count;
        private readonly Button _open, _copyUrl, _copyRow, _end, _export;
        private readonly System.Windows.Forms.Timer _tick = new System.Windows.Forms.Timer { Interval = 120 };
        private readonly System.Windows.Forms.Timer _watchTimer = new System.Windows.Forms.Timer { Interval = WatchSeconds * 1000 };
        private readonly List<IPAddress> _own;

        private CancellationTokenSource _cts;
        private ScanSession _session;
        private bool _running;
        private bool _sizing;
        private List<ScanResult> _results = new List<ScanResult>();
        private List<ScanResult> _live = new List<ScanResult>();

        public MainForm() : base(AppName, "See what is listening on this PC: open ports, the program behind them, and what they answer.", 800)
        {
            _sample = Environment.GetEnvironmentVariable("WUH_SAMPLE") != null;
            _own = _sample ? new List<IPAddress>() : OwnAddresses.Read();

            _status = NewStatusPanel();
            _status.Visible = false;
            Root.Controls.Add(_status);

            // target
            _host = new ComboBox { Width = S(200), Font = new Font("Segoe UI", 10f), AccessibleName = "Host to scan", BackColor = Theme.InputBackground, ForeColor = Theme.Text };
            _host.Items.AddRange(new object[] { "localhost", "127.0.0.1", "::1" });
            _host.Text = "localhost";
            _lan = Option("Include this PC's own network addresses");
            _lan.Margin = new Padding(S(12), S(6), 0, 0);
            _lan.AccessibleName = "Include this PC's own network addresses";
            _lan.CheckedChanged += (s, e) => LanChanged();
            Root.Controls.Add(Row(Inline("Host"), _host, _lan));

            // ports
            _preset = new ComboBox { Width = S(200), DropDownStyle = ComboBoxStyle.DropDownList, Font = new Font("Segoe UI", 10f), AccessibleName = "Ports to scan", BackColor = Theme.InputBackground, ForeColor = Theme.Text };
            _preset.Items.AddRange(new object[] { PortSpec.PresetCommon, PortSpec.Preset1024, PortSpec.PresetAll, PortSpec.PresetCustom });
            _preset.SelectedIndex = 0;
            _custom = new TextBox { Width = S(300), Font = new Font("Segoe UI", 10f), Enabled = false, AccessibleName = "Custom ports", BackColor = Theme.InputBackground, ForeColor = Theme.Text, BorderStyle = BorderStyle.FixedSingle, Margin = new Padding(S(12), S(3), 0, 0) };
            _preset.SelectedIndexChanged += (s, e) => { _custom.Enabled = (string)_preset.SelectedItem == PortSpec.PresetCustom; if (_custom.Enabled) _custom.Focus(); };
            Root.Controls.Add(Row(Inline("Ports"), _preset, _custom));

            // actions
            _scan = PrimaryButton("Scan", 96);
            _watch = Option("Watch (rescan every " + WatchSeconds + " s)");
            _watch.Margin = new Padding(S(14), S(8), 0, 0);
            _watch.AccessibleName = "Watch: rescan every " + WatchSeconds + " seconds";
            _progress = new ProgressBar { Width = S(240), Height = S(10), Margin = new Padding(S(14), S(12), 0, 0), Visible = false, Style = ProgressBarStyle.Continuous };
            var scanRow = Row(_scan, _watch, _progress);
            scanRow.Margin = new Padding(0, S(8), 0, S(6));
            Root.Controls.Add(scanRow);

            _list = new ThemedListView(Theme)
            {
                Size = new Size(ContentWidth, S(260)),
                Margin = new Padding(0, S(2), 0, S(6)),
                AccessibleName = "Open ports",
                ShowItemToolTips = true,
            };
            _list.Columns.Add("Port", S(60));
            _list.Columns.Add("Address", S(84));
            _list.Columns.Add("Service guess", S(124));
            _list.Columns.Add("Program", S(116));
            _list.Columns.Add("PID", S(62));
            _list.Columns.Add("Change", S(72));
            _list.Columns.Add("What answered", S(200));
            _list.SelectedIndexChanged += (s, e) => UpdateButtons();
            Root.Controls.Add(_list);

            _count = new Label { AutoSize = true, ForeColor = Theme.MutedText, Font = new Font("Segoe UI", 8.75f), Margin = new Padding(0, 0, 0, S(10)), UseMnemonic = false, MaximumSize = new Size(ContentWidth, 0) };
            Root.Controls.Add(_count);

            _open = SecondaryButton("Open in browser", 130);
            _copyUrl = SecondaryButton("Copy URL", 90);
            _copyRow = SecondaryButton("Copy row", 90);
            _end = SecondaryButton("End process…", 118);
            _export = SecondaryButton("Export CSV", 100);
            var close = SecondaryButton("Close", 80);
            Root.Controls.Add(ButtonRow(close, _export, _end, _copyRow, _copyUrl, _open));
            Root.Controls.Add(FooterLabel(
                "Version " + Version + "  ·  Only this PC is scanned. Open ports get one short request, and nothing leaves this PC. Hover over a row for the full details."));

            _scan.Click += (s, e) => { if (_running) CancelScan(); else StartScan(false); };
            _watch.CheckedChanged += (s, e) => WatchChanged();
            _open.Click += (s, e) => OpenSelected();
            _copyUrl.Click += (s, e) => CopyText(Selected?.Url);
            _copyRow.Click += (s, e) => CopyText(Selected?.ToRowText());
            _end.Click += (s, e) => EndSelected();
            _export.Click += (s, e) => ExportCsv();
            close.Click += (s, e) => Close();
            _tick.Tick += (s, e) => Pump();
            _watchTimer.Tick += (s, e) => { _watchTimer.Stop(); if (_watch.Checked && !_running) StartScan(true); };
            _custom.KeyPress += (s, e) => { if (e.KeyChar == (char)Keys.Enter) { e.Handled = true; StartScan(false); } };
            AcceptButton = _scan;
            CancelButton = close;
            UpdateButtons();
        }

        private FlowLayoutPanel Row(params Control[] controls)
        {
            var row = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, S(2), 0, S(2)) };
            row.Controls.AddRange(controls);
            return row;
        }

        private Label Inline(string text) => new Label
        {
            Text = text, AutoSize = true, Font = new Font("Segoe UI Semibold", 9.75f), ForeColor = Theme.Text,
            Margin = new Padding(0, S(6), S(8), 0), MinimumSize = new Size(S(44), 0), UseMnemonic = false,
        };

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            SizeLastColumn();
            StartScan(false);
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            _watchTimer.Stop();
            _tick.Stop();
            _cts?.Cancel();
            base.OnFormClosing(e);
        }

        private ScanResult Selected => _list.SelectedItems.Count == 1 ? (ScanResult)_list.SelectedItems[0].Tag : null;

        private void UpdateButtons()
        {
            var r = Selected;
            _open.Enabled = r?.Url != null;
            _copyUrl.Enabled = r?.Url != null;
            _copyRow.Enabled = r != null;
            _end.Enabled = r != null && r.Pid != 0 && r.ProtectedReason == null && r.Change != "Closed";
            _export.Enabled = _list.Items.Count > 0;
        }

        private void ShowStatus(StatusKind kind, string message, string detail = null)
        {
            _status.Show(kind, message, detail);
            _status.Visible = true;
        }

        private void LanChanged()
        {
            foreach (var a in _own.Select(a => a.ToString()))
            {
                if (_lan.Checked) { if (!_host.Items.Contains(a)) _host.Items.Add(a); }
                else _host.Items.Remove(a);
            }
        }

        private void SetBusy(bool busy)
        {
            _running = busy;
            _scan.Text = busy ? "Cancel" : "Scan";
            _host.Enabled = _lan.Enabled = _preset.Enabled = !busy;
            _custom.Enabled = !busy && (string)_preset.SelectedItem == PortSpec.PresetCustom;
            _progress.Visible = busy;
        }

        private void CancelScan()
        {
            _watch.Checked = false;
            _cts?.Cancel();
        }

        private void WatchChanged()
        {
            _watchTimer.Stop();
            if (_watch.Checked && !_running)
            {
                if (_results.Count == 0 && !_sample) StartScan(false);
                else _watchTimer.Start();
            }
        }

        private async void StartScan(bool rescan)
        {
            if (_running) return;

            var host = HostPolicy.Resolve(_host.Text, _own, _lan.Checked);
            if (!host.Ok) { ShowStatus(StatusKind.Warning, "That address cannot be scanned.", host.Error); return; }
            var preset = (string)_preset.SelectedItem;
            var ports = preset == PortSpec.PresetCustom ? PortSpec.Parse(_custom.Text) : PortSpec.ForPreset(preset);
            if (!ports.Ok) { ShowStatus(StatusKind.Warning, "Check the ports.", ports.Error); return; }
            _status.Visible = false;

            if (_sample)
            {
                _results = SampleData.Rows();
                Fill(_results);
                _count.Text = _results.Count(r => r.Change != "Closed") + " open ports on localhost  ·  1 opened and 1 closed since the last scan  ·  sample data";
                return;
            }

            var previous = rescan ? _results.Where(r => r.Change != "Closed").ToDictionary(r => r.Key) : null;
            ScanSession session;
            try { session = new ScanSession(host.Targets, ports.Ports, _own, _lan.Checked, previous); }
            catch (InvalidOperationException ex) { ShowStatus(StatusKind.Warning, "That address cannot be scanned.", ex.Message); return; }

            _session = session;
            _cts = new CancellationTokenSource();
            var token = _cts.Token;
            _live = new List<ScanResult>();
            if (!rescan) { _list.Items.Clear(); _results = new List<ScanResult>(); }
            _progress.Maximum = Math.Max(1, session.Total);
            _progress.Value = 0;
            SetBusy(true);
            UpdateButtons();
            _count.Text = "Scanning " + session.Total + " " + (session.Total == 1 ? "port" : "ports") + " on " + _host.Text.Trim() + "…";
            _tick.Start();
            var watch = Stopwatch.StartNew();
            string failure = null;
            try { await Task.Run(() => session.RunAsync(token)); }
            catch (Exception ex) { failure = ex.GetType().Name; }
            _tick.Stop();
            if (IsDisposed) return;
            Pump();
            SetBusy(false);

            if (failure != null) { ShowStatus(StatusKind.Error, "The scan stopped unexpectedly.", "Error type: " + failure); return; }
            var found = ScanSession.Sorted(_live);
            var opened = 0;
            var closed = 0;
            if (rescan)
            {
                var keys = new HashSet<string>(found.Select(r => r.Key));
                foreach (var r in found) if (!previous.ContainsKey(r.Key)) { r.Change = "New"; opened++; }
                foreach (var old in previous.Values.Where(o => !keys.Contains(o.Key)))
                {
                    found.Add(CloneClosed(old));
                    closed++;
                }
                found = ScanSession.Sorted(found);
            }
            _results = found;
            Fill(found);
            var open = found.Count(r => r.Change != "Closed");
            var text = open + (open == 1 ? " open port" : " open ports") + " of " + session.Total + " scanned on " + _host.Text.Trim() +
                       "  ·  " + (watch.ElapsedMilliseconds / 1000.0).ToString("0.0") + " s";
            if (session.Cancelled) text = "Cancelled after " + session.Completed + " of " + session.Total + " ports  ·  " + open + " open so far";
            else if (rescan) text += "  ·  " + opened + " opened, " + closed + " closed since the last scan";
            else if (_watch.Checked) text += "  ·  watching for changes";
            _count.Text = text;
            if (session.Cancelled) ShowStatus(StatusKind.Info, "Scan cancelled.", "The ports found so far are listed.");
            else if (open == 0) ShowStatus(StatusKind.Info, "No open ports were found.", "Nothing answered on the ports you chose.");
            if (_watch.Checked && !session.Cancelled) _watchTimer.Start();
        }

        private static ScanResult CloneClosed(ScanResult o) => new ScanResult
        {
            Address = o.Address, Port = o.Port, Service = o.Service, Answer = o.Answer, HttpStatus = o.HttpStatus, Title = o.Title, Server = o.Server,
            Banner = o.Banner, Pid = o.Pid, Process = o.Process, Path = o.Path, ProtectedReason = o.ProtectedReason, Change = "Closed",
        };

        /// <summary>Moves newly found ports from the scanner into the list, and updates the progress bar.</summary>
        private void Pump()
        {
            var s = _session;
            if (s == null) return;
            var added = false;
            while (s.Found.TryDequeue(out var r)) { _live.Add(r); added = true; }
            if (_running)
            {
                _progress.Value = Math.Min(_progress.Maximum, s.Completed);
                _count.Text = "Scanning… " + s.Completed + " of " + s.Total + " ports  ·  " + s.OpenCount + " open";
                if (added && !_watch.Checked) Fill(ScanSession.Sorted(_live), true);
            }
        }

        private void Fill(IEnumerable<ScanResult> rows, bool keepSelection = false)
        {
            var previous = keepSelection ? Selected?.Key : null;
            _list.BeginUpdate();
            _list.Items.Clear();
            foreach (var r in rows)
            {
                var item = new ListViewItem(r.Port.ToString()) { Tag = r, ToolTipText = Tooltip(r) };
                item.SubItems.Add(r.AddressText);
                item.SubItems.Add(r.Service);
                item.SubItems.Add(r.ProcessText);
                item.SubItems.Add(r.Pid == 0 ? "" : r.Pid.ToString());
                item.SubItems.Add(r.Change);
                item.SubItems.Add(r.Details);
                _list.Items.Add(item);
                if (previous != null && r.Key == previous) item.Selected = true;
            }
            _list.EndUpdate();
            SizeLastColumn();
            UpdateButtons();
        }

        private static string Tooltip(ScanResult r)
        {
            var t = r.Details;
            if (r.Path.Length > 0) t += "\n" + r.Path;
            return t;
        }

        /// <summary>The last column takes the remaining width, with no horizontal scrollbar. Not called from a resize handler.</summary>
        private void SizeLastColumn()
        {
            if (_sizing || _list.Columns.Count == 0) return;
            _sizing = true;
            try
            {
                var others = 0;
                for (var i = 0; i < _list.Columns.Count - 1; i++) others += _list.Columns[i].Width;
                var w = Math.Max(S(80), _list.ClientSize.Width - others - 1);
                if (_list.Columns[_list.Columns.Count - 1].Width != w) _list.Columns[_list.Columns.Count - 1].Width = w;
            }
            finally { _sizing = false; }
        }

        private void CopyText(string text)
        {
            if (string.IsNullOrEmpty(text)) return;
            try { Clipboard.SetText(text); ShowStatus(StatusKind.Success, "Copied."); }
            catch (System.Runtime.InteropServices.ExternalException) { ShowStatus(StatusKind.Warning, "Windows would not let this app use the clipboard right now.", "Try again in a moment."); }
        }

        private void OpenSelected()
        {
            var url = Selected?.Url;
            if (url == null) return;
            try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception || ex is InvalidOperationException)
            { ShowStatus(StatusKind.Error, "Windows could not open the browser.", "Copy the address instead: " + url); }
        }

        private void ExportCsv()
        {
            using (var dlg = new SaveFileDialog { Filter = "CSV file (*.csv)|*.csv", FileName = "open-ports.csv", Title = "Export open ports" })
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    File.WriteAllText(dlg.FileName, ScanResult.ToCsv(_results), new UTF8Encoding(true));
                    ShowStatus(StatusKind.Success, "Exported " + _results.Count + " rows.");
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
                { ShowStatus(StatusKind.Error, "The file could not be saved.", "Choose another folder."); }
            }
        }

        private void EndSelected()
        {
            var row = Selected;
            if (row == null) return;
            if (row.ProtectedReason != null)
            {
                MessageBox.Show(this, row.Process + " (PID " + row.Pid + ") cannot be ended.\n\n" + row.ProtectedReason, AppName, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            var name = row.Process == ProcessTools.Unknown || row.Process.Length == 0 ? "this program" : row.Process;
            if (MessageBox.Show(this, "End " + name + " (PID " + row.Pid + ")?\n\nIt is using port " + row.Port + ". Unsaved work in it will be lost.",
                    "End process", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
            if (_sample) return;

            switch (ProcessTools.Kill(row.Pid, row.Process))
            {
                case KillResult.Ended: ShowStatus(StatusKind.Success, "Ended " + name + " (PID " + row.Pid + ").", "Select Scan to check the port."); break;
                case KillResult.AlreadyGone: ShowStatus(StatusKind.Info, name + " had already closed."); break;
                case KillResult.Changed: ShowStatus(StatusKind.Warning, "Nothing was ended.", "That process id now belongs to a different program. Scan again."); break;
                case KillResult.Protected: ShowStatus(StatusKind.Warning, name + " cannot be ended.", row.ProtectedReason); break;
                case KillResult.AccessDenied:
                    if (!Elevation.IsElevated)
                    {
                        if (Elevation.OfferRestartElevated(this, AppName, "Windows did not let " + AppName + " end " + name + ". It belongs to another user or runs as administrator.")) Close();
                    }
                    else ShowStatus(StatusKind.Error, "Windows did not allow " + name + " to be ended.", "Even administrators cannot end some protected programs.");
                    break;
                default: ShowStatus(StatusKind.Error, name + " could not be ended.", "Try again, or close it from Task Manager."); break;
            }
        }
    }
}
