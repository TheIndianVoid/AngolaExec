using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shapes;
using Microsoft.Win32;
using IOPath = System.IO.Path;

namespace AngolaExec;

public partial class MainWindow : Window
{
    private sealed class ScriptDoc
    {
        public string Name { get; set; } = "newtab.lua";
        public string Content { get; set; } = "";
        public bool Locked { get; set; }
    }

    private enum ToastKind
    {
        Warning,
        Success,
        Error
    }

    private static readonly Brush GoldBrush = new SolidColorBrush(Color.FromRgb(0x7D, 0x6B, 0xC4));
    private static readonly Brush MessageBrush = new SolidColorBrush(Color.FromRgb(0x8E, 0x7D, 0xD4));
    private static readonly Brush TabOnBrush = new SolidColorBrush(Color.FromRgb(0x8E, 0x7D, 0xD4));
    private static readonly Brush TabOffBrush = new SolidColorBrush(Color.FromRgb(0x9B, 0xA3, 0xBE));
    private static readonly Brush TabCloseBrush = new SolidColorBrush(Color.FromRgb(0xA8, 0xA8, 0xA8));
    private static readonly Brush TabCloseLockedBrush = new SolidColorBrush(Color.FromRgb(0x55, 0x55, 0x55));
    private static readonly FontFamily Mono = new("Consolas");

    private readonly List<ScriptDoc> _docs = new();
    private ScriptDoc? _selected;
    private bool _syncing;
    private bool _consoleOpen;
    private bool _attachRunning;
    private bool _captureHotkey;
    private int _toastToken;
    private double _gutterOffset;

    public MainWindow()
    {
        InitializeComponent();

        LineNumbers.LineHeight = ProbeLineHeight(CodeBox);

        var first = new ScriptDoc
        {
            Name = "newtab.lua",
            Content = "-- Angola executor\nprint('ready')",
            Locked = false
        };
        _docs.Add(first);
        SelectDoc(first);

        AddLog("Beta release, expect bugs.");

        StateChanged += (_, _) =>
            MaxButton.Content = WindowState == WindowState.Maximized ? "\uE923" : "\uE922";

        PreviewKeyDown += Window_PreviewKeyDown;

        Loaded += (_, _) =>
        {
            var scroller = FindDescendant<ScrollViewer>(CodeBox);
            if (scroller is not null)
                scroller.ScrollChanged += CodeBox_ScrollChanged;

            KeyOverlay.Visibility = Visibility.Collapsed;
            LoadPersistedSettings();
            RefreshSavedScriptsList();
            RefreshClientsList();
            ApplyLanguageUi();
            EnsureBinAssets();
            _settingsReady = true;
            _ = AutoUpdater.CheckAndApplyAsync(msg => Dispatcher.Invoke(() => AddLog(msg)));
            CodeBox.Focus();
        };
    }

    private static void EnsureBinAssets()
    {
        try
        {
            var binDir = IOPath.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "AngolaExec", "bin");
            Directory.CreateDirectory(binDir);
            var srcDraw = IOPath.Combine(AppDomain.CurrentDomain.BaseDirectory, "drawlib.lua");
            var dstDraw = IOPath.Combine(binDir, "drawlib.lua");
            if (File.Exists(srcDraw) && !File.Exists(dstDraw))
                File.Copy(srcDraw, dstDraw);
        }
        catch { }
    }

    private static T? FindDescendant<T>(DependencyObject root) where T : DependencyObject
    {
        var count = VisualTreeHelper.GetChildrenCount(root);
        for (var i = 0; i < count; i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is T match) return match;
            var found = FindDescendant<T>(child);
            if (found is not null) return found;
        }
        return null;
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        MaxWidth = SystemParameters.WorkArea.Width;
        MaxHeight = SystemParameters.WorkArea.Height;
    }

    /* ================= window chrome ================= */

    private void Titlebar_MouseDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton != MouseButton.Left) return;
        if (IsInsideButton(e.OriginalSource as DependencyObject)) return;

        if (e.ClickCount == 2)
        {
            ToggleMaximize();
            return;
        }

        try
        {
            DragMove();
        }
        catch (InvalidOperationException)
        {
            // drag ended outside the window, ignore
        }
    }

    private static bool IsInsideButton(DependencyObject? node)
    {
        while (node != null)
        {
            if (node is ButtonBase) return true;
            node = node is Visual or System.Windows.Media.Media3D.Visual3D
                ? VisualTreeHelper.GetParent(node)
                : (node as FrameworkElement)?.Parent;
        }
        return false;
    }

    private void ToggleMaximize() =>
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;

    private void Min_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void Max_Click(object sender, RoutedEventArgs e) => ToggleMaximize();

    private void Close_Click(object sender, RoutedEventArgs e) => Close();

    /* ================= navigation ================= */

    private void Nav_Checked(object sender, RoutedEventArgs e)
    {
        if (ViewEditor is null) return;

        var tag = (sender as RadioButton)?.Tag as string ?? "";
        ViewEditor.Visibility = tag == "Editor" ? Visibility.Visible : Visibility.Collapsed;
        ViewScripts.Visibility = tag == "Scripts" ? Visibility.Visible : Visibility.Collapsed;
        ViewSettings.Visibility = tag == "Settings" ? Visibility.Visible : Visibility.Collapsed;
        ViewProfile.Visibility = tag == "Profile" ? Visibility.Visible : Visibility.Collapsed;
    }

    /* ================= script tabs ================= */

    private void SelectDoc(ScriptDoc doc)
    {
        _selected = doc;

        _syncing = true;
        CodeBox.Text = doc.Content;
        _syncing = false;

        _gutterOffset = 0;
        CodeBox.ScrollToHome();
        UpdateLineNumbers();
        RebuildTabs();
    }

    private void RebuildTabs()
    {
        ScriptTabsHost.Children.Clear();

        foreach (var doc in _docs)
            ScriptTabsHost.Children.Add(BuildTab(doc));

        var plus = new Button
        {
            Style = (Style)FindResource("IconButton"),
            Content = "\uE710",
            FontSize = 15,
            Width = 25,
            Height = 25,
            Margin = new Thickness(3, 0, 0, 0),
            ToolTip = "New script"
        };
        plus.Click += (_, _) => NewTab();
        System.Windows.Automation.AutomationProperties.SetAutomationId(plus, "NewScriptTab");
        System.Windows.Automation.AutomationProperties.SetName(plus, "New script");
        ScriptTabsHost.Children.Add(plus);
    }

    private ScriptDoc? _editingDoc;

    private Border BuildTab(ScriptDoc doc)
    {
        var selected = ReferenceEquals(doc, _selected);
        var editing = ReferenceEquals(doc, _editingDoc);

        var tab = new Border
        {
            Tag = doc,
            Style = (Style)FindResource(selected ? "ScriptTabSelected" : "ScriptTabNormal"),
            Height = 26,
            Padding = new Thickness(11, 0, 5, 0),
            CornerRadius = new CornerRadius(5),
            Margin = new Thickness(0, 0, 4, 0),
            VerticalAlignment = VerticalAlignment.Center
        };

        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        if (editing)
        {
            var box = new TextBox
            {
                Text = doc.Name,
                FontSize = 12,
                MinWidth = 72,
                Height = 20,
                Padding = new Thickness(3, 0, 3, 0),
                VerticalContentAlignment = VerticalAlignment.Center,
                Background = new SolidColorBrush(Color.FromRgb(0x11, 0x15, 0x22)),
                Foreground = new SolidColorBrush(Color.FromRgb(0xE6, 0xE8, 0xF2)),
                BorderBrush = GoldBrush,
                BorderThickness = new Thickness(1)
            };
            void Commit()
            {
                var next = box.Text.Trim();
                if (!string.IsNullOrEmpty(next)) doc.Name = next;
                _editingDoc = null;
                RebuildTabs();
            }
            box.KeyDown += (_, ke) =>
            {
                if (ke.Key == Key.Enter) { ke.Handled = true; Commit(); }
                else if (ke.Key == Key.Escape) { ke.Handled = true; _editingDoc = null; RebuildTabs(); }
            };
            box.LostFocus += (_, _) => { if (ReferenceEquals(_editingDoc, doc)) Commit(); };
            box.Loaded += (_, _) => { box.Focus(); box.SelectAll(); };
            grid.Children.Add(box);
        }
        else
        {
            grid.Children.Add(new TextBlock
            {
                Text = doc.Name,
                FontSize = 12.5,
                VerticalAlignment = VerticalAlignment.Center,
                Foreground = selected ? TabOnBrush : TabOffBrush
            });
        }

        var close = new Border
        {
            Style = (Style)FindResource("TabClose"),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(8, 0, 0, 0),
            Opacity = 0
        };
        close.Child = new TextBlock
        {
            Text = "X",
            FontSize = 10,
            FontWeight = FontWeights.SemiBold,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Foreground = TabCloseBrush
        };
        Grid.SetColumn(close, 1);
        grid.Children.Add(close);
        tab.MouseEnter += (_, _) => close.Opacity = 1;
        tab.MouseLeave += (_, _) => close.Opacity = 0;

        tab.Child = grid;
        tab.MouseLeftButtonDown += Tab_MouseDown;
        System.Windows.Automation.AutomationProperties.SetAutomationId(tab, "Tab_" + doc.Name);
        System.Windows.Automation.AutomationProperties.SetAutomationId(close, "CloseTab");
        return tab;
    }

    private void Tab_MouseDown(object sender, MouseButtonEventArgs e)
    {
        var tab = (Border)sender;
        var doc = (ScriptDoc)tab.Tag!;
        var close = (Border)((Grid)tab.Child!).Children[1];

        if (close.IsMouseOver)
        {
            RemoveDoc(doc);
            e.Handled = true;
            return;
        }

        if (ReferenceEquals(doc, _selected) && !ReferenceEquals(_editingDoc, doc))
        {
            _editingDoc = doc;
            RebuildTabs();
            e.Handled = true;
            return;
        }

        _editingDoc = null;
        SelectDoc(doc);
    }

    private void RemoveDoc(ScriptDoc doc)
    {
        if (_docs.Count <= 1) return;

        var index = _docs.IndexOf(doc);
        _docs.Remove(doc);

        if (ReferenceEquals(_selected, doc))
            SelectDoc(_docs[Math.Min(index, _docs.Count - 1)]);
        else
            RebuildTabs();
    }

    private string NextNewTabName()
    {
        if (!_docs.Any(d => d.Name.Equals("newtab.lua", StringComparison.OrdinalIgnoreCase)))
            return "newtab.lua";
        var n = 2;
        while (_docs.Any(d => d.Name.Equals($"newtab{n}.lua", StringComparison.OrdinalIgnoreCase)))
            n++;
        return $"newtab{n}.lua";
    }

    private void NewTab()
    {
        var doc = new ScriptDoc
        {
            Name = NextNewTabName(),
            Content = "-- Angola executor\nprint('ready')",
            Locked = false
        };

        var index = _selected is null ? _docs.Count : _docs.IndexOf(_selected) + 1;
        _docs.Insert(Math.Min(index, _docs.Count), doc);
        SelectDoc(doc);
    }

    private void NewScriptFromScripts_Click(object sender, RoutedEventArgs e)
    {
        NewTab();
        NavTo("Editor");
    }

    private void NavTo(string tag)
    {
        foreach (var child in FindNavButtons())
            if (child.Tag as string == tag)
                child.IsChecked = true;
    }

    private IEnumerable<RadioButton> FindNavButtons()
    {
        var panel = LogicalTreeHelper.FindLogicalNode(this, "NavTabs") as StackPanel;
        if (panel is null) yield break;
        foreach (var child in panel.Children.OfType<RadioButton>())
            yield return child;
    }

    /* ================= editor ================= */

    private void CodeBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (!_syncing && _selected is not null)
            _selected.Content = CodeBox.Text;

        UpdateLineNumbers();
        ApplyGutterOffset();
    }

    private void CodeBox_ScrollChanged(object sender, ScrollChangedEventArgs e)
    {
        if (Math.Abs(e.VerticalOffset - _gutterOffset) < 0.01) return;
        _gutterOffset = e.VerticalOffset;
        ApplyGutterOffset();
    }

    private void UpdateLineNumbers()
    {
        var count = Math.Max(1, CodeBox.LineCount);
        var lines = new string[count];
        for (var i = 0; i < count; i++)
            lines[i] = (i + 1).ToString();
        LineNumbers.Text = string.Join("\n", lines);
    }

    private void ApplyGutterOffset() =>
        LineNumbers.Margin = new Thickness(4, 8 - _gutterOffset, 10, 0);

    private static double ProbeLineHeight(TextBox source)
    {
        var probe = new TextBlock
        {
            FontFamily = source.FontFamily,
            FontSize = source.FontSize,
            FontWeight = source.FontWeight,
            FontStyle = source.FontStyle,
            Text = "Ag"
        };
        probe.Measure(new Size(400, 400));
        var height = probe.DesiredSize.Height;
        if (double.IsNaN(height) || height <= 0)
            height = source.FontSize * 1.32;
        return height;
    }

    private static bool IsModuleLoaded(Process proc)
    {
        try
        {
            foreach (ProcessModule mod in proc.Modules)
            {
                if (mod.ModuleName.Equals("Module.dll", StringComparison.OrdinalIgnoreCase))
                    return true;
            }
        }
        catch
        {
            // Access denied or process exiting
        }
        return false;
    }

    private static Process? FindAttachedRoblox()
    {
        foreach (var proc in Process.GetProcessesByName("RobloxPlayerBeta"))
        {
            if (IsModuleLoaded(proc))
                return proc;
        }
        return null;
    }

    private void Execute_Click(object sender, RoutedEventArgs e)
    {
        if (_selected is null) return;
        try
        {
            var attached = FindAttachedRoblox();
            if (attached is null)
            {
                ShowToast(ToastKind.Error, "Execute", "Not attached: Module.dll not loaded in Roblox.");
                AddLog("Execute blocked: Module.dll is not loaded in RobloxPlayerBeta. Click Attach first.");
                ProfileStatus.Text = "Not attached";
                return;
            }

            var binDir = IOPath.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "AngolaExec", "bin");
            Directory.CreateDirectory(binDir);
            File.WriteAllText(IOPath.Combine(binDir, "exec.lua"), CodeBox.Text ?? string.Empty);
            File.WriteAllText(IOPath.Combine(binDir, "exec.flag"), "1");
            AddLog($"executed {_selected.Name} (PID {attached.Id})");
        }
        catch (Exception ex)
        {
            ShowToast(ToastKind.Error, "Execute", ex.Message);
            AddLog($"execute error: {ex.Message}");
        }
    }

    private void ClearCode_Click(object sender, RoutedEventArgs e)
    {
        CodeBox.Clear();
        CodeBox.Focus();
    }

    private void OpenFile_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Filter = "Lua files (*.lua)|*.lua|All files (*.*)|*.*"
        };
        if (dialog.ShowDialog(this) != true) return;

        try
        {
            var text = File.ReadAllText(dialog.FileName);
            var name = IOPath.GetFileName(dialog.FileName);

            if (_selected is not null)
            {
                _selected.Name = name;
                RebuildTabs();
            }

            _syncing = true;
            CodeBox.Text = text;
            _syncing = false;
            UpdateLineNumbers();

            AddLog($"opened {name}");
        }
        catch (Exception ex)
        {
            AddLog($"open failed: {ex.Message}");
        }
    }

    private static readonly HttpClient SharedHttp = new() { Timeout = TimeSpan.FromSeconds(15) };
    private readonly Dictionary<int, CheckBox> _clientChecks = new();
    private string _lang = "pt";
    private bool _settingsReady;

    private string ScriptsFolderPath => IOPath.Combine(AppDomain.CurrentDomain.BaseDirectory, "Scripts");
    private string SettingsFilePath => IOPath.Combine(AppDomain.CurrentDomain.BaseDirectory, "settings.json");

    private void SaveFile_Click(object sender, RoutedEventArgs e)
    {
        if (_selected is null) return;

        try
        {
            Directory.CreateDirectory(ScriptsFolderPath);
            var safeName = string.Join("_", _selected.Name.Split(IOPath.GetInvalidFileNameChars())).Trim();
            if (string.IsNullOrWhiteSpace(safeName)) safeName = "script.lua";
            if (!safeName.EndsWith(".lua", StringComparison.OrdinalIgnoreCase) &&
                !safeName.EndsWith(".luau", StringComparison.OrdinalIgnoreCase) &&
                !safeName.EndsWith(".txt", StringComparison.OrdinalIgnoreCase))
                safeName += ".lua";

            var fullPath = IOPath.Combine(ScriptsFolderPath, safeName);
            File.WriteAllText(fullPath, CodeBox.Text ?? string.Empty);
            RefreshSavedScriptsList();
            ShowToast(ToastKind.Success, "Scripts", $"Saved {safeName}");
            AddLog($"saved to Scripts/{safeName}");
        }
        catch (Exception ex)
        {
            AddLog($"save failed: {ex.Message}");
        }
    }

    /* ================= attach ================= */

    private async void Attach_Click(object sender, RoutedEventArgs e)
    {
        if (_attachRunning) return;
        _attachRunning = true;

        try
        {
            ShowToast(ToastKind.Warning, "Injector", "Checking Roblox / Module...");
            AddLog("Checking Roblox / Module...");

            var alreadyAttached = FindAttachedRoblox();
            if (alreadyAttached is not null)
            {
                ShowToast(ToastKind.Success, "Injector", $"Attached (PID {alreadyAttached.Id})");
                AddLog($"Attached to RobloxPlayerBeta (PID {alreadyAttached.Id}).");
                ProfileStatus.Text = $"Attached ({alreadyAttached.Id})";
                return;
            }

            var localLauncher = IOPath.Combine(AppDomain.CurrentDomain.BaseDirectory, "launcher.exe");
            var fallbackLauncher = @"D:\Downloads\exec open source\project\build\launcher.exe";
            var launcherPath = File.Exists(localLauncher) ? localLauncher : fallbackLauncher;

            var existingProcs = Process.GetProcessesByName("RobloxPlayerBeta");
            if (existingProcs.Length > 0)
            {
                AddLog("Roblox is running without Module.dll; deploying and relaunching via launcher...");
                foreach (var p in existingProcs)
                {
                    try { p.Kill(true); } catch { }
                }
                await Task.Delay(1200);
            }

            if (File.Exists(launcherPath))
            {
                AddLog("Launching AngolaExec launcher...");
                Process.Start(new ProcessStartInfo
                {
                    FileName = launcherPath,
                    WorkingDirectory = IOPath.GetDirectoryName(launcherPath)!,
                    UseShellExecute = true
                });

                for (var i = 0; i < 20; i++)
                {
                    await Task.Delay(1000);
                    alreadyAttached = FindAttachedRoblox();
                    if (alreadyAttached is not null) break;
                }
            }
            else
            {
                AddLog($"launcher.exe not found at {launcherPath}");
            }

            if (alreadyAttached is not null)
            {
                ShowToast(ToastKind.Success, "Injector", $"Attached (PID {alreadyAttached.Id})");
                AddLog($"Attached to RobloxPlayerBeta (PID {alreadyAttached.Id}) with Module.dll verified.");
                ProfileStatus.Text = $"Attached ({alreadyAttached.Id})";
            }
            else
            {
                ShowToast(ToastKind.Error, "Injector", "Module.dll not loaded in Roblox.");
                AddLog("Attach failed: Module.dll was not detected in RobloxPlayerBeta.");
                ProfileStatus.Text = "Not attached";
            }
        }
        catch (Exception ex)
        {
            ShowToast(ToastKind.Error, "Injector", ex.Message);
            AddLog($"Attach error: {ex.Message}");
            ProfileStatus.Text = "Not attached";
        }
        finally
        {
            _attachRunning = false;
        }
    }

    /* ================= toast ================= */

    private void ShowToast(ToastKind kind, string title, string text)
    {
        ToastTitle.Text = title;
        ToastText.Text = text;

        if (kind == ToastKind.Warning)
        {
            ToastWarn.Visibility = Visibility.Visible;
            ToastCircleIcon.Visibility = Visibility.Collapsed;
        }
        else
        {
            ToastWarn.Visibility = Visibility.Collapsed;
            ToastCircleIcon.Visibility = Visibility.Visible;
            ToastCircle.Fill = kind == ToastKind.Success
                ? new SolidColorBrush(Color.FromRgb(0x3B, 0xA5, 0x5D))
                : new SolidColorBrush(Color.FromRgb(0xD6, 0x45, 0x45));
            ToastGlyph.Text = kind == ToastKind.Success ? "\uE73E" : "\uE711";
        }

        var token = ++_toastToken;

        ToastHost.Opacity = 0;
        ToastShift.X = 30;
        ToastHost.Visibility = Visibility.Visible;
        ToastHost.BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(220)));
        ToastShift.BeginAnimation(TranslateTransform.XProperty, new DoubleAnimation(30, 0, TimeSpan.FromMilliseconds(260)));

        _ = DismissToastLater(token);
    }

    private async Task DismissToastLater(int token)
    {
        await Task.Delay(5000);
        if (token != _toastToken) return;
        await FadeToastOut(token);
    }

    private async Task FadeToastOut(int token)
    {
        ToastHost.BeginAnimation(OpacityProperty, new DoubleAnimation(1, 0, TimeSpan.FromMilliseconds(250)));
        ToastShift.BeginAnimation(TranslateTransform.XProperty, new DoubleAnimation(0, 24, TimeSpan.FromMilliseconds(250)));
        await Task.Delay(260);
        if (token == _toastToken)
            ToastHost.Visibility = Visibility.Collapsed;
    }

    private void ToastClose_Click(object sender, RoutedEventArgs e)
    {
        _toastToken++;
        _ = FadeToastOut(_toastToken);
    }

    /* ================= console ================= */

    private void ConsoleToggle_Click(object sender, RoutedEventArgs e) => ToggleConsole();

    private void ConsoleBar_MouseUp(object sender, MouseButtonEventArgs e)
    {
        if (ConsoleTrash.IsMouseOver || ConsoleChevron.IsMouseOver) return;
        ToggleConsole();
    }

    private void ToggleConsole()
    {
        _consoleOpen = !_consoleOpen;

        ConsoleChevron.Content = _consoleOpen ? "\uE70E" : "\uE70D";
        ConsoleChevron.ToolTip = _consoleOpen ? "Collapse console" : "Expand console";
        ConsoleTrash.Visibility = _consoleOpen ? Visibility.Visible : Visibility.Collapsed;

        var target = _consoleOpen ? 172d : 0d;
        var animation = new DoubleAnimation(target, TimeSpan.FromMilliseconds(230))
        {
            EasingFunction = new QuadraticEase { EasingMode = EasingMode.EaseOut }
        };
        ConsolePanel.BeginAnimation(HeightProperty, animation);

        if (_consoleOpen)
            ConsoleScroll.ScrollToEnd();
    }

    private void ConsoleTrash_Click(object sender, RoutedEventArgs e) => ConsoleLines.Children.Clear();

    private void AddLog(string message)
    {
        var time = $"[{DateTime.Now:hh:mm:ss tt}".ToLowerInvariant() + "] ";

        var row = new StackPanel { Orientation = Orientation.Horizontal };
        row.Children.Add(new TextBlock
        {
            Text = time,
            FontFamily = Mono,
            FontSize = 11.5,
            Foreground = GoldBrush
        });
        row.Children.Add(new TextBlock
        {
            Text = message,
            FontFamily = Mono,
            FontSize = 11.5,
            Foreground = MessageBrush
        });

        ConsoleLines.Children.Add(row);

        while (ConsoleLines.Children.Count > 300)
            ConsoleLines.Children.RemoveAt(0);

        ConsoleScroll.ScrollToEnd();
    }

    /* ================= key system ================= */

    private void KeyBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        KeyHint.Visibility = string.IsNullOrEmpty(KeyBox.Text) ? Visibility.Visible : Visibility.Collapsed;
        KeyError.Visibility = Visibility.Collapsed;
    }

    private void Continue_Click(object sender, RoutedEventArgs e)
    {
        if (KeyBox.Text.Trim() != "123")
        {
            KeyError.Visibility = Visibility.Visible;
            KeyOverlay.Visibility = Visibility.Collapsed;
            CodeBox.Focus();
            KeyBox.SelectAll();
            return;
        }

        KeyOverlay.Visibility = Visibility.Collapsed;
        AddLog("Key accepted.");
        CodeBox.Focus();
    }

    private void GetKey_Click(object sender, RoutedEventArgs e)
    {
        // intentionally does nothing: the button clicks, nothing opens
    }

    /* ================= settings ================= */

    private void TopMost_Changed(object sender, RoutedEventArgs e)
    {
        Topmost = ToggleTopMost.IsChecked == true;
        SavePersistedSettings();
    }

    private void SettingAutoSave_Changed(object sender, RoutedEventArgs e) => SavePersistedSettings();

    private void SaveSettings_Click(object sender, RoutedEventArgs e) => SavePersistedSettings();

    private void LangEn_Click(object sender, RoutedEventArgs e)
    {
        _lang = "en";
        ApplyLanguageUi();
        SavePersistedSettings();
    }

    private void LangPt_Click(object sender, RoutedEventArgs e)
    {
        _lang = "pt";
        ApplyLanguageUi();
        SavePersistedSettings();
    }

    private void ApplyLanguageUi()
    {
        var pt = _lang != "en";
        if (FindName("NavLabelEditor") is TextBlock nEd) nEd.Text = "Editor";
        if (FindName("NavLabelScripts") is TextBlock nSc) nSc.Text = "Scripts";
        if (FindName("NavLabelSettings") is TextBlock nSt) nSt.Text = pt ? "Configuracoes" : "Settings";
        if (FindName("NavLabelProfile") is TextBlock nPr) nPr.Text = pt ? "Perfil" : "Profile";
        if (FindName("ToolLabelExecute") is TextBlock tEx) tEx.Text = pt ? "Executar" : "Execute";
        if (FindName("ToolLabelClear") is TextBlock tCl) tCl.Text = pt ? "Limpar" : "Clear";
        if (FindName("ToolLabelOpen") is TextBlock tOp) tOp.Text = pt ? "Abrir" : "Open";
        if (FindName("ToolLabelSave") is TextBlock tSa) tSa.Text = pt ? "Salvar" : "Save";
        if (FindName("ToolLabelAttach") is TextBlock tAt) tAt.Text = pt ? "Anexar" : "Attach";
        if (FindName("ScriptsLibraryLabel") is TextBlock sLb) sLb.Text = pt ? "Biblioteca" : "Library";
        if (FindName("ScriptsSearchBtn") is Button sBtn) sBtn.Content = pt ? "Pesquisar" : "Search";
        if (FindName("SavedScriptsHeading") is TextBlock svH) svH.Text = pt ? "Scripts Salvos" : "Saved Scripts";
        if (FindName("SettingsHeading") is TextBlock stH) stH.Text = pt ? "Configuracoes" : "Settings";
        if (FindName("SettingsAutoSaveLabel") is TextBlock stA) stA.Text = pt ? "Salvo automaticamente" : "Auto-saved";
        if (FindName("SettingsGeneralLabel") is TextBlock stG) stG.Text = pt ? "Geral" : "General";
        if (FindName("LblCopyLogs") is TextBlock lCp) lCp.Text = pt ? "Copiar Logs do Roblox" : "Copy Roblox Logs";
        if (FindName("DescCopyLogs") is TextBlock dCp) dCp.Text = pt
            ? "Copia logs do console do Roblox para o executor sem limpar o console do jogo"
            : "Copy Roblox console logs to the executor log without clearing Roblox output";
        if (FindName("ProfileHeading") is TextBlock pH) pH.Text = pt ? "Perfil" : "Profile";
        if (FindName("LblVersion") is TextBlock lV) lV.Text = pt ? "Versao" : "Version";
        if (FindName("LblRefreshClients") is TextBlock lR) lR.Text = pt ? "Atualizar" : "Refresh";
    }

    private void LoadPersistedSettings()
    {
        ToggleTopMost.IsChecked = false;
        ToggleRedirect.IsChecked = false;
        Topmost = false;
        try
        {
            if (!File.Exists(SettingsFilePath)) return;
            using var doc = JsonDocument.Parse(File.ReadAllText(SettingsFilePath));
            var root = doc.RootElement;
            if (root.TryGetProperty("autoInject", out var ai)) ToggleAutoInject.IsChecked = ai.GetBoolean();
            if (root.TryGetProperty("topMost", out var tm)) { ToggleTopMost.IsChecked = tm.GetBoolean(); Topmost = tm.GetBoolean(); }
            if (root.TryGetProperty("copyLogs", out var cl)) ToggleRedirect.IsChecked = cl.GetBoolean();
            if (root.TryGetProperty("lang", out var lg) && lg.GetString() is string s) _lang = s;
            if (root.TryGetProperty("hotkey", out var hk) && hk.GetString() is string h) HotkeyText.Text = h;
        }
        catch { }
    }

    private void SavePersistedSettings()
    {
        if (!_settingsReady) return;
        try
        {
            var payload = new
            {
                autoInject = ToggleAutoInject.IsChecked == true,
                topMost = ToggleTopMost.IsChecked == true,
                copyLogs = ToggleRedirect.IsChecked == true,
                lang = _lang,
                hotkey = HotkeyText.Text
            };
            File.WriteAllText(SettingsFilePath, JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch { }
    }

    /* ================= saved scripts + search ================= */

    private void RefreshSavedScriptsList()
    {
        if (FindName("SavedScriptsList") is not StackPanel host) return;
        host.Children.Clear();
        Directory.CreateDirectory(ScriptsFolderPath);
        var files = Directory.GetFiles(ScriptsFolderPath)
            .Where(f => f.EndsWith(".lua", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".luau", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".txt", StringComparison.OrdinalIgnoreCase))
            .OrderBy(f => f)
            .ToArray();

        if (FindName("SavedScriptsEmpty") is TextBlock empty)
            empty.Visibility = files.Length == 0 ? Visibility.Visible : Visibility.Collapsed;

        foreach (var file in files)
        {
            var fileName = IOPath.GetFileName(file);
            var btn = new Button
            {
                Style = (Style)FindResource("ToolButton"),
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Left,
                Height = 34,
                Margin = new Thickness(0, 0, 0, 6),
                Content = fileName
            };
            btn.Click += (_, _) =>
            {
                var content = File.Exists(file) ? File.ReadAllText(file) : string.Empty;
                OpenContentInNewTab(fileName, content);
            };
            host.Children.Add(btn);
        }
    }

    private void OpenContentInNewTab(string name, string content)
    {
        var doc = new ScriptDoc { Name = name, Content = content, Locked = false };
        _docs.Add(doc);
        SelectDoc(doc);
        NavTo("Editor");
    }

    private void ScriptsSearchBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) ScriptsSearch_Click(sender, e);
    }

    private async void ScriptsSearch_Click(object sender, RoutedEventArgs e)
    {
        if (FindName("ScriptsSearchBox") is not TextBox box) return;
        var q = box.Text.Trim();
        if (string.IsNullOrEmpty(q)) return;

        var source = "scriptblox";
        if (FindName("ScriptsSourceCombo") is ComboBox combo && combo.SelectedItem is ComboBoxItem ci && ci.Tag is string tag)
            source = tag;

        if (FindName("SearchModalTitle") is TextBlock modalTitle)
            modalTitle.Text = $"{q} ({(source == "scriptblox" ? "ScriptBlox" : "RobloxScripts.gg")})";
        if (FindName("SearchResultsList") is not StackPanel list) return;
        list.Children.Clear();
        list.Children.Add(new TextBlock { Text = "Searching...", Foreground = TabOffBrush, FontSize = 12.5 });
        if (FindName("SearchModalOverlay") is Grid modal) modal.Visibility = Visibility.Visible;

        try
        {
            list.Children.Clear();
            if (source == "scriptblox")
            {
                var json = await SharedHttp.GetStringAsync($"https://scriptblox.com/api/script/search?q={Uri.EscapeDataString(q)}&max=12");
                using var doc = JsonDocument.Parse(json);
                var scripts = doc.RootElement.GetProperty("result").GetProperty("scripts");
                foreach (var item in scripts.EnumerateArray())
                {
                    var title = item.TryGetProperty("title", out var tEl) ? tEl.GetString() ?? "Script" : "Script";
                    var gameName = item.TryGetProperty("game", out var gEl) && gEl.TryGetProperty("name", out var gn) ? gn.GetString() ?? "" : "";
                    var scriptCode = item.TryGetProperty("script", out var sEl) ? sEl.GetString() ?? "" : "";
                    string? rawImg = null;
                    if (item.TryGetProperty("image", out var iEl)) rawImg = iEl.GetString();
                    if (string.IsNullOrWhiteSpace(rawImg) && item.TryGetProperty("game", out var g2) && g2.TryGetProperty("imageUrl", out var gu))
                        rawImg = gu.GetString();
                    var thumb = string.IsNullOrWhiteSpace(rawImg) ? "" :
                        (rawImg.StartsWith("http", StringComparison.OrdinalIgnoreCase) ? rawImg :
                        (rawImg.StartsWith("/") ? "https://scriptblox.com" + rawImg : "https://scriptblox.com/" + rawImg));
                    AddSearchResultRow(list, title, gameName, thumb, scriptCode);
                }
            }
            else
            {
                var html = await SharedHttp.GetStringAsync($"https://robloxscripts.gg/?s={Uri.EscapeDataString(q)}");
                var articles = Regex.Matches(html, @"<article[\s\S]*?</article>", RegexOptions.IgnoreCase);
                foreach (Match art in articles.Cast<Match>().Take(12))
                {
                    var m = Regex.Match(art.Value, @"<h[23][^>]*>\s*<a[^>]+href=""([^""]+)""[^>]*>([^<]+)</a>", RegexOptions.IgnoreCase);
                    if (!m.Success) continue;
                    var imgM = Regex.Match(art.Value, @"<img[^>]+src=""([^""]+)""", RegexOptions.IgnoreCase);
                    var url = m.Groups[1].Value;
                    var title = m.Groups[2].Value.Trim();
                    AddSearchResultRow(list, title, "RobloxScripts.gg", imgM.Success ? imgM.Groups[1].Value : "", $"-- Source: {url}\n");
                }
            }
            if (list.Children.Count == 0)
                list.Children.Add(new TextBlock { Text = "No results found.", Foreground = TabOffBrush, FontSize = 12.5 });
        }
        catch (Exception ex)
        {
            list.Children.Clear();
            list.Children.Add(new TextBlock { Text = $"Search error: {ex.Message}", Foreground = new SolidColorBrush(Color.FromRgb(0xE0, 0x6B, 0x6B)), TextWrapping = TextWrapping.Wrap });
        }
    }

    private void AddSearchResultRow(StackPanel list, string title, string gameName, string thumbUrl, string scriptCode)
    {
        var card = new Border
        {
            Background = new SolidColorBrush(Color.FromRgb(0x11, 0x15, 0x22)),
            BorderBrush = new SolidColorBrush(Color.FromRgb(0x23, 0x2A, 0x42)),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(8),
            Margin = new Thickness(0, 0, 0, 8),
            Cursor = Cursors.Hand
        };
        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(88) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var thumbBox = new Border
        {
            Width = 88,
            Height = 50,
            CornerRadius = new CornerRadius(5),
            Background = new SolidColorBrush(Color.FromRgb(0x23, 0x1C, 0x3A)),
            ClipToBounds = true
        };
        if (!string.IsNullOrWhiteSpace(thumbUrl) && Uri.TryCreate(thumbUrl, UriKind.Absolute, out var uri))
        {
            try
            {
                var img = new Image
                {
                    Stretch = Stretch.UniformToFill,
                    Source = new System.Windows.Media.Imaging.BitmapImage(uri)
                };
                RenderOptions.SetBitmapScalingMode(img, BitmapScalingMode.HighQuality);
                thumbBox.Child = img;
            }
            catch { }
        }
        grid.Children.Add(thumbBox);

        var info = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(12, 0, 0, 0) };
        info.Children.Add(new TextBlock { Text = title, FontSize = 13, FontWeight = FontWeights.SemiBold, Foreground = new SolidColorBrush(Color.FromRgb(0xE6, 0xE8, 0xF2)), TextTrimming = TextTrimming.CharacterEllipsis });
        if (!string.IsNullOrWhiteSpace(gameName))
            info.Children.Add(new TextBlock { Text = gameName, FontSize = 11.5, Foreground = TabOffBrush, Margin = new Thickness(0, 2, 0, 0) });
        Grid.SetColumn(info, 1);
        grid.Children.Add(info);

        card.Child = grid;
        card.MouseLeftButtonUp += (_, _) =>
        {
            var safe = Regex.Replace(title, @"[^a-zA-Z0-9_-]", "_");
            if (safe.Length > 24) safe = safe[..24];
            OpenContentInNewTab($"{safe}.lua", scriptCode);
            if (FindName("SearchModalOverlay") is Grid modal) modal.Visibility = Visibility.Collapsed;
        };
        list.Children.Add(card);
    }

    private void CloseSearchModal_Click(object sender, RoutedEventArgs e)
    {
        if (FindName("SearchModalOverlay") is Grid modal) modal.Visibility = Visibility.Collapsed;
    }

    /* ================= client manager ================= */

    private void RefreshClients_Click(object sender, RoutedEventArgs e) => RefreshClientsList();

    private void RefreshClientsList()
    {
        if (FindName("ClientManagerList") is not StackPanel host) return;
        host.Children.Clear();
        _clientChecks.Clear();
        var procs = Process.GetProcessesByName("RobloxPlayerBeta");
        ProfileStatus.Text = procs.Length > 0 ? $"Attached ({procs.Length})" : "Not attached";
        if (procs.Length == 0)
        {
            host.Children.Add(new TextBlock { Text = "No RobloxPlayerBeta instances detected.", Foreground = TabOffBrush, FontSize = 12 });
            return;
        }
        foreach (var p in procs)
        {
            var chk = new CheckBox
            {
                Content = $"RobloxPlayerBeta (PID {p.Id})",
                Foreground = new SolidColorBrush(Color.FromRgb(0xE6, 0xE8, 0xF2)),
                Margin = new Thickness(0, 0, 0, 6)
            };
            _clientChecks[p.Id] = chk;
            host.Children.Add(chk);
        }
    }

    private void KillRoblox_Click(object sender, RoutedEventArgs e)
    {
        var selected = _clientChecks.Where(kv => kv.Value.IsChecked == true).Select(kv => kv.Key).ToList();
        if (selected.Count == 0)
        {
            ShowToast(ToastKind.Warning, "Client Manager", "Select at least one PID.");
            return;
        }
        foreach (var pid in selected)
        {
            try { Process.GetProcessById(pid).Kill(true); } catch { }
        }
        RefreshClientsList();
        ShowToast(ToastKind.Success, "Client Manager", $"Killed {selected.Count} instance(s).");
    }

    private void HotkeyBox_Click(object sender, MouseButtonEventArgs e)
    {
        _captureHotkey = true;
        HotkeyText.Text = "Press a key...";
        HotkeyText.Foreground = new SolidColorBrush(Color.FromRgb(0x8A, 0x8A, 0x8A));
        Keyboard.Focus(HotkeyBox);
    }

    private void Window_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (!_captureHotkey) return;

        var key = e.Key == Key.System ? e.SystemKey : e.Key;
        if (key is Key.LeftCtrl or Key.RightCtrl or Key.LeftShift or Key.RightShift
            or Key.LWin or Key.RWin or Key.None)
            return;

        HotkeyText.Text = key.ToString().ToUpperInvariant();
        HotkeyText.Foreground = new SolidColorBrush(Color.FromRgb(0xD8, 0xD8, 0xD8));
        _captureHotkey = false;
        e.Handled = true;
    }
}

