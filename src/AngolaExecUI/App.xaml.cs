using System.IO;
using System.Windows;

namespace AngolaExec;

public partial class App : Application
{
    public App()
    {
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
            Log(e.ExceptionObject?.ToString() ?? "unknown exception");
        DispatcherUnhandledException += (_, e) =>
        {
            Log(e.Exception.ToString());
            e.Handled = true;
        };
    }

    private static void Log(string text)
    {
        try
        {
            File.AppendAllText(
                Path.Combine(Path.GetTempPath(), "angolaexec-crash.log"),
                $"[{DateTime.Now:O}] {text}{Environment.NewLine}");
        }
        catch
        {
            // logging must never throw
        }
    }
}
