using System;
using LocalhostPortScanner.UI;
using WUH.Shared;

namespace LocalhostPortScanner
{
    internal static class Program
    {
        [STAThread]
        private static void Main() => UtilityForm.RunApp("Localhost Port Scanner", () => new MainForm());
    }
}
