Add-Type -TypeDefinition @"
using System; using System.Text; using System.Runtime.InteropServices;
public class E20 {
  public static uint Pid;
  public delegate bool EP(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EP cb, IntPtr l);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassName(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  public static bool Cb(IntPtr h, IntPtr l) {
    uint p; GetWindowThreadProcessId(h, out p);
    if (p != Pid) return true;
    var c = new StringBuilder(160); var t = new StringBuilder(160);
    GetClassName(h, c, 160); GetWindowText(h, t, 160);
    string cs = c.ToString();
    if (cs.Contains("IME") || cs.Contains("SoPY") || cs.Contains("Sogou") || cs.Contains("MSCTF")) return true;
    Console.WriteLine("vis={0} class={1} title=[{2}]", IsWindowVisible(h), cs, t);
    return true;
  }
}
"@
[E20]::Pid = 423916
[E20]::EnumWindows([E20+EP]{ param($h,$l) [E20]::Cb($h,$l) }, [IntPtr]::Zero) | Out-Null
