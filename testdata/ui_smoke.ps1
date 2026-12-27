Add-Type @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class Win32 {
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern bool EnumChildWindows(IntPtr hWndParent, EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll", CharSet=CharSet.Unicode)]
    public static extern int GetClassName(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

    [DllImport("user32.dll", CharSet=CharSet.Unicode)]
    public static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

    [DllImport("user32.dll")]
    public static extern IntPtr SendMessage(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern bool PostMessage(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern int GetDlgCtrlID(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern bool IsWindowEnabled(IntPtr hWnd);

    public static List<IntPtr> Children(IntPtr parent) {
        var list = new List<IntPtr>();
        EnumChildWindows(parent, (h, l) => { list.Add(h); return true; }, IntPtr.Zero);
        return list;
    }

    public static List<IntPtr> TopLevel(uint pid) {
        var list = new List<IntPtr>();
        EnumWindows((h, l) => {
            uint p;
            GetWindowThreadProcessId(h, out p);
            if (p == pid) { list.Add(h); }
            return true;
        }, IntPtr.Zero);
        return list;
    }

    public static string ClassOf(IntPtr h) {
        var sb = new StringBuilder(256);
        GetClassName(h, sb, sb.Capacity);
        return sb.ToString();
    }

    public static string TextOf(IntPtr h) {
        var sb = new StringBuilder(1024);
        GetWindowText(h, sb, sb.Capacity);
        return sb.ToString();
    }
}
"@

$exe = Join-Path $PSScriptRoot "..\dist\RcloneOpenCrypt.exe"
$fixture = Join-Path $PSScriptRoot "fixtures\standard_base32"
$proc = Start-Process -FilePath $exe -ArgumentList ('"' + $fixture + '"') -PassThru
try {
    $main = [IntPtr]::Zero
    for ($i = 0; $i -lt 50; $i++) {
        Start-Sleep -Milliseconds 200
        $proc.Refresh()
        $main = $proc.MainWindowHandle
        if ($main -ne [IntPtr]::Zero) { break }
    }
    if ($main -eq [IntPtr]::Zero) { throw "Main window not found" }

    $edits = @()
    $openBtn = [IntPtr]::Zero
    $extractBtn = [IntPtr]::Zero
    $listView = [IntPtr]::Zero
    foreach ($h in [Win32]::Children($main)) {
        $cls = [Win32]::ClassOf($h)
        if ($cls -eq "Edit") { $edits += $h }
        if ($cls -eq "Button" -and [Win32]::TextOf($h) -eq "Open") { $openBtn = $h }
        if ($cls -eq "Button" -and [Win32]::TextOf($h) -eq "Extract...") { $extractBtn = $h }
        if ($cls -eq "SysListView32") { $listView = $h }
    }
    if ($edits.Count -lt 2) { throw "Expected at least 2 Edit controls" }
    if ($openBtn -eq [IntPtr]::Zero) { throw "Open button not found" }
    if ($extractBtn -eq [IntPtr]::Zero) { throw "Extract button not found" }
    if ($listView -eq [IntPtr]::Zero) { throw "ListView not found" }

    function Type-Text($hwnd, $text) {
        foreach ($ch in $text.ToCharArray()) {
            [Win32]::SendMessage($hwnd, 0x0102, [IntPtr][int]$ch, [IntPtr]::Zero) | Out-Null
        }
    }
    Type-Text $edits[0] "test-password-123"
    Type-Text $edits[1] "test-salt-456"

    $ctrlId = [Win32]::GetDlgCtrlID($openBtn)
    $wParam = [IntPtr](($ctrlId -band 0xFFFF))
    [Win32]::PostMessage($main, 0x0111, $wParam, $openBtn) | Out-Null

    Start-Sleep -Seconds 2
    if (-not [Win32]::IsWindowEnabled($main)) {
        throw "A modal dialog is open after Open (unexpected)"
    }
    $count = [Win32]::SendMessage($listView, 0x1004, [IntPtr]::Zero, [IntPtr]::Zero).ToInt64()
    Write-Output ("List items: " + $count)
    if ($count -ne 10) { throw "Expected 10 list items, got $count" }

    $extractId = [Win32]::GetDlgCtrlID($extractBtn)
    $extractWParam = [IntPtr](($extractId -band 0xFFFF))
    [Win32]::PostMessage($main, 0x0111, $extractWParam, $extractBtn) | Out-Null
    Start-Sleep -Seconds 1
    $folderDialog = [IntPtr]::Zero
    foreach ($h in [Win32]::TopLevel([uint32]$proc.Id)) {
        if ($h -ne $main -and [Win32]::ClassOf($h) -eq "#32770") {
            $folderDialog = $h
            Write-Output ("Folder dialog: " + [Win32]::TextOf($h))
            [Win32]::PostMessage($h, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
        }
    }
    if ($folderDialog -eq [IntPtr]::Zero) { throw "Extract folder dialog did not open" }
    Start-Sleep -Milliseconds 500
    Write-Output "UI smoke test passed"
}
finally {
    if ($proc -ne $null -and -not $proc.HasExited) {
        $proc.CloseMainWindow() | Out-Null
        Start-Sleep -Milliseconds 500
        if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
    }
}
