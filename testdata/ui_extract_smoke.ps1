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

    [DllImport("user32.dll", CharSet=CharSet.Unicode, EntryPoint="SetWindowTextW")]
    public static extern bool SetWindowText(IntPtr hWnd, string lpString);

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
        var sb = new StringBuilder(2048);
        GetWindowText(h, sb, sb.Capacity);
        return sb.ToString();
    }
}
"@

$exe = Join-Path $PSScriptRoot "..\dist\RcloneOpenCrypt.exe"
$fixture = Join-Path $PSScriptRoot "fixtures\standard_base32"
$dest = Join-Path $PSScriptRoot "ui_extract_out"
$settingsPath = Join-Path $PSScriptRoot "..\dist\settings.json"
if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
New-Item -ItemType Directory -Path $dest | Out-Null

$settings = @{
    window_width = 980
    window_height = 680
    last_open_dir = $fixture
    last_extract_dir = $dest
    filename_encryption = "standard"
    directory_name_encryption = $true
    filename_encoding = "base32"
    suffix = ".bin"
    sort_asc = $true
} | ConvertTo-Json
[System.IO.File]::WriteAllText($settingsPath, $settings, (New-Object System.Text.UTF8Encoding($false)))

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

    $openId = [Win32]::GetDlgCtrlID($openBtn)
    [Win32]::PostMessage($main, 0x0111, [IntPtr](($openId -band 0xFFFF)), $openBtn) | Out-Null
    Start-Sleep -Seconds 2
    $count = [Win32]::SendMessage($listView, 0x1004, [IntPtr]::Zero, [IntPtr]::Zero).ToInt64()
    if ($count -ne 10) { throw "Expected 10 list items, got $count" }

    $extractId = [Win32]::GetDlgCtrlID($extractBtn)
    [Win32]::PostMessage($main, 0x0111, [IntPtr](($extractId -band 0xFFFF)), $extractBtn) | Out-Null
    Start-Sleep -Seconds 1

    $folderDialog = [IntPtr]::Zero
    foreach ($h in [Win32]::TopLevel([uint32]$proc.Id)) {
        if ($h -ne $main -and [Win32]::ClassOf($h) -eq "#32770" -and [Win32]::TextOf($h) -eq "Extract to folder") {
            $folderDialog = $h
        }
    }
    if ($folderDialog -eq [IntPtr]::Zero) { throw "Extract folder dialog did not open" }

    $selectBtn = [IntPtr]::Zero
    $inDest = $false
    foreach ($ch in [Win32]::Children($folderDialog)) {
        $cls = [Win32]::ClassOf($ch)
        $txt = [Win32]::TextOf($ch)
        if ($cls -eq "Button" -and [Win32]::GetDlgCtrlID($ch) -eq 1) { $selectBtn = $ch }
        if ($txt -like "*ui_extract_out*") { $inDest = $true }
    }
    if ($selectBtn -eq [IntPtr]::Zero) { throw "Select Folder button not found" }
    if (-not $inDest) {
        [Win32]::PostMessage($folderDialog, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
        throw "Folder dialog did not open in the test destination; aborting without extracting"
    }

    [Win32]::SendMessage($selectBtn, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null

    $done = $false
    for ($i = 0; $i -lt 50; $i++) {
        Start-Sleep -Milliseconds 200
        foreach ($h in [Win32]::TopLevel([uint32]$proc.Id)) {
            if ($h -ne $main -and [Win32]::ClassOf($h) -eq "#32770") {
                $title = [Win32]::TextOf($h)
                if ($title -eq "Extract") {
                    Write-Output ("Completion dialog: " + $title)
                    [Win32]::PostMessage($h, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
                    $done = $true
                }
            }
        }
        if ($done) { break }
    }
    if (-not $done) { throw "Extraction completion dialog did not appear" }
    Start-Sleep -Milliseconds 500

    $small = Join-Path $dest "small.txt"
    $unicodeDir = Join-Path $dest "unicode"
    $emptyDir = Join-Path $dest "empty_dir"
    if (-not (Test-Path $small)) { throw "small.txt was not extracted" }
    if (-not (Test-Path $unicodeDir)) { throw "unicode dir was not extracted" }
    if (-not (Test-Path $emptyDir)) { throw "empty_dir was not extracted" }
    $text = [System.IO.File]::ReadAllText($small)
    if ($text -ne "Hello, rclone crypt!`n") { throw "small.txt content mismatch: $text" }
    $unicodeFiles = Get-ChildItem -File $unicodeDir
    if ($unicodeFiles.Count -ne 2) { throw "Expected 2 unicode files, got $($unicodeFiles.Count)" }
    $plainUnicode = Join-Path $PSScriptRoot "plain\unicode"
    foreach ($f in $unicodeFiles) {
        $plainFile = Join-Path $plainUnicode $f.Name
        if (-not (Test-Path $plainFile)) { throw "Unexpected unicode file: $($f.Name)" }
        $a = [System.IO.File]::ReadAllBytes($f.FullName)
        $b = [System.IO.File]::ReadAllBytes($plainFile)
        if ($a.Length -ne $b.Length) { throw "Unicode file size mismatch: $($f.Name)" }
    }
    $parts = Get-ChildItem -Recurse -Filter *.part $dest
    if ($parts.Count -ne 0) { throw "Leftover .part files found" }

    # Second pass: extract into the same folder and choose Replace + apply to all.
    [Win32]::PostMessage($main, 0x0111, [IntPtr](($extractId -band 0xFFFF)), $extractBtn) | Out-Null
    Start-Sleep -Seconds 1
    $folderDialog = [IntPtr]::Zero
    foreach ($h in [Win32]::TopLevel([uint32]$proc.Id)) {
        if ($h -ne $main -and [Win32]::ClassOf($h) -eq "#32770" -and [Win32]::TextOf($h) -eq "Extract to folder") {
            $folderDialog = $h
        }
    }
    if ($folderDialog -eq [IntPtr]::Zero) { throw "Second extract folder dialog did not open" }
    $selectBtn = [IntPtr]::Zero
    $inDest = $false
    foreach ($ch in [Win32]::Children($folderDialog)) {
        if ([Win32]::ClassOf($ch) -eq "Button" -and [Win32]::GetDlgCtrlID($ch) -eq 1) { $selectBtn = $ch }
        if ([Win32]::TextOf($ch) -like "*ui_extract_out*") { $inDest = $true }
    }
    if ($selectBtn -eq [IntPtr]::Zero -or -not $inDest) {
        [Win32]::PostMessage($folderDialog, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
        throw "Second folder dialog did not open in the test destination"
    }
    [Win32]::SendMessage($selectBtn, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null

    $overwriteHandled = $false
    for ($i = 0; $i -lt 50; $i++) {
        Start-Sleep -Milliseconds 200
        foreach ($h in [Win32]::TopLevel([uint32]$proc.Id)) {
            if ($h -ne $main -and [Win32]::TextOf($h) -eq "File already exists") {
                $chkAll = [IntPtr]::Zero
                $btnReplace = [IntPtr]::Zero
                foreach ($ch in [Win32]::Children($h)) {
                    $txt = [Win32]::TextOf($ch)
                    if ([Win32]::ClassOf($ch) -eq "Button" -and $txt -eq "Apply to all remaining files") { $chkAll = $ch }
                    if ([Win32]::ClassOf($ch) -eq "Button" -and $txt -eq "Replace") { $btnReplace = $ch }
                }
                if ($chkAll -ne [IntPtr]::Zero -and $btnReplace -ne [IntPtr]::Zero) {
                    [Win32]::SendMessage($chkAll, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
                    [Win32]::SendMessage($btnReplace, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
                    $overwriteHandled = $true
                }
            }
        }
        if ($overwriteHandled) { break }
    }
    if (-not $overwriteHandled) { throw "Overwrite dialog did not appear" }

    $done = $false
    for ($i = 0; $i -lt 50; $i++) {
        Start-Sleep -Milliseconds 200
        foreach ($h in [Win32]::TopLevel([uint32]$proc.Id)) {
            if ($h -ne $main -and [Win32]::ClassOf($h) -eq "#32770" -and [Win32]::TextOf($h) -eq "Extract") {
                [Win32]::PostMessage($h, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
                $done = $true
            }
        }
        if ($done) { break }
    }
    if (-not $done) { throw "Second extraction completion dialog did not appear" }
    Start-Sleep -Milliseconds 500
    $text2 = [System.IO.File]::ReadAllText($small)
    if ($text2 -ne "Hello, rclone crypt!`n") { throw "small.txt content mismatch after replace" }
    Write-Output "UI extract smoke test passed"
}
finally {
    if ($proc -ne $null -and -not $proc.HasExited) {
        $proc.CloseMainWindow() | Out-Null
        Start-Sleep -Milliseconds 500
        if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
    }
    if (Test-Path $settingsPath) { Remove-Item -Force $settingsPath }
}
