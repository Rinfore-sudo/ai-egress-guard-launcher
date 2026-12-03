namespace Aeg.Core.Accounts;

// Kept ASCII so the emergency entry point works under Windows PowerShell's default encoding.
public static class DesktopRecoveryScript
{
    public const string Script = """"
        # Desktop workspace recovery: pure same-volume renames; leave account authority gated.
        # Runs AFTER the network restore and never stops it (0.19.10 VM test 8 step 37: this block
        # used to run first, failed on the launcher's transaction lock and "return" skipped the rest).
        function Aeg-Text($b64) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64)) }
        $accountRoot = Join-Path $env:LOCALAPPDATA 'AiEgressGuard-Accounts'
        $journalPath = Join-Path $accountRoot 'journal.json'
        $desktopLock = $null
        $desktopPending = $false
        if (Test-Path -LiteralPath $journalPath) {
            try { $peek = Get-Content -LiteralPath $journalPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop; $desktopPending = ($null -ne $peek.desktop) -or [bool]$peek.desktopRequired } catch { $desktopPending = $true }
        }
        if ($desktopPending) {
            try { $desktopLock = [IO.File]::Open((Join-Path $accountRoot 'transaction.lock'), 'OpenOrCreate', 'ReadWrite', 'None') }
            catch { $desktopPending = $false; Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.MessageBox]::Show((Aeg-Text 'QWVnaXMg5q2j5Zyo6L+Q6KGM77yMQ2xhdWRlIERlc2t0b3Ag5bel5L2c5Yy65Lqk57uZIEFlZ2lzIOiHquW3seaBouWkje+8iOayoeacieenu+WKqOaIluWIoOmZpOS7u+S9leaWh+S7tu+8ieOAgg=='), 'Aegis') | Out-Null }
        }
        if ($desktopPending) {
            try {
                $j = Get-Content -LiteralPath $journalPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                if ($j.desktopRequired -and $null -eq $j.desktop) { throw 'Desktop journal is incomplete; no directories moved' }
                if ($null -ne $j.desktop) {
                    Add-Type -TypeDefinition @'
        using System;
        using System.IO;
        using System.Runtime.InteropServices;
        using Microsoft.Win32.SafeHandles;
        public static class AegDesktopId {
            [StructLayout(LayoutKind.Sequential)] struct Info {
                public uint a; public System.Runtime.InteropServices.ComTypes.FILETIME c,t,w;
                public uint v,hi,lo,n,ih,il;
            }
            [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
            static extern SafeFileHandle CreateFileW(string p,uint a,uint s,IntPtr x,uint d,uint f,IntPtr z);
            [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info i);
            public static string Read(string p) {
                if (!Directory.Exists(p)) { if (File.Exists(p)) throw new IOException("Unexpected file"); return null; }
                for (var q=p; q!=null; q=Path.GetDirectoryName(q))
                    if ((File.GetAttributes(q) & FileAttributes.ReparsePoint)!=0) throw new IOException("Linked path");
                using(var h=CreateFileW(p,0,7,IntPtr.Zero,3,0x02000000,IntPtr.Zero)) {
                    Info i; if(h.IsInvalid || !GetFileInformationByHandle(h,out i)) throw new IOException("Unknown directory ID");
                    return i.v.ToString()+":"+(((ulong)i.ih<<32)|i.il).ToString();
                }
            }
            public static void Unlinked(string p) {
                for (var q=p; q!=null; q=Path.GetDirectoryName(q)) {
                    FileAttributes a;
                    try { a=File.GetAttributes(q); } catch (FileNotFoundException) { continue; } catch (DirectoryNotFoundException) { continue; }
                    if ((a & FileAttributes.ReparsePoint)!=0) throw new IOException("Linked path");
                }
            }
        }
        '@ -ErrorAction Stop
                    function Desktop-Id($id) { if ($null -eq $id) { return $null }; return "$($id.volumeSerialNumber):$($id.fileIndex)" }
                    function Desktop-Save($phase) {
                        $j.step = 'rollback-desktop'; $j.desktop.phase = $phase
                        $tmp = $journalPath + '.recovery.tmp'
                        $bytes = [Text.Encoding]::UTF8.GetBytes(($j | ConvertTo-Json -Depth 30))
                        $f = [IO.File]::Open($tmp, 'Create', 'Write', 'None')
                        try { $f.Write($bytes,0,$bytes.Length); $f.Flush($true) } finally { $f.Dispose() }
                        [IO.File]::Replace($tmp,$journalPath,$null)
                    }
                    function Desktop-Move($src,$dst,$id,$phase) {
                        $j.desktop.move = [pscustomobject]@{ source=$src; destination=$dst; identity=$id; done=$false }
                        Desktop-Save ($phase + '-intent')
                        if ([AegDesktopId]::Read($src) -ne (Desktop-Id $id) -or (Test-Path -LiteralPath $dst)) { throw 'Directory changed' }
                        [AegDesktopId]::Unlinked([IO.Path]::GetDirectoryName($dst))
                        [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dst)) | Out-Null
                        # Narrow the check-then-rename window (W43 A6): identity and links once more right before the move.
                        [AegDesktopId]::Unlinked($dst)
                        if ([AegDesktopId]::Read($src) -ne (Desktop-Id $id) -or (Test-Path -LiteralPath $dst)) { throw 'Directory changed' }
                        [IO.Directory]::Move($src,$dst)
                        if ([AegDesktopId]::Read($dst) -ne (Desktop-Id $id)) { throw 'Rename ID mismatch' }
                        $j.desktop.move.done = $true; Desktop-Save ($phase + '-done')
                    }
                    $d = $j.desktop
                    $catalog = Get-Content -LiteralPath (Join-Path $accountRoot 'desktop.json') -Raw -ErrorAction Stop | ConvertFrom-Json
                    if ($j.from -notmatch '\A[0-9a-fA-F-]{36}\z' -or $j.to -notmatch '\A[0-9a-fA-F-]{36}\z') { throw 'Invalid account IDs' }
                    if ($d.defaultPath -ne $catalog.defaultPath -or $d.roamingPath -ne $catalog.roamingPath -or
                        $d.fromPath -ne (Join-Path $accountRoot "desktop\$($j.from)\data") -or
                        $d.toPath -ne (Join-Path $accountRoot "desktop\$($j.to)\data")) { throw 'Unknown paths' }
                    $placeholder = (Test-Path -LiteralPath $d.defaultPath -PathType Leaf)
                    if ($placeholder -and (!$d.placeholder -or [IO.File]::ReadAllText($d.defaultPath) -ne ('aeg-placeholder:' + $j.id))) { throw 'Unknown placeholder' }
                    $rootId = if ($placeholder) { $null } else { [AegDesktopId]::Read($d.defaultPath) }
                    $fromId = [AegDesktopId]::Read($d.fromPath); $toId = [AegDesktopId]::Read($d.toPath)
                    $expectedFrom = Desktop-Id $d.fromId; $expectedTo = Desktop-Id $d.toId
                    if (!$expectedTo -and $rootId -and $rootId -ne $expectedFrom -and $d.launchUtc -and
                        [IO.Directory]::GetCreationTimeUtc($d.defaultPath) -ge [DateTime]::Parse($d.launchUtc).ToUniversalTime()) {
                        $parts = $rootId.Split(':'); $d.toId = [pscustomobject]@{ volumeSerialNumber=[uint32]$parts[0]; fileIndex=[uint64]$parts[1] }; $expectedTo = $rootId
                    }
                    if ($j.from -eq $j.to) {
                        if ($fromId -or ($rootId -and $rootId -ne $expectedFrom -and $rootId -ne $expectedTo) -or ($expectedFrom -and $rootId -ne $expectedFrom)) { throw 'Unknown ownership' }
                        Desktop-Save 'rollback-verified'
                    } else {
                    if (($rootId -and $rootId -ne $expectedFrom -and $rootId -ne $expectedTo) -or
                        ($fromId -and $fromId -ne $expectedFrom) -or ($toId -and $toId -ne $expectedTo) -or
                        ($expectedFrom -and (($rootId -eq $expectedFrom) -eq ($fromId -eq $expectedFrom))) -or
                        ($expectedTo -and (($rootId -eq $expectedTo) -eq ($toId -eq $expectedTo)))) { throw 'Unknown ownership; no directories moved' }
                    $ancestor = $accountRoot
                    while (![IO.Directory]::Exists($ancestor)) { $ancestor = [IO.Path]::GetDirectoryName($ancestor) }
                    $volume = ([AegDesktopId]::Read($ancestor)).Split(':')[0]
                    foreach ($id in @($rootId,$fromId,$toId)) { if ($id -and $id.Split(':')[0] -ne $volume) { throw 'Cross-volume rename refused' } }
                    if ($placeholder) {
                        Desktop-Save 'rollback-placeholder-intent'; [IO.File]::Delete($d.defaultPath); Desktop-Save 'rollback-placeholder-done'
                    }
                    if ($rootId -and $rootId -eq $expectedTo) { Desktop-Move $d.defaultPath $d.toPath $d.toId 'rollback-target' }
                    if ($fromId) { Desktop-Move $d.fromPath $d.defaultPath $d.fromId 'rollback-from' }
                    Desktop-Save 'rollback-verified'
                    }
                }
            } catch {
                Add-Type -AssemblyName System.Windows.Forms
                [System.Windows.Forms.MessageBox]::Show(((Aeg-Text 'Q2xhdWRlIERlc2t0b3Ag5bel5L2c5Yy65rKh5pyJ6Ieq5Yqo5oGi5aSN77yM5rKh5pyJ56e75Yqo44CB5ZCI5bm25oiW5Yig6Zmk5Lu75L2V5paH5Lu244CC6K+35YWz6ZetIENsYXVkZSBEZXNrdG9w77yM5YaN5ZyoIEFlZ2lzIOmHjOeCueKAnOmHjeivleaBouWkjeKAneOAguW3peS9nOWMuuS9jee9ru+8mnswfQ==') -f "$accountRoot\desktop") + " ($($_.Exception.Message))", 'Aegis') | Out-Null
            } finally { if ($desktopLock) { $desktopLock.Dispose() } }
        }

        """";
}
