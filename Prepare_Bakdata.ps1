[CmdletBinding()]
param(
    [string]$Root = (Join-Path $env:USERPROFILE 'Desktop\Bakdata'),
    [string]$Wireshark = 'C:\Program Files\Wireshark',
    [switch]$SkipReviewWindows
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$tshark = Join-Path $Wireshark 'tshark.exe'
$capinfos = Join-Path $Wireshark 'capinfos.exe'
foreach ($p in @($Root,$tshark,$capinfos)) {
    if (!(Test-Path -LiteralPath $p)) { throw "Not found: $p" }
}
$Root = (Resolve-Path -LiteralPath $Root).Path
$map = @(
    @{Source='Normal_traffic_span'; Group='Benign_Observation'; Name='Normal_SPAN'; Review=$false},
    @{Source='Normal_traffic_tap';  Group='Benign_Observation'; Name='Normal_TAP';  Review=$false},
    @{Source='attack_traffic_span'; Group='Attack_Observation\Scenario1'; Name='Scenario1_SPAN'; Review=$false},
    @{Source='attack_traffic_tap';  Group='Attack_Observation\Scenario1'; Name='Scenario1_TAP';  Review=$false},
    @{Source='attack3span'; Group='Attack_Observation\Scenario2'; Name='Scenario2_SPAN'; Review=$true},
    @{Source='attack3tap';  Group='Attack_Observation\Scenario2'; Name='Scenario2_TAP';  Review=$true}
)
$inputs = @(Get-ChildItem -LiteralPath $Root -File | Where-Object { $_.Extension -in '.pcap','.pcapng' })
foreach ($m in $map) {
    $found = @($inputs | Where-Object { $_.BaseName -eq $m.Source })
    if ($found.Count -ne 1) { throw "Missing or ambiguous capture: $($m.Source)" }
    $m['File'] = $found[0]
}
$logDirs = @('scenary2','scenary 1 begingattack')
foreach ($d in $logDirs) {
    if (!(Test-Path -LiteralPath (Join-Path $Root $d) -PathType Container)) { throw "Log folder not found: $d" }
}
$out = Join-Path $Root ('Prepared_' + (Get-Date -Format 'yyyyMMdd_HHmmss') + '_' + ([guid]::NewGuid().ToString('N').Substring(0,6)))
# Conservative free-space estimate: all main+monitor outputs, optional second copy of Scenario2, log copies, and overhead.
$bytes = [long](($map | ForEach-Object { $_.File.Length } | Measure-Object -Sum).Sum)
$logBytes = [long]0
foreach ($d in $logDirs) {
    $logBytes += [long]((Get-ChildItem -LiteralPath (Join-Path $Root $d) -File -Recurse | Measure-Object Length -Sum).Sum)
}
$reviewBytes = [long]0
if (!$SkipReviewWindows) { $reviewBytes = [long](($map | Where-Object Review | ForEach-Object { $_.File.Length } | Measure-Object -Sum).Sum) }
$need = [long][math]::Ceiling(1.35 * ($bytes + $reviewBytes + $logBytes) + 1GB)
$drive = (Get-Item -LiteralPath $Root).PSDrive
if ($null -ne $drive.Free -and $drive.Free -lt $need) { throw ('Insufficient free space. Suggested minimum: {0:N2} GiB' -f ($need / 1GB)) }
foreach ($dir in @('Benign_Observation','Attack_Observation\Scenario1','Attack_Observation\Scenario2','Monitoring','Logs','Metadata','Review_Windows\Scenario2')) {
    New-Item -ItemType Directory -Path (Join-Path $out $dir) -Force | Out-Null
}
$meta = Join-Path $out 'Metadata'
$monitor = '(ip.addr == 192.168.10.101) && (udp.port == 5514 || tcp.port == 3100)'
$mainFilter = "!($monitor)"
function Get-PacketCount([string]$Path) {
    $lines = @(& $capinfos -T -r -M -c $Path)
    if ($LASTEXITCODE -ne 0 -or $lines.Count -ne 1) { throw "capinfos failed: $Path" }
    $field = ($lines[0] -split "`t")[-1].Trim().Trim('"')
    $n = [long]0
    if (![long]::TryParse($field,[ref]$n)) { throw "Cannot parse packet count: $($lines[0])" }
    return $n
}
function Export-Capture([string]$InputPath,[string]$OutputPath,[string]$Filter) {
    Write-Host "  Export: $([IO.Path]::GetFileName($OutputPath))" -ForegroundColor Cyan
    & $tshark -n -r $InputPath -Y $Filter -F pcapng -w $OutputPath
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $OutputPath -PathType Leaf)) { throw "TShark export failed: $OutputPath" }
}
function Get-Epoch([string]$Value) {
    return [DateTimeOffset]::Parse($Value,[Globalization.CultureInfo]::InvariantCulture).ToUnixTimeSeconds()
}
# User-recorded review intervals; NOT packet or flow labels. End is exclusive.
$windows = @(
    @{Name='Window_01'; Start='2026-12-10T22:50:00+08:00'; End='2026-12-10T23:12:00+08:00'},
    @{Name='Window_02'; Start='2026-12-11T02:05:00+08:00'; End='2026-12-11T03:30:00+08:00'}
)
foreach ($w in $windows) { $w['Filter'] = "(frame.time_epoch >= $(Get-Epoch $w.Start) && frame.time_epoch < $(Get-Epoch $w.End))" }
$windows | ForEach-Object { [pscustomobject]@{Window=$_.Name; Start=$_.Start; EndExclusive=$_.End; Interpretation='Mixed traffic; review only'; Filter=$_.Filter} } | Export-Csv -LiteralPath (Join-Path $meta 'Review_Windows.csv') -NoTypeInformation -Encoding UTF8
$rows = @(); $reviews = @(); $i=0
foreach ($m in $map) {
    $i++
    $src = $m.File.FullName
    $main = Join-Path $out ($m.Group + '\' + $m.Name + '.pcapng')
    $mon = Join-Path $out ('Monitoring\' + $m.Name + '.pcapng')
    Write-Host "[$i/6] $($m.File.Name)" -ForegroundColor Green
    $beforeHash = (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash
    $origCount = Get-PacketCount $src
    Export-Capture $src $main $mainFilter
    Export-Capture $src $mon $monitor
    $mainCount = Get-PacketCount $main
    $monCount = Get-PacketCount $mon
    & $capinfos -c -s -a -e -u -I $src $main $mon | Out-File -LiteralPath (Join-Path $meta ($m.Name + '_CaptureInfo.txt')) -Encoding UTF8
    if ($LASTEXITCODE -ne 0) { throw "Capture metadata export failed: $($m.Name)" }
    $status = if ($origCount -eq ($mainCount + $monCount)) { 'Count_OK' } else { 'COUNT_MISMATCH' }
    $afterHash = (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash
    if ($beforeHash -ne $afterHash) { throw "Source changed while processing: $src" }
    $rows += [pscustomobject]@{Capture=$m.Name; Source=$m.File.Name; OriginalPackets=$origCount; MainPackets=$mainCount; MonitoringPackets=$monCount; CountStatus=$status; OriginalBytes=$m.File.Length; MainBytes=(Get-Item -LiteralPath $main).Length; MonitoringBytes=(Get-Item -LiteralPath $mon).Length; OriginalSHA256=$beforeHash; MainSHA256=(Get-FileHash -LiteralPath $main -Algorithm SHA256).Hash; MonitoringSHA256=(Get-FileHash -LiteralPath $mon -Algorithm SHA256).Hash}
    $rows | Export-Csv -LiteralPath (Join-Path $meta 'Capture_Summary.csv') -NoTypeInformation -Encoding UTF8
    if ($status -ne 'Count_OK') { throw "Packet counts do not reconcile. Keep originals; inspect output: $out" }
    if ($m.Review -and !$SkipReviewWindows) {
        $sum = [long]0
        foreach ($w in $windows) {
            $p = Join-Path $out ('Review_Windows\Scenario2\' + $m.Name + '_' + $w.Name + '.pcapng')
            Export-Capture $main $p $w.Filter
            $cnt = Get-PacketCount $p; $sum += $cnt
            $reviews += [pscustomobject]@{Capture=$m.Name; Window=$w.Name; Packets=$cnt; Interpretation='Mixed; not a technique label'}
        }
        $remaining = Join-Path $out ('Review_Windows\Scenario2\' + $m.Name + '_Outside_Windows.pcapng')
        $remainingFilter = '!(' + (($windows | ForEach-Object { $_.Filter }) -join ' || ') + ')'
        Export-Capture $main $remaining $remainingFilter
        $cnt = Get-PacketCount $remaining; $sum += $cnt
        $reviews += [pscustomobject]@{Capture=$m.Name; Window='Outside_Windows'; Packets=$cnt; Interpretation='Unclassified; not automatically benign'}
        $reviews | Export-Csv -LiteralPath (Join-Path $meta 'Review_Summary.csv') -NoTypeInformation -Encoding UTF8
        if ($sum -ne $mainCount) { throw "Review packet counts do not reconcile: $($m.Name)" }
    }
    Write-Host "  Original=$origCount Main=$mainCount Monitoring=$monCount [$status]" -ForegroundColor Green
}
$logRows = @()
foreach ($d in $logDirs) {
    Write-Host "Copying logs: $d" -ForegroundColor Cyan
    $srcDir = Join-Path $Root $d
    $dstDir = Join-Path (Join-Path $out 'Logs') $d
    Copy-Item -LiteralPath $srcDir -Destination $dstDir -Recurse
    foreach ($f in (Get-ChildItem -LiteralPath $dstDir -Recurse -File -Filter '*.jsonl')) {
        $rel = $f.FullName.Substring($dstDir.Length+1)
        $original = Join-Path $srcDir $rel
        $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
        if ($hash -ne (Get-FileHash -LiteralPath $original -Algorithm SHA256).Hash) { throw "Log copy mismatch: $rel" }
        $lineCount = [long]0
        $reader = [IO.File]::OpenText($f.FullName)
        try { while ($null -ne $reader.ReadLine()) { $lineCount++ } } finally { $reader.Dispose() }
        $logRows += [pscustomobject]@{Folder=$d; File=$rel; Lines=$lineCount; Bytes=$f.Length; SHA256=$hash}
    }
}
if ($logRows.Count -gt 0) { $logRows | Export-Csv -LiteralPath (Join-Path $meta 'Log_Inventory.csv') -NoTypeInformation -Encoding UTF8 } else { Write-Warning 'No JSONL files found; log directories were copied unchanged.' }
@"
Offline research capture preparation
Originals remain in $Root.
Benign_Observation and Attack_Observation refer to collection periods, not labels.
Monitoring is a candidate subset selected by address and ports: $monitor
Main is the complement: $mainFilter
Background protocols, retransmissions, and unknown traffic are retained.
SPAN and TAP remain separate. Do not sum as unique network packets.
Review_Windows are optional chronological subsets of Scenario2 main files.
They may contain normal traffic. Outside_Windows is NOT verified benign.
Windows use UTC+08:00 converted to epoch, with exclusive ends; capture coverage may be shorter.
Review files overlap the main files intentionally; do not count them twice.
Capture_Summary verifies counts, not unique-packet identity or upstream loss.
Logs are copied and inventoried, not parsed for events or correlated automatically.
No packet/flow ATT&CK labels are assigned. No network access or traffic generation.
"@ | Set-Content -LiteralPath (Join-Path $out 'README.txt') -Encoding UTF8
$rows | Format-Table Capture,OriginalPackets,MainPackets,MonitoringPackets,CountStatus -AutoSize
Write-Host "Completed: $out" -ForegroundColor Green
