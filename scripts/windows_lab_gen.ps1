# Project:   grippo
# File:      scripts/windows_lab_gen.ps1
# Purpose:   Make the Windows text samples of the windows-lab corpus source, on Windows PowerShell 5.1
# Language:  PowerShell
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

# Run as Administrator on a Windows image, then scripts/windows_lab.py swaps the
# machine name, domain SIDs and public addresses before the files are committed.
$ErrorActionPreference = 'Continue'
$out = 'C:/lab/out'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$lines = @('alpha line one', 'beta line two with cafe and naive', 'user=svc_backup host=WS01.example.com result=ok')

# Encodings as Windows PowerShell 5.1 writes them by default.
$lines | Out-File "$out/ps_outfile_default.txt"
$lines > "$out/ps_redirect.txt"
$lines | Set-Content "$out/ps_setcontent_default.txt"
$lines | Out-File -Encoding utf8 "$out/ps_utf8_bom.txt"
$lines | Out-File -Encoding unicode "$out/ps_utf16le.txt"
$lines | Out-File -Encoding bigendianunicode "$out/ps_utf16be.txt"
[IO.File]::WriteAllText("$out/crlf_mixed.txt", "crlf one`r`nlf two`ncr three`rcrlf four`r`n")

# JSON from PowerShell, including \/Date(ms)\/ under 5.1.
Get-Process | Select-Object -First 5 Name, Id, StartTime | ConvertTo-Json | Out-File -Encoding utf8 "$out/ps_process.json"
Get-Service | Select-Object -First 5 Name, Status | ConvertTo-Json | Out-File -Encoding unicode "$out/ps_service_utf16.json"

# Windows time numbers with their ISO 8601 truth, one per line.
$t = [DateTime]::new(2026, 12, 2, 2, 3, 4, 567, [DateTimeKind]::Utc)
"filetime,dotnet_ticks,iso_utc" | Set-Content -Encoding ascii "$out/win_time.csv"
foreach ($d in @($t, $t.AddDays(-400), [DateTime]::new(1601, 1, 1, 0, 0, 0, [DateTimeKind]::Utc).AddTicks(1))) {
  "$($d.ToFileTimeUtc()),$($d.Ticks),$($d.ToString('o'))" | Add-Content -Encoding ascii "$out/win_time.csv"
}
[PSCustomObject]@{ when = $t; lastLogon = $t.ToFileTimeUtc() } | ConvertTo-Json | Set-Content -Encoding ascii "$out/ps_date.json"

# Culture-formatted dates, including the narrow no-break space before AM and PM.
foreach ($c in 'en-US', 'en-AU', 'de-DE', 'ja-JP', 'ar-SA') {
  $ci = [Globalization.CultureInfo]::GetCultureInfo($c)
  "$c`t$($t.ToString('G', $ci))`t$($t.ToString('F', $ci))" | Add-Content -Encoding utf8 "$out/culture_dates.txt"
}

# An encoded command holding AWS's documented example key and a made-up password.
$cmd = 'Write-Output "AKIAIOSFODNN7EXAMPLE"; $Password = "Hunter2Example!"'
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
"powershell.exe -NoProfile -EncodedCommand $enc" | Set-Content -Encoding ascii "$out/encoded_command.txt"

# Process creation events with Windows quoting, from the Security log.
auditpol /set /subcategory:"Process Creation" /success:enable | Out-Null
New-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -PropertyType DWord -Force | Out-Null
$argsList = @(
  '/c echo "quoted arg" plain\path "trailing\\" a\\\"b',
  '/c echo -Pass"word" Hunter2Example! -p^a^s^s x',
  '/c echo "C:\Program Files\App\app.exe" --user "DOMAIN\svc backup"'
)
foreach ($a in $argsList) { Start-Process -FilePath cmd.exe -ArgumentList $a -Wait -WindowStyle Hidden }
Start-Sleep -Seconds 2
wevtutil qe Security /q:"*[System[(EventID=4688)]]" /c:20 /rd:true /f:xml | Out-File -Encoding utf8 "$out/security_4688.xml"
wevtutil qe Security /q:"*[System[(EventID=4688)]]" /c:20 /rd:true /f:text | Out-File "$out/security_4688.txt"
Get-WinEvent -LogName System -MaxEvents 20 | Select-Object TimeCreated, Id, LevelDisplayName, Message | Export-Csv -NoTypeInformation "$out/system_events.csv"
Get-WinEvent -LogName System -MaxEvents 20 | Select-Object TimeCreated, Id, Message | ConvertTo-Json | Out-File "$out/system_events_ps.json"

# Version facts for the manifest.
"$($PSVersionTable.PSVersion) $([Environment]::OSVersion.VersionString)" | Set-Content -Encoding ascii "$out/versions.txt"
