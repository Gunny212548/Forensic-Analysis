# Lab data for W5's check (tests/check_windows.py --evtx): Windows event tables as PowerShell
# writes them, under <lab>/powershell-csv/ (outside the repo, Q43/Q55).
#
#   pwsh -File tests/make_windows_csv.ps1 [-Lab D:\logtest\windows]
#
# - getwinevent-en-US.csv / getwinevent-th-TH.csv: Get-WinEvent | Export-Csv of the Security records of
#   every EVTX-ATTACK-SAMPLES file (PowerShell 7), in the en-US and th-TH cultures - th-TH writes
#   day first and a Buddhist-era year.
# - getwinevent-ps51.csv: the same from Windows PowerShell 5.1 (its #TYPE line), en-US.
# - geteventlog-system.csv: the newest 500 records of this PC's System log through Get-EventLog,
#   which reads only live logs (Security needs an administrator).
param([string]$Lab = "D:\logtest\windows")
$src = Join-Path $Lab "EVTX-ATTACK-SAMPLES"
$dst = Join-Path $Lab "powershell-csv"
New-Item -ItemType Directory -Force $dst | Out-Null
$events = foreach ($f in Get-ChildItem -Recurse $src -Filter *.evtx) {
    Get-WinEvent -Path $f.FullName -Oldest -ErrorAction SilentlyContinue |
        Where-Object { $_.LogName -eq "Security" }
}
foreach ($culture in "en-US", "th-TH") {
    [cultureinfo]::CurrentCulture = $culture
    $events | Export-Csv (Join-Path $dst "getwinevent-$culture.csv") -NoTypeInformation -Encoding utf8
}
[cultureinfo]::CurrentCulture = "en-US"
powershell.exe -NoProfile -Command "Get-ChildItem -Recurse '$src' -Filter *.evtx | ForEach-Object { Get-WinEvent -Path `$_.FullName -Oldest -ErrorAction SilentlyContinue } | Where-Object { `$_.LogName -eq 'Security' } | Export-Csv '$dst\getwinevent-ps51.csv' -Encoding UTF8"
Get-EventLog -LogName System -Newest 500 | Export-Csv (Join-Path $dst "geteventlog-system.csv") -NoTypeInformation -Encoding utf8
"$($events.Count) Security events -> $dst"
