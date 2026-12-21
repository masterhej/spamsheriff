[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SetupExe,
    [Parameter(Mandatory)][string]$StageDir,
    [Parameter(Mandatory)][string]$Version
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$SetupExe = (Get-Item -LiteralPath $SetupExe).FullName
$StageDir = (Get-Item -LiteralPath $StageDir).FullName
$work = Join-Path ([IO.Path]::GetTempPath()) "SpamSheriff test $([guid]::NewGuid())"
$dir = Join-Path $work 'Install with spaces'
$appKey = 'Software\SpamSheriff'
$registration = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\SpamSheriff'
$links = @((Join-Path ([Environment]::GetFolderPath('Programs')) 'SpamSheriff.lnk'),
           (Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'SpamSheriff.lnk'))
$files = @(Get-ChildItem -LiteralPath $StageDir -File -Recurse -Force | ForEach-Object {
    $_.FullName.Substring($StageDir.Length).TrimStart('\')
})
foreach ($name in 'spamsheriff.exe', 'spamsheriff-cli.exe', 'whodis-gui-engine.exe', 'data\public_suffix_list.dat',
    'README.md', 'LICENSE', 'THIRD_PARTY_NOTICES.md') {
    if ($files -notcontains $name) { throw "Incomplete staging directory, missing $name" }
}

function Invoke-Installer([string]$Exe, [string]$Arguments) {
    $process = Start-Process -FilePath $Exe -ArgumentList $Arguments -WorkingDirectory $work -PassThru -Wait
    if ($process.ExitCode -ne 0) { throw "$Exe failed ($($process.ExitCode))" }
}

function Assert-Installation {
    foreach ($name in $files) {
        if ((Get-FileHash -LiteralPath "$dir\$name").Hash -ne (Get-FileHash -LiteralPath "$StageDir\$name").Hash) {
            throw "Incorrect installed file $name"
        }
    }
    foreach ($item in ($links + "$dir\Uninstall.exe")) {
        if (!(Test-Path -LiteralPath $item -PathType Leaf)) { throw "Missing $item" }
    }
    $app = $hkcu.OpenSubKey($appKey)
    $entry = $hkcu.OpenSubKey($registration)
    try {
        if (!$app -or !$entry -or $app.GetValue('InstallDir') -ne $dir -or
            $entry.GetValue('DisplayVersion') -ne $Version -or
            $entry.GetValue('UninstallString') -ne "$([char]34)$dir\Uninstall.exe$([char]34)" -or
            $entry.GetValue('NoModify') -ne 1 -or $entry.GetValue('NoRepair') -ne 1) {
            throw 'Incorrect per-user registration.'
        }
    } finally {
        if ($app) { $app.Dispose() }
        if ($entry) { $entry.Dispose() }
    }
}

function Assert-PreservedFiles {
    foreach ($file in 'user.txt', 'data\notes.txt', 'personal\user.dll') {
        if ([IO.File]::ReadAllText("$dir\$file") -ne "preserve $file") {
            throw "Unrelated file changed during install or uninstall: $file"
        }
    }
}

function Invoke-Uninstall {
    # Run a detached copy. The last _?= parameter disables NSIS self-copy.
    Copy-Item -LiteralPath "$dir\Uninstall.exe" -Destination "$work\remove.exe" -Force
    Invoke-Installer "$work\remove.exe" "/S _?=$dir"
    foreach ($name in ($files + 'Uninstall.exe')) {
        if (Test-Path -LiteralPath "$dir\$name") { throw "Uninstall left $name" }
    }
    foreach ($link in $links) {
        if (Test-Path -LiteralPath $link) { throw "Uninstall left $link" }
    }
    if ($hkcu.OpenSubKey($registration)) { throw 'Uninstall left its registration.' }
}

$hkcu = [Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser', 'Registry32')
# Only exercise a clean account. Never replace a developer's existing installation.
$isolated = $false
try {
    foreach ($key in $appKey, $registration) {
        $existing = $hkcu.OpenSubKey($key)
        if ($existing) {
            $existing.Dispose()
            throw "Existing HKCU\$key found. Run installer tests in a clean account."
        }
    }
    foreach ($link in $links) {
        if (Test-Path -LiteralPath $link) { throw "Existing shortcut $link" }
    }
    [IO.Directory]::CreateDirectory($work) | Out-Null
    $isolated = $true
    # NSIS requires /D= last and unquoted, including when the path contains spaces.
    Invoke-Installer $SetupExe "/S /D=$dir"
    Assert-Installation
    Invoke-Uninstall
    if ((Test-Path -LiteralPath $dir) -or $hkcu.OpenSubKey($appKey)) {
        throw 'Clean uninstall left the directory or an empty settings key.'
    }

    # Seed an older installation, then upgrade using only the registered InstallDir.
    [IO.Directory]::CreateDirectory("$dir\data") | Out-Null
    [IO.Directory]::CreateDirectory("$dir\personal") | Out-Null
    foreach ($name in 'user.txt', 'data\notes.txt', 'personal\user.dll') {
        [IO.File]::WriteAllText("$dir\$name", "preserve $name")
    }
    foreach ($name in 'spamsheriff.exe', 'Uninstall.exe', 'data\abuse_routing.json') {
        [IO.File]::WriteAllText("$dir\$name", 'old version')
    }
    $app = $hkcu.CreateSubKey($appKey)
    try {
        $app.SetValue('InstallDir', $dir)
        $app.SetValue('Unrelated', 'keep')
    } finally { $app.Dispose() }
    $entry = $hkcu.CreateSubKey($registration)
    try { $entry.SetValue('DisplayVersion', '0.0.1') } finally { $entry.Dispose() }
    Invoke-Installer $SetupExe '/S'
    Assert-Installation
    Assert-PreservedFiles
    Invoke-Uninstall
    Assert-PreservedFiles
    $app = $hkcu.OpenSubKey($appKey)
    try {
        if (!$app -or $app.GetValue('Unrelated') -ne 'keep' -or $null -ne $app.GetValue('InstallDir')) {
            throw 'Uninstall did not preserve unrelated settings.'
        }
    } finally { if ($app) { $app.Dispose() } }
} finally {
    if ($isolated) {
        foreach ($link in $links) { Remove-Item -LiteralPath $link -Force -ErrorAction SilentlyContinue }
        foreach ($key in $appKey, $registration) { $hkcu.DeleteSubKeyTree($key, $false) }
        Remove-Item -LiteralPath $work -Force -Recurse
    }
    $hkcu.Dispose()
}
