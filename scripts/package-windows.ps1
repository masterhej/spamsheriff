[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^v?\d+\.\d+\.\d+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$')]
    [string]$Version,
    [ValidateSet('amd64', 'arm64')][string]$Arch = 'amd64',
    [string]$OutputDir = 'release-assets',
    [string]$VcpkgToolchain,
    [string]$NuskiDir = $env:NUSKI_DIR,
    [string]$WhodisDir = $env:WHODIS_DIR,
    [string]$PrebuiltWhodisEngine = $env:SPAMSHERIFF_PREBUILT_WHODIS_ENGINE,
    [string]$CacheDir = $env:SPAMSHERIFF_CACHE_DIR,
    [string]$Makensis,
    [switch]$TestInstaller,
    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path $PSScriptRoot
$Version = $Version -replace '^v', ''
$target = if ($Arch -eq 'amd64') { 'x64' } else { 'arm64' }
if (!$VcpkgToolchain) {
    $vcpkg = if ($env:VCPKG_ROOT) { $env:VCPKG_ROOT } else { $env:VCPKG_INSTALLATION_ROOT }
    if (!$vcpkg) { throw 'Pass -VcpkgToolchain or set VCPKG_ROOT.' }
    $VcpkgToolchain = Join-Path $vcpkg 'scripts\buildsystems\vcpkg.cmake'
}
$VcpkgToolchain = (Get-Item -LiteralPath $VcpkgToolchain).FullName
if (!(Get-Command cl.exe -ErrorAction SilentlyContinue) -or
    ($env:VSCMD_ARG_TGT_ARCH -and $env:VSCMD_ARG_TGT_ARCH -ne $target)) {
    throw "Run in an MSVC developer shell targeting $target."
}

function Invoke-CheckedTool([string]$Tool, [string[]]$Arguments) {
    & $Tool @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Tool failed ($LASTEXITCODE)" }
}

$work = Join-Path ([IO.Path]::GetTempPath()) "spamsheriff-$([guid]::NewGuid())"
$build = Join-Path $work 'build'
$stage = Join-Path $work 'stage'
$manifest = Join-Path $work 'uninstall.nsh'
$baseName = "spamsheriff-$Version-windows-$Arch"
$setup = Join-Path $work "$baseName-setup.exe"
$zip = Join-Path $work "$baseName-portable.zip"
$testing = if ($SkipTests) { 'OFF' } else { 'ON' }
try {
    [IO.Directory]::CreateDirectory($stage) | Out-Null
    $nsisDest = Join-Path $work 'nsis'
    if ($CacheDir) {
        [IO.Directory]::CreateDirectory($CacheDir) | Out-Null
        if (!$env:VCPKG_DOWNLOADS) { $env:VCPKG_DOWNLOADS = Join-Path $CacheDir 'vcpkg-downloads' }
        if (!$env:VCPKG_DEFAULT_BINARY_CACHE) { $env:VCPKG_DEFAULT_BINARY_CACHE = Join-Path $CacheDir 'vcpkg-bincache' }
        [IO.Directory]::CreateDirectory($env:VCPKG_DOWNLOADS) | Out-Null
        [IO.Directory]::CreateDirectory($env:VCPKG_DEFAULT_BINARY_CACHE) | Out-Null
        $nsisDest = Join-Path $CacheDir 'nsis'
    }
    $processor = if ($Arch -eq 'arm64') { 'ARM64' } else { 'AMD64' }
    $tripletsDir = Join-Path $root 'packaging\vcpkg\triplets'
    $configure = @('-S', $root, '-B', $build, '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release',
        "-DCMAKE_SYSTEM_PROCESSOR=$processor",
        '-DCMAKE_C_COMPILER=cl', '-DCMAKE_CXX_COMPILER=cl', "-DCMAKE_TOOLCHAIN_FILE=$VcpkgToolchain",
        "-DVCPKG_OVERLAY_TRIPLETS=$tripletsDir",
        "-DVCPKG_TARGET_TRIPLET=$target-windows-release", '-DVCPKG_APPLOCAL_DEPS=ON',
        "-DSPAMSHERIFF_VERSION=$Version", '-DSPAMSHERIFF_DEV_PATHS=OFF', "-DBUILD_TESTING=$testing",
        '-DSPAMSHERIFF_REQUIRE_PINNED_NUSKI=ON', '-DSPAMSHERIFF_REQUIRE_PINNED_WHODIS=ON')
    if (!$env:SPAMSHERIFF_NO_CCACHE) {
        $launcher = Get-Command sccache.exe, ccache.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($launcher -and $launcher.Source) {
            if ($CacheDir -and $launcher.Name -ieq 'sccache.exe' -and !$env:SCCACHE_DIR) {
                $env:SCCACHE_DIR = Join-Path $CacheDir 'sccache'
            } elseif ($CacheDir -and $launcher.Name -ieq 'ccache.exe' -and !$env:CCACHE_DIR) {
                $env:CCACHE_DIR = Join-Path $CacheDir 'ccache'
            }
            $configure += "-DCMAKE_C_COMPILER_LAUNCHER=$($launcher.Source)"
            $configure += "-DCMAKE_CXX_COMPILER_LAUNCHER=$($launcher.Source)"
        }
    }
    if ($NuskiDir) { $configure += "-DNUSKI_DIR=$NuskiDir" }
    if ($WhodisDir) { $configure += "-DWHODIS_DIR=$WhodisDir" }
    if ($PrebuiltWhodisEngine) { $configure += "-DSPAMSHERIFF_PREBUILT_WHODIS_ENGINE=$PrebuiltWhodisEngine" }
    Invoke-CheckedTool cmake $configure
    Invoke-CheckedTool cmake @('--build', $build, '--parallel')
    if (!$SkipTests) { Invoke-CheckedTool ctest @('--test-dir', $build, '--output-on-failure') }

    function Invoke-SpamSheriffSigning([string]$Path) {
        if (!$env:SPAMSHERIFF_WINDOWS_THUMBPRINT) { return }
        if (!$env:SPAMSHERIFF_TIMESTAMP_URL -or $env:SPAMSHERIFF_TIMESTAMP_URL -notmatch '^https://') {
            throw 'Set SPAMSHERIFF_TIMESTAMP_URL to the certificate provider HTTPS timestamp service.'
        }
        Invoke-CheckedTool signtool.exe @('sign', '/sha1', $env:SPAMSHERIFF_WINDOWS_THUMBPRINT,
            '/fd', 'SHA256', '/tr', $env:SPAMSHERIFF_TIMESTAMP_URL, '/td', 'SHA256', $Path)
        Invoke-CheckedTool signtool.exe @('verify', '/pa', $Path)
    }
    foreach ($file in 'spamsheriff.exe', 'spamsheriff-cli.exe', 'whodis-gui-engine.exe') {
        Copy-Item -LiteralPath "$build\bin\$file" -Destination $stage
        Invoke-SpamSheriffSigning (Join-Path $stage $file)
    }
    $dlls = @(Get-ChildItem -LiteralPath "$build\bin" -File -Filter '*.dll')
    if (!$dlls.Count) { throw 'Missing vcpkg runtime DLLs in build\bin.' }
    $dlls | Copy-Item -Destination $stage
    if ($env:VCToolsRedistDir) {
        Get-ChildItem -Path "$env:VCToolsRedistDir\$target\Microsoft.VC*.CRT\*.dll" -File |
            Copy-Item -Destination $stage -Force
    }
    Copy-Item -LiteralPath "$root\data" -Recurse -Destination $stage
    New-Item -ItemType Directory -Path "$stage\tools" -Force | Out-Null
    Copy-Item -LiteralPath "$root\scripts\spamsheriff_tools.py", "$root\docs\maintenance.md" -Destination "$stage\tools"
    Copy-Item -LiteralPath "$root\docs\assets\spamsheriff-icon.png" -Destination "$stage\data"
    Copy-Item -LiteralPath "$root\LICENSE", "$root\README.md", "$root\packaging\THIRD_PARTY_NOTICES.md" -Destination $stage
    $hostIsArm64 = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq [Runtime.InteropServices.Architecture]::Arm64
    if (($Arch -eq 'amd64' -and !$hostIsArm64) -or ($Arch -eq 'arm64' -and $hostIsArm64)) {
        $reported = Invoke-CheckedTool "$stage\spamsheriff-cli.exe" @('--version')
        if ($reported -ne "SpamSheriff $Version") { throw 'Staged CLI version mismatch.' }
    }

    $pythonTool = $null
    $pythonPrefix = @()
    foreach ($candidate in 'python.exe', 'python3.exe', 'py.exe') {
        $found = Get-Command $candidate -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found -and $found.Source) {
            $prefix = if ($candidate -eq 'py.exe') { @('-3') } else { @() }
            & $found.Source @prefix -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>$null
            if ($LASTEXITCODE -eq 0) {
                $pythonTool = $found.Source
                $pythonPrefix = $prefix
                break
            }
        }
    }
    if (!$pythonTool) { throw 'Generating the NSIS manifest requires Python 3.9 or later.' }
    Invoke-CheckedTool $pythonTool ($pythonPrefix + @("$PSScriptRoot\nsis-manifest.py", $stage, $manifest))
    if (!$Makensis) { $Makensis = & "$PSScriptRoot\install-nsis.ps1" -Destination $nsisDest }
    Invoke-CheckedTool $Makensis @('/WX', "/DAPP_SOURCE=$stage", "/DUNINSTALL_MANIFEST=$manifest",
        "/DAPP_ICON=$root\packaging\resources\spamsheriff.ico", "/DVERSION=$Version",
        "/DOUTPUT_FILE=$setup", "$root\packaging\windows\installer.nsi")
    Invoke-SpamSheriffSigning $setup
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($stage, $zip)
    if ($TestInstaller) {
        & "$PSScriptRoot\test-windows-installer.ps1" -SetupExe $setup -StageDir $stage -Version $Version
    }
    $OutputDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDir)
    [IO.Directory]::CreateDirectory($OutputDir) | Out-Null
    Move-Item -LiteralPath $setup, $zip -Destination $OutputDir -Force
} finally {
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
}
