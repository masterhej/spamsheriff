[CmdletBinding()]
param(
    [ValidatePattern('^\d+(\.\d+)+$')][string]$Version = '3.12',
    [ValidatePattern('^[a-fA-F0-9]{64}$')]
    [string]$Sha256 = '56581f90db321581c5381193d796fffcf2d24b2f8fed2160a6c6a3baa67f2c4f',
    [string]$Destination = (Join-Path ([IO.Path]::GetTempPath()) "nsis-$([guid]::NewGuid())")
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$url = "https://downloads.sourceforge.net/project/nsis/NSIS%203/$Version/nsis-$Version.zip"
$archive = "$Destination.zip"
if ((Test-Path -LiteralPath $Destination) -or (Test-Path -LiteralPath $archive)) {
    throw 'NSIS extraction requires an unused destination.'
}
try {
    & curl.exe --fail --location --silent --show-error --retry 3 --output $archive $url
    if ($LASTEXITCODE -ne 0) { throw "NSIS download failed ($LASTEXITCODE)" }
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $Sha256) {
        throw 'NSIS archive checksum mismatch.'
    }
    Expand-Archive -LiteralPath $archive -DestinationPath $Destination
    foreach ($name in "nsis-$Version\makensis.exe", 'makensis.exe') {
        $compiler = Join-Path $Destination $name
        if (Test-Path -LiteralPath $compiler -PathType Leaf) { return (Get-Item -LiteralPath $compiler).FullName }
    }
    throw 'NSIS compiler missing from archive.'
} finally {
    Remove-Item -LiteralPath $archive -Force -ErrorAction SilentlyContinue
}
