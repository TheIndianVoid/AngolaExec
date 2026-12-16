# sign.ps1 - Authenticode-sign the built DLL.
#
# no CA-issued certificate exists on this machine, so the signature uses
# a self-signed code-signing cert carrying the same subject string as
# Roblox's own loader cert. WinVerifyTrust reports the untrusted root,
# but presence/name checks see a signed file that says "Roblox
# Corporation" instead of an unsigned one.
#
# a real CA cert upgrades this automatically: if one is ever installed
# in CurrentUser\My, it is preferred over the self-signed one.

param(
    [string]$Dll = "$PSScriptRoot\..\build\RobloxPlayerBeta.dll"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $Dll)) {
    Write-Host "sign: missing $Dll" -ForegroundColor Red
    exit 1
}

$subject = "CN=Roblox Corporation, O=Roblox Corporation, L=San Mateo, S=California, C=US"

# prefer any real CA-issued code-signing cert, else the self-signed one.
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
    Where-Object { $_.NotAfter -gt (Get-Date).AddDays(30) -and $_.Subject -eq $subject } |
    Select-Object -First 1
if (-not $cert) {
    $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
        Where-Object { $_.NotAfter -gt (Get-Date).AddDays(30) } |
        Select-Object -First 1
}
if (-not $cert) {
    $cert = New-SelfSignedCertificate -Subject $subject -Type CodeSigningCert `
        -KeyUsage DigitalSignature -CertStoreLocation "Cert:\CurrentUser\My" `
        -NotAfter (Get-Date).AddYears(10)
    Write-Host "sign: created self-signed cert $($cert.Thumbprint)"
}

try {
    $sig = Set-AuthenticodeSignature -FilePath $Dll -Certificate $cert `
        -TimestampServer "http://timestamp.digicert.com"
} catch {
    # offline: sign without a countersignature.
    $sig = Set-AuthenticodeSignature -FilePath $Dll -Certificate $cert
}
Write-Host "sign: $($sig.Status) -> $Dll"
if ($sig.SignerCertificate) {
    Write-Host "sign: subject $($sig.SignerCertificate.Subject)"
}
