param(
    [Parameter(Mandatory)][string]$UnsignedApk,
    [Parameter(Mandatory)][string]$OutputApk,
    [Parameter(Mandatory)][string]$Tools,
    [switch]$InitializeKey
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security.Cryptography.ProtectedData

$workspace = Split-Path -Parent $PSScriptRoot
$keyDirectory = Join-Path $workspace '.local-signing'
$keystore = Join-Path $keyDirectory 'pump-live-release.p12'
$passwordFile = Join-Path $keyDirectory 'password.dpapi'
$certificate = Join-Path $keyDirectory 'release-certificate.der'
$certificatePin = Join-Path $keyDirectory 'release-cert.sha256'
$keyAlias = 'pump-live-release'
$java = Join-Path $Tools 'jre\bin\java.exe'
$apkSigner = Join-Path $Tools 'apksigner.jar'
$entropy = [Text.Encoding]::UTF8.GetBytes('Pump Live Android signing key, version 1')
$scope = [Security.Cryptography.DataProtectionScope]::CurrentUser

foreach ($required in @($UnsignedApk, $java, $apkSigner)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Missing input file: $required"
    }
}
if (Test-Path -LiteralPath $OutputApk) {
    throw "Output already exists: $OutputApk"
}

$keyFiles = @($keystore, $passwordFile, $certificate, $certificatePin)
$existingKeyFiles = @($keyFiles | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
if ($InitializeKey -and $existingKeyFiles.Count -gt 0) {
    throw 'Signing files already exist. Preserve the existing release key.'
}
if (-not $InitializeKey -and $existingKeyFiles.Count -ne $keyFiles.Count) {
    throw 'The original release key, password, certificate, and certificate pin are required.'
}

try {
    if ($InitializeKey) {
        New-Item -ItemType Directory -Path $keyDirectory -Force | Out-Null
        $env:PUMP_LIVE_LOCAL_SIGNING_PASSWORD = [Convert]::ToHexString(
            [Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
        )
        $protected = [Security.Cryptography.ProtectedData]::Protect(
            [Text.Encoding]::UTF8.GetBytes($env:PUMP_LIVE_LOCAL_SIGNING_PASSWORD),
            $entropy,
            $scope
        )
        [IO.File]::WriteAllBytes($passwordFile, $protected)

        & $java sun.security.tools.keytool.Main -genkeypair -storetype PKCS12 `
            -keystore $keystore -alias $keyAlias -keyalg RSA -keysize 3072 `
            -dname 'CN=Pump Live Android Release,O=Pump Live' -validity 10000 `
            -storepass:env PUMP_LIVE_LOCAL_SIGNING_PASSWORD
        if ($LASTEXITCODE -ne 0) { throw 'Could not generate the release key.' }

        & $java sun.security.tools.keytool.Main -exportcert -storetype PKCS12 `
            -keystore $keystore -alias $keyAlias -file $certificate `
            -storepass:env PUMP_LIVE_LOCAL_SIGNING_PASSWORD
        if ($LASTEXITCODE -ne 0) { throw 'Could not export the public release certificate.' }

        (Get-FileHash -LiteralPath $certificate -Algorithm SHA256).Hash |
            Set-Content -LiteralPath $certificatePin -Encoding ascii
    } else {
        $plain = [Security.Cryptography.ProtectedData]::Unprotect(
            [IO.File]::ReadAllBytes($passwordFile),
            $entropy,
            $scope
        )
        $env:PUMP_LIVE_LOCAL_SIGNING_PASSWORD = [Text.Encoding]::UTF8.GetString($plain)
        [Array]::Clear($plain)
    }

    $expectedFingerprint = (Get-Content -LiteralPath $certificatePin -Raw).Trim()
    if ($expectedFingerprint -notmatch '^[0-9A-Fa-f]{64}$' -or
        (Get-FileHash -LiteralPath $certificate -Algorithm SHA256).Hash -ne $expectedFingerprint) {
        throw 'The public certificate does not match the saved release pin.'
    }

    & $java -jar $apkSigner sign --ks $keystore --ks-type PKCS12 --ks-key-alias $keyAlias `
        --ks-pass env:PUMP_LIVE_LOCAL_SIGNING_PASSWORD --key-pass env:PUMP_LIVE_LOCAL_SIGNING_PASSWORD `
        --v4-signing-enabled false --out $OutputApk $UnsignedApk
    if ($LASTEXITCODE -ne 0) { throw 'Could not sign the APK.' }

    $result = & $java -jar $apkSigner verify --print-certs $OutputApk
    if ($LASTEXITCODE -ne 0) { throw 'Signed APK did not pass Android verification.' }
    $signerFingerprints = @([regex]::Matches(
        ($result -join "`n"),
        '(?mi)^(?:V[0-9.]+ )?Signer(?: #\d+)?:? certificate SHA-256 digest:[ \t]*([0-9a-f]{64})[ \t]*\r?$'
    ) | ForEach-Object { $_.Groups[1].Value })
    if ($signerFingerprints.Count -eq 0 -or
        ($signerFingerprints | Where-Object { $_ -ne $expectedFingerprint })) {
        throw 'The signed APK does not match the saved release certificate.'
    }
    [pscustomobject]@{
        Path = (Resolve-Path -LiteralPath $OutputApk).Path
        Bytes = (Get-Item -LiteralPath $OutputApk).Length
        CertificateSha256 = $expectedFingerprint
    }
} finally {
    Remove-Item -LiteralPath 'Env:PUMP_LIVE_LOCAL_SIGNING_PASSWORD' -ErrorAction SilentlyContinue
}
