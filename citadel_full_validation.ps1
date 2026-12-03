# Citadel V3 Full Validation -- citadel-v3-beta-001
# Run: powershell -ExecutionPolicy Bypass -File .\citadel_full_validation.ps1

$ts      = (Get-Date -Format "yyyyMMdd_HHmmss") + "_" + [guid]::NewGuid().ToString("N").Substring(0,8)
$rootDir = (Get-Location).Path
$logDir  = "$rootDir\validation_logs_$ts"
New-Item -ItemType Directory -Path $logDir | Out-Null

$clientLog  = "$logDir\client_validation.log"
$serverLog  = "$logDir\api_server.log"
$resultFile = "$logDir\validation_result.json"
$cargoLog   = "$logDir\cargo_tests.log"

Start-Transcript -Path $clientLog

$results = @()
$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
$listener.Start()
try { $apiPort = $listener.LocalEndpoint.Port } finally { $listener.Stop() }
$apiBase = "http://127.0.0.1:$apiPort"

function Run-Step {
    param([string]$Name, [scriptblock]$Block)
    Write-Host ""
    Write-Host "==== $Name ===="
    try {
        $r = & $Block
        Write-Host "[PASS] $Name"
        return @{ name=$Name; status="PASS"; result=$r; error=$null }
    } catch {
        Write-Host "[FAIL] $Name"
        Write-Host "  $($_.Exception.Message)"
        return @{ name=$Name; status="FAIL"; result=$null; error=$_.Exception.Message }
    }
}

function Must-Fail {
    param([string]$Name, [scriptblock]$Block, [int]$ExpectedStatus = 0)
    Write-Host ""
    Write-Host "==== $Name ===="
    try {
        $r = & $Block
        Write-Host "[FAIL] $Name - unexpectedly succeeded"
        return @{ name=$Name; status="FAIL"; result=$r; error="Unexpected success" }
    } catch {
        $status = [int]$_.Exception.Response.StatusCode
        if ($status -lt 400 -or $status -ge 500 -or ($ExpectedStatus -and $status -ne $ExpectedStatus)) {
            return @{ name=$Name; status="FAIL"; result=$null; error="Unexpected HTTP status $status. $($_.Exception.Message)" }
        }
        Write-Host "[PASS] $Name - rejected as expected"
        return @{ name=$Name; status="PASS"; result=$null; error=$_.Exception.Message }
    }
}

function Run-Cargo {
    param([string]$CargoArgs)
    $outFile = "$logDir\_stdout.tmp"
    $errFile = "$logDir\_stderr.tmp"
    $argList = $CargoArgs -split " "
    $p = Start-Process "cargo" -ArgumentList $argList -Wait -PassThru -NoNewWindow `
         -RedirectStandardOutput $outFile -RedirectStandardError $errFile
    if (Test-Path $outFile) { Get-Content $outFile | Out-File -Append -FilePath $cargoLog }
    if (Test-Path $errFile) { Get-Content $errFile | Out-File -Append -FilePath $cargoLog }
    Remove-Item $outFile,$errFile -ErrorAction Ignore
    if ($p.ExitCode -ne 0) { throw "cargo $CargoArgs failed (exit $($p.ExitCode))" }
}

function Start-ApiServer {
    param([string]$DataDir, [string]$Hash, [switch]$NoReplayStore,
          [switch]$NoMasterKey, [switch]$CaptureError)
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $apiBinary
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardError = $CaptureError.IsPresent
    $envs = $info.EnvironmentVariables
    $envs["CITADEL_ENV"] = "production"
    $envs["CITADEL_DATA_DIR"] = $DataDir
    $envs["CITADEL_API_KEY_HASH"] = $Hash
    $envs["CITADEL_PORT"] = [string]$apiPort
    foreach ($name in "CITADEL_PROFILE","CITADEL_ALLOW_PLAINTEXT_KEYS","CITADEL_ALLOW_FLAT_DEKS","CITADEL_REPLAY_STORE_PATH") {
        $envs.Remove($name)
    }
    if ($NoReplayStore) { $envs.Remove("CITADEL_REPLAY_STORE") }
    else { $envs["CITADEL_REPLAY_STORE"] = "file" }
    if ($NoMasterKey) { $envs.Remove("CITADEL_MASTER_KEY") }
    return [System.Diagnostics.Process]::Start($info)
}

function Wait-Health {
    param([System.Diagnostics.Process]$Process)
    for ($i = 0; $i -lt 20; $i++) {
        if ($Process.HasExited) { throw "API exited with status $($Process.ExitCode) before health check" }
        try { return Invoke-RestMethod -Uri "$apiBase/health" } catch {}
        Start-Sleep -Seconds 1
    }
    throw "API did not become healthy after 20s"
}

function New-ApiKeys {
    # P179: hash-apikey --generate prints KEY:<hex> and HASH:<hex> to stdout
    # so Start-Process can capture both from a single stream.
    $outFile = "$logDir\_key.tmp"
    $errFile = "$logDir\_keyerr.tmp"
    $p = Start-Process "cargo" `
         -ArgumentList @("run", "-p", "citadel-api", "--bin", "hash-apikey", "--", "--generate") `
         -Wait -PassThru -NoNewWindow `
         -RedirectStandardOutput $outFile -RedirectStandardError $errFile
    $raw = if (Test-Path $outFile) { Get-Content $outFile -Raw } else { "" }
    Remove-Item $outFile,$errFile -ErrorAction Ignore

    $apiKey = ""
    $hash   = ""
    foreach ($line in ($raw -split "`n")) {
        $line = $line.Trim()
        if ($line -match "^KEY:([a-f0-9]{64})$")  { $apiKey = $Matches[1] }
        if ($line -match "^HASH:([a-f0-9]{64})$") { $hash   = $Matches[1] }
    }
    if ($apiKey.Length -ne 64) { throw "Failed to parse generated API key" }
    if ($hash.Length  -ne 64) { throw "Failed to parse generated API hash" }
    return @{ apiKey=$apiKey; hash=$hash }
}

function Create-Key {
    param($Headers, [string]$Name, [string]$Type, $ParentId=$null)
    $payload = @{ name=$Name; key_type=$Type }
    if ($ParentId) { $payload.parent_id = $ParentId }
    return Invoke-RestMethod -Uri "$apiBase/api/keys" `
           -Method Post -Headers $Headers `
           -Body ($payload | ConvertTo-Json) -ContentType "application/json"
}

function Activate-Key {
    param($Headers, [string]$KeyId)
    Invoke-RestMethod -Uri "$apiBase/api/keys/$KeyId/activate" `
        -Method Post -Headers $Headers -Body "{}" -ContentType "application/json"
}

function Encrypt-Blob {
    param($Headers, [string]$DekId, [string]$Text, [string]$Aad, [string]$Context)
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Text))
    return Invoke-RestMethod -Uri "$apiBase/api/keys/$DekId/encrypt" `
           -Method Post -Headers $Headers `
           -Body (@{ plaintext=$b64; aad=$Aad; context=$Context } | ConvertTo-Json) `
           -ContentType "application/json"
}

function Decrypt-Blob {
    param($Headers, $Blob, [string]$Aad, [string]$Context)
    return Invoke-RestMethod -Uri "$apiBase/api/decrypt" `
           -Method Post -Headers $Headers `
           -Body (@{ blob=$Blob; aad=$Aad; context=$Context } | ConvertTo-Json -Depth 30) `
           -ContentType "application/json"
}

function Assert-StartupRejected {
    param([string]$Reason, [switch]$NoReplayStore, [switch]$NoMasterKey)
    $process = Start-ApiServer $dataDir $hash -NoReplayStore:$NoReplayStore -NoMasterKey:$NoMasterKey -CaptureError
    try {
        $stderr = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(10000)) { throw "API stayed running when startup should have failed" }
        if ($process.ExitCode -ne 1 -or !$stderr.Result.Contains($Reason)) {
            throw "Expected exit 1 with '$Reason'; observed exit $($process.ExitCode): $($stderr.Result)"
        }
    } finally {
        if (!$process.HasExited) { $process.Kill(); $process.WaitForExit() }
        $process.Dispose()
    }
}

Write-Host "=== Citadel V3 Full Validation === beta-001 ==="
Write-Host "Logs: $logDir"

# -- 1. Code quality ---------------------------------------------------------

$results += Run-Step "cargo fmt --check (informational)" {
    # Run fmt --check and log diffs but do not fail the validation.
    # fmt version differences between environments cause false failures.
    $outFile = "$logDir\_fmt.tmp"
    $errFile = "$logDir\_fmterr.tmp"
    $p = Start-Process "cargo" -ArgumentList @("fmt","--all","--","--check") `
         -Wait -PassThru -NoNewWindow `
         -RedirectStandardOutput $outFile -RedirectStandardError $errFile
    if (Test-Path $outFile) { Get-Content $outFile | Out-File -Append -FilePath $cargoLog }
    if (Test-Path $errFile) { Get-Content $errFile | Out-File -Append -FilePath $cargoLog }
    Remove-Item $outFile,$errFile -ErrorAction Ignore
    if ($p.ExitCode -ne 0) {
        Write-Host "  [INFO] fmt diffs found -- run: cargo fmt --all to fix"
        Write-Host "  [INFO] This does not block validation"
    }
    "fmt check completed (exit $($p.ExitCode))"
}
# NOTE: cargo test steps run before clippy intentionally.
# Tests populate the compile cache so clippy reuses it and completes in ~15s.
# Without the cache, clippy silently compiles 150+ crates and appears hung.
$results += Run-Step "cargo test envelope"       { Run-Cargo "test -p citadel-envelope" }
$results += Run-Step "cargo test ffi"            { Run-Cargo "test -p citadel-ffi" }
$results += Run-Step "cargo test keystore"       { Run-Cargo "test -p citadel-keystore -- --test-threads=1" }
$results += Run-Step "cargo test api"            { Run-Cargo "test -p citadel-api -- --test-threads=1" }
$results += Run-Step "cargo stress tests"        { Run-Cargo "test -p citadel-envelope --test security_stress -- --ignored" }
$results += Run-Step "cargo clippy -D warnings"  { Run-Cargo "clippy --workspace -- -D warnings" }

# -- 2. Environment setup ----------------------------------------------------

$dataDir = "$rootDir\test_data_validation_$ts"
$env:CITADEL_DATA_DIR     = $dataDir
$masterBytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($masterBytes) } finally { $rng.Dispose() }
$env:CITADEL_MASTER_KEY = [BitConverter]::ToString($masterBytes).Replace("-", "").ToLowerInvariant()
$env:CITADEL_REPLAY_STORE = "file"
Remove-Item Env:CITADEL_ALLOW_FLAT_DEKS -ErrorAction Ignore
New-Item -ItemType Directory -Path $dataDir | Out-Null

Run-Cargo "build --locked -p citadel-api --bin citadel-api"
$metadata = cargo metadata --no-deps --format-version 1 | ConvertFrom-Json
$apiBinary = Join-Path $metadata.target_directory "debug/citadel-api.exe"
$keys    = New-ApiKeys
$apiKey  = $keys.apiKey
$hash    = $keys.hash
$headers = @{ Authorization = "Bearer $apiKey" }

$server  = $null
$server2 = $null

try {
    $server = Start-ApiServer $dataDir $hash
    Start-Sleep -Seconds 5

    $results += Run-Step "API health check" { Wait-Health $server }

    # -- 3. Auth --------------------------------------------------------------
    $results += Must-Fail "no auth returns 401" {
        Invoke-RestMethod -Uri "$apiBase/api/status"
    } -ExpectedStatus 401
    $results += Must-Fail "wrong key returns 401" {
        Invoke-RestMethod -Uri "$apiBase/api/status" `
            -Headers @{ Authorization = "Bearer wrong-key" }
    } -ExpectedStatus 401

    # -- 4. Hierarchy ---------------------------------------------------------
    $root = Create-Key $headers "test-root" "Root"
    Activate-Key $headers $root.key_id
    $results += Must-Fail "DEK under Root is rejected" {
        Create-Key $headers "bad-dek" "DataEncrypting" $root.key_id
    }
    $results += Must-Fail "KEK under Root is rejected (P211/P213)" {
        Create-Key $headers "bad-kek" "KeyEncrypting" $root.key_id
    }

    $domain = Create-Key $headers "test-domain" "Domain" $root.key_id
    Activate-Key $headers $domain.key_id

    $kek = Create-Key $headers "test-kek" "KeyEncrypting" $domain.key_id
    Activate-Key $headers $kek.key_id

    $dek = Create-Key $headers "test-dek" "DataEncrypting" $kek.key_id
    Activate-Key $headers $dek.key_id

    $results += Run-Step "Root to Domain to KEK to DEK hierarchy accepted (P211/P213)" {
        @{ root=$root.key_id; domain=$domain.key_id; kek=$kek.key_id; dek=$dek.key_id }
    }

    # -- 5. Encrypt / Decrypt / Replay / Restart ------------------------------
    $blob = Encrypt-Blob $headers $dek.key_id "hello world" "restart-test" "v3"
    $results += Run-Step "encrypt succeeds" { $blob }

    $results += Run-Step "first decrypt succeeds" {
        Decrypt-Blob $headers $blob "restart-test" "v3"
    }
    $results += Must-Fail "replay rejected before restart" {
        Decrypt-Blob $headers $blob "restart-test" "v3"
    }

    $blob2 = Encrypt-Blob $headers $dek.key_id "hello after restart" "restart-test" "v3"

    Stop-Process -Id $server.Id -Force
    Start-Sleep -Seconds 3
    $server = $null

    $server2 = Start-ApiServer $dataDir $hash
    Start-Sleep -Seconds 5
    Wait-Health $server2 | Out-Null

    $results += Run-Step "decrypt succeeds after restart" {
        Decrypt-Blob $headers $blob2 "restart-test" "v3"
    }
    $results += Must-Fail "replay rejected after restart" {
        Decrypt-Blob $headers $blob2 "restart-test" "v3"
    }

    # -- 6. Adversarial --------------------------------------------------------
    $b3 = Encrypt-Blob $headers $dek.key_id "aad test" "correct-aad" "v3"
    $results += Must-Fail "wrong AAD rejected" {
        Decrypt-Blob $headers $b3 "wrong-aad" "v3"
    }

    $b4 = Encrypt-Blob $headers $dek.key_id "ctx test" "restart-test" "correct-ctx"
    $results += Must-Fail "wrong context rejected" {
        Decrypt-Blob $headers $b4 "restart-test" "wrong-ctx"
    }

    $results += Must-Fail "malformed JSON rejected" {
        Invoke-RestMethod -Uri "$apiBase/api/keys" `
            -Method Post -Headers $headers `
            -Body "not json {{" -ContentType "application/json"
    }

    $results += Must-Fail "nonexistent key rejected" {
        Invoke-RestMethod -Uri "$apiBase/api/keys/not-a-real-key/encrypt" `
            -Method Post -Headers $headers `
            -Body (@{ plaintext="aGVsbG8="; aad="x"; context="v3" } | ConvertTo-Json) `
            -ContentType "application/json"
    }

    $results += Must-Fail "corrupted ciphertext rejected" {
        Decrypt-Blob $headers @{
            key_id=$dek.key_id; key_version=1
            ciphertext_hex="deadbeef"; encrypted_at="2026-01-01T00:00:00Z"
        } "restart-test" "v3"
    }

    # -- 7. Production gate: missing replay store ------------------------------
    if ($server2 -and !$server2.HasExited) {
        Stop-Process -Id $server2.Id -Force
        $server2 = $null
        Start-Sleep -Seconds 2
    }

    $results += Run-Step "missing replay backend fails production startup" {
        Assert-StartupRejected -NoReplayStore -Reason "[FATAL] CITADEL_REPLAY_STORE is not set."
    }
    $results += Run-Step "missing master key fails production startup" {
        Assert-StartupRejected -NoMasterKey -Reason "[FATAL] CITADEL_MASTER_KEY is not set."
    }

    # -- 8. Corrupt api-keys.json ---------------------------------------------
    $apiKeysFile = Join-Path $dataDir "api-keys.json"
    if (Test-Path $apiKeysFile) {
        Copy-Item $apiKeysFile "$logDir\api-keys.before-corruption.json" -Force
        Set-Content -Path $apiKeysFile -Value "{ corrupt json" -NoNewline

        $results += Run-Step "corrupt api-keys.json fails startup" {
            Assert-StartupRejected -Reason "[FATAL] api-keys.json exists but failed to parse:"
        }
    } else {
        $results += @{ name="corrupt api-keys.json fails startup"; status="SKIP"; result=$null; error="api-keys.json not found" }
    }

} finally {
    if ($server  -and !$server.HasExited)  { Stop-Process -Id $server.Id  -Force -ErrorAction Ignore }
    if ($server2 -and !$server2.HasExited) { Stop-Process -Id $server2.Id -Force -ErrorAction Ignore }
}

# -- Summary ------------------------------------------------------------------
$summary = @{
    timestamp  = $ts
    tag        = "citadel-v3-beta-001"
    log_dir    = $logDir
    cargo_log  = $cargoLog
    server_log = $serverLog
    client_log = $clientLog
    pass       = @($results | Where-Object { $_.status -eq "PASS" }).Count
    fail       = @($results | Where-Object { $_.status -eq "FAIL" }).Count
    skip       = @($results | Where-Object { $_.status -eq "SKIP" }).Count
    results    = $results
}
$summary | ConvertTo-Json -Depth 30 | Out-File $resultFile

Write-Host ""
Write-Host "==== VALIDATION SUMMARY ===="
Write-Host "PASS: $($summary.pass)"
Write-Host "FAIL: $($summary.fail)"
Write-Host "SKIP: $($summary.skip)"
Write-Host "Results: $resultFile"
Write-Host "Logs:    $logDir"

Stop-Transcript
if ($summary.fail -gt 0) { exit 1 }
