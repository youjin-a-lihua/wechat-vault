param(
    [Parameter(Mandatory=$true)][string]$NasHost,
    [int]$Port = 8790,
    [string]$DbDir = "",
    [string]$Password = "",
    [switch]$IncludeMedia,
    [switch]$KeysOnly,
    [switch]$Https
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$PyExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $PyExe)) {
    $PyExe = "python"
    $SrcPath = Join-Path $RepoRoot "src"
    if ($env:PYTHONPATH) {
        $env:PYTHONPATH = "$SrcPath;$env:PYTHONPATH"
    } else {
        $env:PYTHONPATH = $SrcPath
    }
}

$CmdArgs = @("-m", "wechat_vault.cli", "keymate", "auto", "--nas", $NasHost, "--port", "$Port")
if ($DbDir) { $CmdArgs += @("--db-dir", $DbDir) }
if ($IncludeMedia) { $CmdArgs += "--include-media" }
if ($KeysOnly) { $CmdArgs += "--no-push-data" }
if ($Https) { $CmdArgs += "--https" }

$HadOldPw = Test-Path Env:\WV_PASSWORD
$OldPw = $env:WV_PASSWORD
try {
    if ($Password) { $env:WV_PASSWORD = $Password }
    Write-Host "[WeChat Vault Keymate] Extracting verified keys from running WeChat..." -ForegroundColor Cyan
    & $PyExe @CmdArgs
    exit $LASTEXITCODE
} finally {
    if ($HadOldPw) {
        $env:WV_PASSWORD = $OldPw
    } else {
        Remove-Item Env:\WV_PASSWORD -ErrorAction SilentlyContinue
    }
}
