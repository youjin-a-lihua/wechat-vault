param(
    [Parameter(Mandatory=$true)][string]$NasHost,
    [int]$Port = 8790,
    [string]$DbDir = "",
    [string]$Password = "",
    [switch]$IncludeMedia,
    [switch]$KeysOnly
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
if ($Password) { $env:WV_PASSWORD = $Password }
if ($IncludeMedia) { $CmdArgs += "--include-media" }
if ($KeysOnly) { $CmdArgs += "--no-push-data" }

Write-Host "[WeChat Vault Keymate] Extracting verified keys from running WeChat..." -ForegroundColor Cyan
& $PyExe @CmdArgs
exit $LASTEXITCODE
