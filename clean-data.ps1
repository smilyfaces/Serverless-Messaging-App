# Deletes the app's data folder in %AppData% (keys, friends, messages).
param(
    [string]$AppName = "ServerlessMessaging",
    [switch]$Force
)

$dir = Join-Path $env:APPDATA $AppName

if (-not (Test-Path $dir)) {
    Write-Host "Nothing to clean: $dir does not exist."
    exit 0
}

if (-not $Force) {
    $answer = Read-Host "Delete $dir and everything in it? (y/n)"
    if ($answer -ne "y") {
        Write-Host "Cancelled."
        exit 0
    }
}

Remove-Item -Recurse -Force $dir
Write-Host "Deleted $dir"