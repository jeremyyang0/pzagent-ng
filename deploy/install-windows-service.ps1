<#
.SYNOPSIS
    在 Windows（兼容 Windows 7 SP1 x64 / Win10 / Win11）上将 pzagent.exe 注册为交互式用户登录自启守护任务。
    说明：UI 自动化测试机需运行在交互桌面会话中，因此采用交互式登录触发 + 退出自动拉起策略，
    同时兼容 `POST /api/v1/agent/self-update` 单二进制原子自升级后的自动重启。
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$PlatformUrl,
    [string]$InstallDir = "C:\PzAgent",
    [string]$BinaryPath = ".\target\release\pzagent.exe",
    [int]$ApiPort = 19700,
    [string]$TaskName = "PzAgentNG"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $BinaryPath)) {
    throw "未找到 pzagent.exe: $BinaryPath"
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path "$InstallDir\workspace" | Out-Null
New-Item -ItemType Directory -Force -Path "$InstallDir\data" | Out-Null
Copy-Item -Path $BinaryPath -Destination "$InstallDir\pzagent.exe" -Force

$launcher = @"
@echo off
setlocal
set PZAGENT_PLATFORM_URL=$PlatformUrl
set PZAGENT_API_PORT=$ApiPort
set PZAGENT_WORKSPACE_DIR=$InstallDir\workspace
set PZAGENT_DATA_DIR=$InstallDir\data
:loop
"$InstallDir\pzagent.exe" run
timeout /t 3 /nobreak >nul
goto loop
"@
$launcherPath = Join-Path $InstallDir "run-pzagent.cmd"
Set-Content -Path $launcherPath -Value $launcher -Encoding ASCII

# 使用 schtasks 兼容 Windows 7 / 10 / 11
schtasks /Create /TN $TaskName /TR "`"$launcherPath`"" /SC ONLOGON /RL HIGHEST /F
Write-Host "已安装并注册交互式守护任务 '$TaskName' -> $launcherPath"
Write-Host "如需立即启动可执行: schtasks /Run /TN $TaskName"
