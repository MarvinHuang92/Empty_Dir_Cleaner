[CmdletBinding()]
param(
    [switch]$Demo,
    [switch]$NoBrowser,
    [switch]$NoElevate,
    [switch]$CheckOnly,
    [int]$Port = 0
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $RepoRoot

function Fail {
    param([string]$Message)
    Write-Host ""
    Write-Host "[错误] $Message" -ForegroundColor Red
    if (-not $CheckOnly) {
        Read-Host "按回车键退出" | Out-Null
    }
    exit 1
}

function Test-PythonExe {
    param([string]$Candidate)
    if ([string]::IsNullOrWhiteSpace($Candidate)) { return $null }
    $Candidate = $Candidate.Trim().Trim('"')
    $Resolved = $null
    try {
        if (Test-Path -LiteralPath $Candidate -PathType Leaf) {
            $Resolved = (Resolve-Path -LiteralPath $Candidate).Path
        } else {
            $Cmd = Get-Command $Candidate -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -eq $Cmd) { return $null }
            if ($Cmd.Source) { $Resolved = $Cmd.Source } elseif ($Cmd.Path) { $Resolved = $Cmd.Path } else { return $null }
        }
    } catch {
        return $null
    }
    if (-not $Resolved -or -not (Test-Path -LiteralPath $Resolved -PathType Leaf)) { return $null }
    try {
        & $Resolved -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { return $Resolved }
    } catch {
        return $null
    }
    return $null
}

function Get-PythonVersion {
    param([string]$PythonExe)
    try {
        $v = & $PythonExe -c "import sys; print('.'.join(map(str, sys.version_info[:3])))" 2>$null
        return ($v | Select-Object -First 1).ToString().Trim()
    } catch {
        return "未知版本"
    }
}

function Get-PythonCandidates {
    $found = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    function Add-Candidate([string]$p) {
        if ([string]::IsNullOrWhiteSpace($p)) { return }
        $key = $p.Trim().Trim('"').ToLowerInvariant()
        if (-not $script:foundSeen.ContainsKey($key)) {
            $script:foundSeen[$key] = $true
            $script:foundCandidates.Add($p.Trim().Trim('"'))
        }
    }
    $script:foundCandidates = $found
    $script:foundSeen = $seen

    # Current PATH entries first.
    try {
        Get-Command python,python3 -All -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.Source) { Add-Candidate $_.Source } elseif ($_.Path) { Add-Candidate $_.Path }
        }
    } catch {}

    # The standard Windows py launcher knows about installed CPython versions.
    $pyLauncher = Get-Command py.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($pyLauncher) {
        foreach ($ver in @('3.13', '3.12', '3.11', '3.10')) {
            try {
                $p = & $pyLauncher.Source "-$ver" -c "import sys; print(sys.executable)" 2>$null | Select-Object -First 1
                if ($LASTEXITCODE -eq 0 -and $p) { Add-Candidate $p.ToString().Trim() }
            } catch {}
        }
    }
    return $found
}

function Get-ValidPython {
    param([string]$Preferred)
    $resolved = Test-PythonExe $Preferred
    if ($resolved) { return $resolved }
    foreach ($candidate in (Get-PythonCandidates)) {
        $resolved = Test-PythonExe $candidate
        if ($resolved) { return $resolved }
    }
    return $null
}

function Get-ConfiguredPython {
    $configFile = Join-Path $RepoRoot 'cfg\python_dir.txt'
    if (-not (Test-Path -LiteralPath $configFile -PathType Leaf)) { return $null }
    try {
        $line = Get-Content -LiteralPath $configFile -TotalCount 1 -ErrorAction SilentlyContinue
        if ($null -eq $line) { return $null }
        return $line.ToString().Trim()
    } catch {
        return $null
    }
}

if (-not ($Demo -or $NoElevate)) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        if ($CheckOnly) {
            # CheckOnly is a diagnostic path; it never needs admin.
        } else {
            Write-Host "正在请求管理员权限（UAC）……"
            $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"'))
            if ($NoBrowser) { $argList += '-NoBrowser' }
            if ($PSBoundParameters.ContainsKey('Port')) { $argList += @('-Port', [string]$Port) }
            try {
                Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $argList -ErrorAction Stop
                exit 0
            } catch {
                Fail "未获得管理员权限。扫描与删除需要管理员权限；也可以右键 start.bat 选择“以管理员身份运行”。"
            }
        }
    }
}

$pythonConfigFile = Join-Path $RepoRoot 'cfg\python_dir.txt'
$Configured = Get-ConfiguredPython
$Python = $null
if ($Configured) {
    $Python = Test-PythonExe $Configured
    if (-not $Python) {
        Write-Host "cfg\python_dir.txt 中记录的 Python 不可用，将重新选择。"
    }
}

if (-not $Python) {
    $Detected = Get-ValidPython ""
    Write-Host ""
    Write-Host "首次运行：需要配置本机的 Python 3.10+ 路径。"
    if ($Detected) {
        $ver = Get-PythonVersion $Detected
        Write-Host "检测到：$Detected（Python $ver）"
        $answer = Read-Host "直接回车使用这个 Python，或输入另一个 python.exe 的完整路径"
        if ([string]::IsNullOrWhiteSpace($answer)) { $answer = $Detected }
    } else {
        Write-Host "没有自动检测到可用的 Python 3.10+。"
        $answer = Read-Host "请输入 python.exe 的完整路径"
    }
    $Python = Test-PythonExe $answer
    if (-not $Python) {
        Fail "Python 路径不可用或版本低于 3.10。请安装 Python 3.10+，然后重新运行。"
    }
    try {
        New-Item -ItemType Directory -Path (Split-Path -Parent $pythonConfigFile) -Force | Out-Null
        [IO.File]::WriteAllText($pythonConfigFile, $Python + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
    } catch {
        Fail "无法写入 cfg\python_dir.txt：$($_.Exception.Message)"
    }
    Write-Host "已记住本机 Python 路径：$Python"
    Write-Host "以后不会再次询问；如需更换，删除 cfg\python_dir.txt 后重新运行。"
}

if ($CheckOnly) {
    Write-Host "Python: $Python"
    Write-Host "Version: $(Get-PythonVersion $Python)"
    exit 0
}

$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
$guiScript = Join-Path $RepoRoot 'scripts\empty_dirs_gui.py'
$guiArgs = @()
if ($Demo) { $guiArgs += '--demo' }
if ($NoBrowser) { $guiArgs += '--no-browser' }
if ($PSBoundParameters.ContainsKey('Port')) { $guiArgs += @('--port', [string]$Port) }

& $Python -X utf8 $guiScript @guiArgs
$exitCode = $LASTEXITCODE
if ($exitCode -ne 0) {
    Write-Host ""
    Write-Host "[提示] 界面进程已退出（代码 $exitCode）。如遇问题请查看 logs\emptydirs.log。"
    if (-not $CheckOnly) {
        Read-Host "按回车键退出" | Out-Null
    }
}
exit $exitCode
