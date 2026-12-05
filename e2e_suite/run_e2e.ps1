param(
    [ValidateSet('all', '1', '2', '3', '4')]
    [string]$Tier = 'all',
    [string]$ExePath = '',
    [switch]$SkipLive,
    [switch]$SuiteCheckOnly,
    [switch]$KeepLogsOnFail
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$SuiteDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$CommonPy = Join-Path $SuiteDir 'e2e_common.py'

if (-not (Test-Path -LiteralPath $CommonPy)) {
    Write-Error "Missing e2e_common.py at $CommonPy"
    exit 2
}

function Resolve-NativeWindowsPython {
    $candidates = @()
    $pyCmd = Get-Command 'py.exe' -ErrorAction SilentlyContinue
    if ($null -eq $pyCmd) {
        $pyCmd = Get-Command 'py' -ErrorAction SilentlyContinue
    }
    if ($null -ne $pyCmd) {
        $candidates += ,@($pyCmd.Source, @('-3'))
    }

    $pythonCmd = Get-Command 'python.exe' -ErrorAction SilentlyContinue
    if ($null -eq $pythonCmd) {
        $pythonCmd = Get-Command 'python' -ErrorAction SilentlyContinue
    }
    if ($null -ne $pythonCmd) {
        if ($pythonCmd.Source -notmatch 'msys64') {
            $candidates += ,@($pythonCmd.Source, @())
        }
    }

    foreach ($cand in $candidates) {
        $bin = $cand[0]
        $prefixArgs = $cand[1]
        $probeArgs = @()
        $probeArgs += $prefixArgs
        $probeArgs += @('-X', 'utf8', '-c', 'import sys; print(sys.executable) if sys.version_info >= (3, 10) else sys.exit(1)')
        try {
            $out = & $bin @probeArgs 2>&1
            if ($LASTEXITCODE -eq 0) {
                $exeLine = ($out | Select-Object -Last 1).ToString().Trim()
                if ($exeLine -and ($exeLine -notmatch 'msys64')) {
                    return @{
                        Bin = $bin
                        PrefixArgs = $prefixArgs
                        ResolvedExe = $exeLine
                    }
                }
            }
        } catch {
            continue
        }
    }
    throw "No native Windows CPython >= 3.10 found via 'py -3' or 'python'."
}

function Get-EnginePidSet {
    $set = New-Object 'System.Collections.Generic.HashSet[int]'
    $procs = Get-Process -Name 'btc_stratum_engine_rs' -ErrorAction SilentlyContinue
    if ($null -ne $procs) {
        foreach ($p in $procs) {
            [void]$set.Add([int]$p.Id)
        }
    }
    return $set
}

$env:PYTHONUTF8 = '1'
$env:PYTHONDONTWRITEBYTECODE = '1'

$pyInfo = Resolve-NativeWindowsPython
Write-Host "[E2E Runner] PowerShell: $($PSVersionTable.PSVersion) | Python: $($pyInfo.ResolvedExe)"

if ($SuiteCheckOnly) {
    $parseErrors = $null
    $tokens = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($MyInvocation.MyCommand.Path, [ref]$tokens, [ref]$parseErrors)
    if ($null -ne $parseErrors -and $parseErrors.Count -gt 0) {
        foreach ($err in $parseErrors) {
            Write-Host "[PS5.1 PARSE ERROR] $($err.Message) at line $($err.Extent.StartLineNumber)"
        }
        exit 1
    }
    Write-Host "[E2E Runner] PowerShell 5.1 AST syntax check passed."
}

$prePids = Get-EnginePidSet
$preTempDirs = @{}
$tempItems = Get-ChildItem -Path $env:TEMP -Filter 'btc_e2e_*' -Directory -ErrorAction SilentlyContinue
if ($null -ne $tempItems) {
    foreach ($d in $tempItems) {
        $preTempDirs[$d.FullName] = $true
    }
}

$pyArgs = @()
$pyArgs += $pyInfo.PrefixArgs
$pyArgs += @('-X', 'utf8', '-u', $CommonPy)

if ($SuiteCheckOnly) {
    $pyArgs += '--suite-check-only'
} else {
    $pyArgs += @('--tier', $Tier)
    if ($ExePath -and $ExePath.Trim().Length -gt 0) {
        $pyArgs += @('--exe', $ExePath.Trim())
    }
    if ($SkipLive) {
        $pyArgs += '--skip-live'
    }
    if ($KeepLogsOnFail) {
        $pyArgs += '--keep-logs-on-fail'
    }
}

$exitCode = 1
try {
    & $pyInfo.Bin @pyArgs
    $exitCode = $LASTEXITCODE
} finally {
    # Terminate any newly spawned btc_stratum_engine_rs processes left behind
    $postProcs = Get-Process -Name 'btc_stratum_engine_rs' -ErrorAction SilentlyContinue
    if ($null -ne $postProcs) {
        foreach ($p in $postProcs) {
            if (-not $prePids.Contains([int]$p.Id)) {
                Write-Host "[E2E Cleanup] Terminating orphan btc_stratum_engine_rs PID $($p.Id)"
                try {
                    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
                } catch {
                    # ignore if already exited
                }
            }
        }
    }

    # Remove any newly created temp directories unless -KeepLogsOnFail on failure
    $shouldKeep = ($KeepLogsOnFail -and ($exitCode -ne 0))
    if (-not $shouldKeep) {
        $leftovers = Get-ChildItem -Path $env:TEMP -Filter 'btc_e2e_*' -Directory -ErrorAction SilentlyContinue
        if ($null -ne $leftovers) {
            foreach ($dir in $leftovers) {
                if (-not $preTempDirs.ContainsKey($dir.FullName)) {
                    try {
                        Remove-Item -LiteralPath $dir.FullName -Recurse -Force -ErrorAction SilentlyContinue
                    } catch {
                        # best effort
                    }
                }
            }
        }
    }
}

exit $exitCode
