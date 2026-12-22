# Run in a fresh process: pwsh -NoProfile -File ./Test-ColdDocker.ps1
# No Docker, service manager, sleeps or Pester required.
$ErrorActionPreference = 'Stop'
$env:PATH = ''
$base = 'fixture@sha256:' + ('a' * 64)
function Start-Sleep($Seconds) { $state.delays += $Seconds }
function Get-Service($Name) {
    $state.lookups += "$Name@$($state.probes)"
    [pscustomobject]@{ Status = $status; StartType = $kind }
}
function Start-Service($Name) {
    $state.starts += "$Name@$($state.probes)"
    if ($case -eq 'startfail') { throw 'start failed' }
}
function docker {
    $global:LASTEXITCODE = 0
    $cmd = $args -join ' '
    switch -Exact ($cmd) {
        'context show' {
            $state.context += 'show'
            if ($case -eq 'showfail') { $global:LASTEXITCODE = 7 }
            if ($case -eq 'remote') { 'other' } elseif ($case -ne 'empty') { 'default' }
        }
        'context inspect default --format {{.Endpoints.docker.Host}}' {
            $state.context += 'inspect'
            if ($case -eq 'inspectfail') { $global:LASTEXITCODE = 8 }
            if ($case -eq 'endpoint') { 'tcp://other' } else { 'npipe:////./pipe/docker_engine' }
        }
        '--context default info --format {{.OSType}}/{{.Driver}}' {
            $state.probes++
            if ($case -eq 'linux') { return 'linux/overlay2' }
            if ($case -eq 'denied') { $global:LASTEXITCODE = 9; return 'Access is denied.' }
            if ($state.probes -le $misses -or ($case -eq 'manual' -and !$state.starts)) {
                $global:LASTEXITCODE = 1
                '/'
                'is running: open //./pipe/docker_engine: The system cannot find the file specified.'
            } else { 'windows/windowsfilter' }
        }
        default {
            $state.ops += $cmd
            switch -Exact ($cmd) {
                '--context default ps -aq' { if ($case -eq 'occupied') { 'container' } }
                '--context default builder prune --all --force' { if ($case -eq 'prune') { $global:LASTEXITCODE = 2 } }
                '--context default image prune --all --force' {}
                '--context default image ls -aq' {}
                '--context default system df' { if ($case -eq 'dirty') { 'Build Cache 1' } else { 'Build Cache  0  0  0B  0B' } }
                'logout' {}
                "--context default pull $base" { if ($case -eq 'cachedRetry' -and $state.ops.Count -eq 7) { $global:LASTEXITCODE = 1; 'foo: Already exists' }; if ($case -eq 'cached') { 'foo: Already exists' }; 'abc: Pull complete' }
                default { throw "Unexpected Docker command: $cmd" }
            }
        }
    }
}
function Check($case, $misses, $probes, $start = $false, $status = 'Stopped', $kind = 'Manual', $errorText = '') {
    $env:RUNNER_ENVIRONMENT = 'github-hosted'
    $env:DOCKER_HOST = $env:DOCKER_CONTEXT = $null
    if ($case -eq 'self') { $env:RUNNER_ENVIRONMENT = 'self-hosted' }
    if ($case -eq 'host') { $env:DOCKER_HOST = 'other' }
    if ($case -eq 'context') { $env:DOCKER_CONTEXT = 'other' }
    $state = @{ context = @(); probes = 0; starts = @(); lookups = @(); delays = @(); ops = @() }
    $failure = ''
    try { & "$PSScriptRoot/Initialize-ColdDocker.ps1" -BaseImage $base 6>$null }
    catch { $failure = $_.Exception.Message }
    $expectedStart = if ($start) { 'docker@3' } else { '' }
    $expectedLookup = if ($misses -ge 3) { 'docker@3' } else { '' }
    $ops = @('--context default ps -aq', '--context default builder prune --all --force',
        '--context default image prune --all --force', '--context default image ls -aq',
        '--context default system df', 'logout', "--context default pull $base")
    $expectedContext = 'show,inspect'
    if ($case -in 'self','host','context') { $expectedContext = '' }
    if ($case -in 'remote','empty','showfail') { $expectedContext = 'show' }
    switch ($case) {
        'occupied' { $ops = $ops[0..0] }
        'prune' { $ops = $ops[0..1] }
        'dirty' { $ops = $ops[0..4] }
        'cached' {}
        'cachedRetry' {}
        default { if ($errorText) { $ops = @() } }
    }
    if (($state.context -join ',') -cne $expectedContext -or $state.probes -ne $probes -or ($state.starts -join ',') -cne $expectedStart -or
        ($state.lookups -join ',') -cne $expectedLookup -or ($state.ops -join ',') -cne ($ops -join ',') -or
        ($state.delays -join ',') -ne ((@(5) * [Math]::Max(0, ($probes - 1))) -join ',') -or
        (!$errorText -and $failure) -or ($errorText -and !$failure.Contains($errorText))) {
        throw "$case context=$($state.context) probes=$($state.probes) starts=$($state.starts) ops=$($state.ops) error=$failure"
    }
    "PASS $case probes=$probes starts=$($state.starts.Count) ops=$($state.ops.Count)"
}
Check manual 3 4 $true
Check ready 0 1
Check delayed 2 3
Check automatic 4 5 $true Stopped Automatic
Check starting 4 5 $false StartPending
Check disabled 24 24 $false Stopped Disabled 'probe 24, exit 1'
Check running 24 24 $false Running Automatic 'probe 24, exit 1'
Check exhausted 24 24 $true Stopped Manual 'probe 24, exit 1'
Check startfail 3 3 $true Stopped Manual 'start failed'
Check denied 0 1 -errorText 'probe 1, exit 9'
Check linux 0 1 -errorText 'linux/overlay2'
Check self 0 0 -errorText 'outside a GitHub-hosted VM'
Check host 0 0 -errorText 'environment override'
Check context 0 0 -errorText 'environment override'
Check remote 0 0 -errorText 'active default Docker context'
Check empty 0 0 -errorText 'active default Docker context'
Check showfail 0 0 -errorText 'active default Docker context'
Check endpoint 0 0 -errorText 'local Docker named pipe'
Check inspectfail 0 0 -errorText 'local Docker named pipe'
Check occupied 0 1 -errorText 'existing containers'
Check prune 0 1 -errorText 'Build cache cleanup failed'
Check dirty 0 1 -errorText 'Cannot prove build cache is empty'
Check cached 0 1 -errorText 'found cached content'
Check cachedRetry 0 1 -errorText 'found cached content'
