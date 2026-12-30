# Cold proof is valid only on a disposable GitHub-hosted runner.
param([Parameter(Mandatory = $true)][string]$BaseImage)
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -cne 'github-hosted') { throw 'Refusing cache operations outside a GitHub-hosted VM' }
if ($env:DOCKER_HOST -or $env:DOCKER_CONTEXT) { throw 'Unexpected Docker environment override' }
# Later workflow steps use the active context without an explicit --context.
$active = @(docker context show)
if ($LASTEXITCODE -ne 0 -or $active.Count -ne 1 -or $active[0] -cne 'default') { throw 'Expected active default Docker context' }
$endpoint = @(docker context inspect default --format '{{.Endpoints.docker.Host}}')
if ($LASTEXITCODE -ne 0 -or $endpoint.Count -ne 1 -or $endpoint[0] -cne 'npipe:////./pipe/docker_engine') { throw 'Expected local Docker named pipe' }
$maxReadinessProbes = 24
$PSNativeCommandUseErrorActionPreference = $false
for ($probe = 1; $probe -le $maxReadinessProbes; $probe++) {
    $savedErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $output = @(docker --context default info --format '{{.OSType}}/{{.Driver}}' 2>&1)
    $probeExit = $LASTEXITCODE
    $ErrorActionPreference = $savedErrorActionPreference
    $engine = $output -join "`n"
    if ($probeExit -eq 0 -and $engine -ceq 'windows/windowsfilter') { break }
    if ($probeExit -eq 0 -or $engine -notmatch 'open //\./pipe/docker_engine: The system cannot find the file specified\.' -or $probe -eq $maxReadinessProbes) {
        throw "Expected Windows local layer store (probe $probe, exit $probeExit): $engine"
    }
    # A missing pipe does not imply a stopped service. Check once after a grace period.
    if ($probe -eq 3) {
        $service = Get-Service -Name docker -ErrorAction Stop
        Write-Host "Docker service: $($service.Status), start type: $($service.StartType)"
        if ($service.Status -eq 'Stopped' -and $service.StartType -in 'Automatic', 'Manual') {
            Start-Service -Name docker -ErrorAction Stop
        }
    }
    Write-Host "Waiting for the local Docker named pipe (probe $probe/$maxReadinessProbes)"
    Start-Sleep -Seconds 5
}
$containerIds = @(docker --context default ps -aq)
if ($LASTEXITCODE -ne 0 -or $containerIds.Count) { throw 'Refusing to clear a Docker graph with existing containers' }
docker --context default builder prune --all --force
if ($LASTEXITCODE -ne 0) { throw 'Build cache cleanup failed' }
docker --context default image prune --all --force
if ($LASTEXITCODE -ne 0) { throw 'Preloaded images cleanup failed' }
$imageIds = @(docker --context default image ls -aq)
if ($LASTEXITCODE -ne 0 -or $imageIds.Count) { throw 'Docker image graph is not empty' }
$diskUsage = @(docker --context default system df)
if ($LASTEXITCODE -ne 0) { throw 'Docker disk usage query failed' }
$buildCacheRows = @($diskUsage | Where-Object { $_ -match '^Build Cache\s+' })
if ($buildCacheRows.Count -ne 1 -or $buildCacheRows[0] -notmatch '^Build Cache\s+0\s+0\s+0B\s+0B\s*$') {
    throw "Cannot prove build cache is empty: $($diskUsage -join ' | ')"
}
Write-Host 'cold_before_pull: containers=0 images=0 build_cache=0'
$savedErrorActionPreference = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
# Docker Hub rate-limits anonymous manifest requests intermittently and
# dockerd surfaces it as 401 "unauthorized: incorrect username or password".
# Guarantee anonymous auth state, then retry the pull with backoff. The
# freshness assertions below are unchanged.
docker logout 2>$null | Out-Null
$allOutput = @()
$pullExit = 1
for ($try = 1; $try -le 4; $try++) {
    $output = @(docker --context default pull $BaseImage 2>&1)
    $pullExit = $LASTEXITCODE
    if ($try -eq 1 -and $output -match 'Already exists|Already present|up to date') {
        $ErrorActionPreference = $savedErrorActionPreference
        throw 'Expected fresh base layers, found cached content'
    }
    $allOutput += $output
    if ($pullExit -eq 0) { break }
    Write-Host "Pinned base pull attempt $try failed (exit $pullExit); backing off before retry"
    Start-Sleep -Seconds (30 * $try)
}
$ErrorActionPreference = $savedErrorActionPreference
$allOutput | ForEach-Object { Write-Host $_ }
if ($pullExit -ne 0) { throw 'Pinned base pull did not complete' }
# Freshness: the store was proven empty before the pull (containers=0,
# images=0, build_cache=0 above), so a successful pull must have downloaded
# at least one layer fresh. "Already exists" on a RETRY is expected — an
# earlier attempt already stored those layers — so only a first-try cached
# result falsifies the cold proof; judging the final attempt alone would make
# a valid retry fail the cold-proof check with a false RED.
if (@($allOutput -match '^\w+: Pull complete\s*$').Count -lt 1) { throw 'Expected at least one freshly downloaded base layer' }
