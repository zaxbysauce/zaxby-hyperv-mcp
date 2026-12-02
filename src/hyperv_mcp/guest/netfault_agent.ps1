# Managed guest-local network fault agent, version 2.2.0.
# This process accepts only signed-manifest template identities. The host
# transport authenticates the caller; the guest lease watchdog restores
# pass-through after its bounded lease expires.
param(
    [Parameter(Mandatory=$true)][ValidateSet('attestation','apply_filter','read_filter','clear_filter','pass_through','watchdog')][string]$Method,
    [string]$Payload = '{}'
)
$ErrorActionPreference = 'Stop'
$Version = '2.2.0'
$StatePath = Join-Path $env:ProgramData 'HyperV-Mcp\network-fault-state.json'
$ManifestPath = Join-Path $env:ProgramData 'HyperV-Mcp\network-fault-manifest.json'
function Read-State {
    if (Test-Path -LiteralPath $StatePath) { return Get-Content -Raw -LiteralPath $StatePath | ConvertFrom-Json -AsHashtable }
    return @{ template_id=''; generation=0; installed=$false; pass_through=$true; lease_expires=0 }
}
function Save-State($State) {
    $directory = Split-Path -Parent $StatePath
    New-Item -ItemType Directory -Force -Path $directory | Out-Null
    $temporary = "$StatePath.$PID.tmp"
    $State | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $temporary -Encoding UTF8
    Move-Item -Force -LiteralPath $temporary -Destination $StatePath
}
$InputObject = $Payload | ConvertFrom-Json -AsHashtable
$State = Read-State
switch ($Method) {
    'attestation' {
        $hash = ''
        $verified = $false
        if (Test-Path -LiteralPath $PSCommandPath) {
            $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $PSCommandPath).Hash.ToLowerInvariant()
            $expected = [Environment]::GetEnvironmentVariable('HYPERV_MCP_NETFAULT_AGENT_SHA256')
            $verified = [bool]$expected -and $hash -eq $expected.ToLowerInvariant()
        }
        $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        @{ verified=$verified; admin=$admin; version=$Version; sha256=$hash; path=$PSCommandPath } | ConvertTo-Json -Compress
    }
    'apply_filter' {
        $manifest = Get-Content -Raw -LiteralPath $ManifestPath | ConvertFrom-Json -AsHashtable
        $template = [string]$InputObject.template_id
        if (-not $manifest.ContainsKey($template) -or -not $manifest[$template].approved -or -not $manifest[$template].bounded -or -not $manifest[$template].fixture_id) { throw 'Template is not in the approved bounded manifest' }
        $generation = [int]$InputObject.generation
        if ($generation -le [int]$State.generation) { throw 'Stale generation' }
        $State = @{ template_id=$template; generation=$generation; installed=$true; pass_through=$false; lease_expires=[DateTimeOffset]::UtcNow.AddSeconds([int]$InputObject.ttl_s).ToUnixTimeSeconds() }
        Save-State $State
        @{ installed=$true; generation=$generation; pass_through=$false } | ConvertTo-Json -Compress
    }
    'read_filter' { @{ installed=[bool]$State.installed; generation=$(if ($State.installed) { [int]$State.generation } else { $null }); pass_through=[bool]$State.pass_through } | ConvertTo-Json -Compress }
    'clear_filter' {
        if ([string]$InputObject.template_id -ne [string]$State.template_id -or [int]$InputObject.generation -ne [int]$State.generation) { throw 'Stale generation' }
        $State.installed=$false; $State.pass_through=$true; Save-State $State
        @{ cleared=$true } | ConvertTo-Json -Compress
    }
    'pass_through' { $State.installed=$false; $State.pass_through=$true; Save-State $State; @{ pass_through=$true } | ConvertTo-Json -Compress }
    'watchdog' {
        if ($State.installed -and [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -ge [int]$State.lease_expires) { $State.installed=$false; $State.pass_through=$true; Save-State $State }
        @{ installed=[bool]$State.installed; pass_through=[bool]$State.pass_through } | ConvertTo-Json -Compress
    }
}
