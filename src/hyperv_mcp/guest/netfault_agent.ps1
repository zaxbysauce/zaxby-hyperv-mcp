# Managed guest-local network fault agent, version 2.2.0.
# This process accepts only signed-manifest template identities. The host
# transport authenticates the caller; the guest lease watchdog restores
# pass-through after its bounded lease expires. This agent manages the
# WinDivert-backed service named by the approved synthetic fixture template.
param(
    [Parameter(Mandatory=$true)][ValidateSet('attestation','apply_filter','read_filter','clear_filter','pass_through','watchdog')][string]$Method,
    [string]$Payload = '{}'
)
$ErrorActionPreference = 'Stop'
$Version = '2.2.0'
$PENDING_GRACE_S = 120
$StatePath = Join-Path $env:ProgramData 'HyperV-Mcp\network-fault-state.json'
$ManifestPath = Join-Path $env:ProgramData 'HyperV-Mcp\network-fault-manifest.json'
function ConvertTo-Hashtable($Value) {
    if ($null -eq $Value) { return $null }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $result = @{}
        foreach ($property in $Value.PSObject.Properties) {
            $result[$property.Name] = ConvertTo-Hashtable $property.Value
        }
        return ,$result
    }
    if ($Value -is [System.Array]) {
        $result = @()
        foreach ($item in $Value) { $result += ,(ConvertTo-Hashtable $item) }
        return ,$result
    }
    return $Value
}
function ConvertFrom-Json {
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline=$true)]$InputObject, [switch]$AsHashtable)
    process {
        $value = Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $InputObject
        if ($AsHashtable) { ConvertTo-Hashtable $value } else { $value }
    }
}
function Read-State {
    if (Test-Path -LiteralPath $StatePath) { return Get-Content -Raw -LiteralPath $StatePath | ConvertFrom-Json -AsHashtable }
    return @{ template_id=''; generation=0; installed=$false; pass_through=$true; lease_expires=0; ttl_expires=0; service_name='' }
}
function Get-Sha256Hex($Path) {
    # .NET hashing, not Get-FileHash: cmdlet autodiscovery can fail on
    # runners whose inherited PSModulePath does not carry the host module
    # directories (observed on the CI windows-2025 image, "Unit tests (no
    # Hyper-V)"), and the same .NET pattern is what uia_helper.ps1 uses.
    # Encoding matches the repo's canonical cross-language hash form
    # (lowercase hex SHA-256).
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return [BitConverter]::ToString(
            $sha.ComputeHash([System.IO.File]::ReadAllBytes([string]$Path))
        ).Replace('-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}
function Save-State($State) {
    $directory = Split-Path -Parent $StatePath
    New-Item -ItemType Directory -Force -Path $directory | Out-Null
    $temporary = "$StatePath.$PID.tmp"
    $State | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $temporary -Encoding UTF8
    Move-Item -Force -LiteralPath $temporary -Destination $StatePath
}
function Read-Manifest {
    if (-not (Test-Path -LiteralPath $ManifestPath)) { throw 'Signed network-fault manifest is unavailable' }
    $manifest = Get-Content -Raw -LiteralPath $ManifestPath | ConvertFrom-Json -AsHashtable
    $manifestHash = (Get-Sha256Hex $ManifestPath)
    $expected = [Environment]::GetEnvironmentVariable('HYPERV_MCP_NETFAULT_MANIFEST_SHA256')
    if (-not $expected -or $manifestHash -ne $expected.ToLowerInvariant()) { throw 'Network-fault manifest signature hash is not verified' }
    return $manifest
}
function Test-Template($TemplateId, $FixtureId = '') {
    $manifest = Read-Manifest
    if (-not $manifest.ContainsKey([string]$TemplateId)) { throw 'Template is not in the signed manifest' }
    $template = $manifest[[string]$TemplateId]
    if (-not $template.approved -or -not $template.bounded -or -not $template.fixture_id) { throw 'Template is not approved, bounded, and fixture-associated' }
    if ($FixtureId -and [string]$template.fixture_id -ne [string]$FixtureId) { throw 'Fixture identity does not match the signed manifest' }
    return $template
}
function Invoke-Fixture($Template, $Action, $RecordedHash = '') {
    $filterPath = [string]$Template.filter_path
    $fixtureHash = if ($RecordedHash) { [string]$RecordedHash } else { [string]$Template.fixture_sha256 }
    if (-not $filterPath -or -not $fixtureHash -or -not (Test-Path -LiteralPath $filterPath)) { throw 'Signed fixture script is unavailable' }
    $actualHash = (Get-Sha256Hex $filterPath)
    if ($actualHash -ne $fixtureHash.ToLowerInvariant()) { throw 'Signed fixture script hash does not match the manifest' }
    $result = & $filterPath -Action $Action -FixtureId ([string]$Template.fixture_id)
    if (-not $?) { throw 'Signed fixture operation failed' }
    if ($result -is [string]) { $result = $result | ConvertFrom-Json -AsHashtable }
    if ($result -isnot [System.Collections.IDictionary]) { throw 'Signed fixture returned invalid readback' }
    return $result
}
function Set-PassThrough($Template, $RecordedHash = '') {
    $null = Invoke-Fixture $Template 'Clear' $RecordedHash
}
function Remove-Watchdog {
    Unregister-ScheduledTask -TaskName 'HyperV-Mcp-NetworkFault-Watchdog' -Confirm:$false -ErrorAction SilentlyContinue
}
function Get-RecordedFixture {
    if (-not $State.template_id) { throw 'Recorded template identity is unavailable' }
    if ($State.fixture_path -and $State.fixture_sha256 -and $State.fixture_id) {
        return @{
            filter_path=[string]$State.fixture_path
            fixture_sha256=[string]$State.fixture_sha256
            fixture_id=[string]$State.fixture_id
        }
    }
    return Test-Template ([string]$State.template_id) ([string]$State.fixture_id)
}
$InputObject = $Payload | ConvertFrom-Json -AsHashtable
$State = Read-State
switch ($Method) {
    'attestation' {
        $hash = ''
        $verified = $false
        if (Test-Path -LiteralPath $PSCommandPath) {
            $hash = (Get-Sha256Hex $PSCommandPath)
            $expected = [Environment]::GetEnvironmentVariable('HYPERV_MCP_NETFAULT_AGENT_SHA256')
            $verified = [bool]$expected -and $hash -eq $expected.ToLowerInvariant()
        }
        $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        $manifest = Read-Manifest
        $templateId = [string]$InputObject.template_id
        if (-not $manifest.ContainsKey($templateId)) { throw 'Template is not in the signed manifest' }
        @{ verified=$verified; admin=$admin; version=$Version; sha256=$hash; guest_id=[string]$manifest[$templateId].guest_id } | ConvertTo-Json -Compress
    }
    'apply_filter' {
        $template = [string]$InputObject.template_id
        $approved = Test-Template $template ([string]$InputObject.fixture_id)
        $generation = [int]$InputObject.generation
        if ($generation -le [int]$State.generation) { throw 'Stale generation' }
        $ttl = [int]$InputObject.ttl_s
        if ($ttl -le 0 -or $ttl -gt 3600) { throw 'Profile TTL is outside the bounded lease interval' }
        $watchdogAction = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -File `"$PSCommandPath`" -Method watchdog"
        $watchdogTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1) -RepetitionDuration (New-TimeSpan -Days 3650)
        Register-ScheduledTask -TaskName 'HyperV-Mcp-NetworkFault-Watchdog' -Action $watchdogAction -Trigger $watchdogTrigger -RunLevel Highest -User 'SYSTEM' -Force | Out-Null
        $State = @{ template_id=$template; generation=$generation; fixture_id=[string]$approved.fixture_id; fixture_path=[string]$approved.filter_path; fixture_sha256=[string]$approved.fixture_sha256; pending_apply=$true; pending_since=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds(); attestation=$InputObject.attestation; installed=$false; pass_through=$true; lease_expires=[DateTimeOffset]::UtcNow.AddSeconds($ttl).ToUnixTimeSeconds(); ttl_expires=[DateTimeOffset]::UtcNow.AddSeconds($ttl).ToUnixTimeSeconds() }
        Save-State $State
        $installed = Invoke-Fixture $approved 'Apply'
        $actual = Invoke-Fixture $approved 'Read'
        if ($actual.installed -and $actual.generation -ne $generation) { throw 'Fixture installed a different generation' }
        $State.pending_apply=$false; $State.installed=[bool]$actual.installed; $State.pass_through=[bool]$actual.pass_through
        Save-State $State
        @{ installed=[bool]$installed.installed; generation=$generation; pass_through=[bool]$installed.pass_through } | ConvertTo-Json -Compress
    }
    'read_filter' {
        $actual = @{ installed=$false; generation=$null; pass_through=$true }
        if ($State.template_id) {
            $approved = Test-Template ([string]$State.template_id) ([string]$State.fixture_id)
            $ttl = [int]$InputObject.ttl_s
            if ($State.installed -and $ttl -gt 0 -and $ttl -le 3600) {
                $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
                $State.lease_expires = [math]::Min($now + $ttl, [int]$State.ttl_expires)
                Save-State $State
            }
            $actual = Invoke-Fixture $approved 'Read'
        }
        @{ installed=[bool]$actual.installed; generation=$(if ($actual.installed) { [int]$actual.generation } else { $null }); pass_through=[bool]$actual.pass_through } | ConvertTo-Json -Compress
    }
    'clear_filter' {
        if ([string]$InputObject.template_id -ne [string]$State.template_id -or [int]$InputObject.generation -ne [int]$State.generation) { throw 'Stale generation' }
        $recordedFixture = Get-RecordedFixture
        $actual = Invoke-Fixture $recordedFixture 'Read' $State.fixture_sha256
        if ($actual.installed -and [int]$actual.generation -ne [int]$InputObject.generation) { throw 'Fixture generation does not match the requested generation' }
        if ($actual.installed) { $actual = Invoke-Fixture $recordedFixture 'Clear' $State.fixture_sha256 }
        $State.installed=[bool]$actual.installed; $State.pass_through=[bool]$actual.pass_through; Save-State $State
        if (-not $State.installed -and $State.pass_through) { Remove-Watchdog }
        @{ cleared=[bool]$actual.cleared; generation=[int]$State.generation } | ConvertTo-Json -Compress
    }
    'pass_through' {
        if ($State.template_id) { $recordedFixture = Get-RecordedFixture; $null = Set-PassThrough $recordedFixture $State.fixture_sha256 }
        $State.installed=$false; $State.pass_through=$true; Save-State $State
        Remove-Watchdog
        @{ pass_through=$true } | ConvertTo-Json -Compress
    }
    'watchdog' {
        $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        if ($State.template_id) {
            $recordedFixture = Get-RecordedFixture
            $actual = Invoke-Fixture $recordedFixture 'Read' $State.fixture_sha256
            $foreignGeneration = [bool]$actual.installed -and [int]$actual.generation -ne [int]$State.generation
            if ($State.pending_apply) {
                if (-not $foreignGeneration) {
                    $pendingSince = [int]$State.pending_since
                    if (($now - $pendingSince) -gt $PENDING_GRACE_S) {
                        if ($actual.installed) {
                            $null = Set-PassThrough $recordedFixture $State.fixture_sha256
                            $actual = Invoke-Fixture $recordedFixture 'Read' $State.fixture_sha256
                        }
                        $State.pending_apply=$false
                        $State.installed=[bool]$actual.installed
                        $State.pass_through=[bool]$actual.pass_through
                        Save-State $State
                        if (-not $State.installed -and $State.pass_through) { Remove-Watchdog }
                    }
                }
            }
            if (-not $foreignGeneration -and ($now -ge [int]$State.lease_expires -or $now -ge [int]$State.ttl_expires) -and $actual.installed) {
                $null = Set-PassThrough $recordedFixture $State.fixture_sha256
                $actual = Invoke-Fixture $recordedFixture 'Read' $State.fixture_sha256
                $State.installed=[bool]$actual.installed; $State.pass_through=[bool]$actual.pass_through
                Save-State $State
                if (-not $State.installed -and $State.pass_through) { Remove-Watchdog }
            }
        } else {
            Remove-Watchdog
        }
        @{ installed=[bool]$State.installed; pass_through=[bool]$State.pass_through } | ConvertTo-Json -Compress
    }
}
