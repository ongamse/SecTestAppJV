<#
.SYNOPSIS
  Resets the tm-security-demo demo so the next run starts clean.

.DESCRIPTION
  1. Deletes every remote agent-fix/tm-security-demo/* branch (this also closes their PRs).
  2. Force-pushes the demo-baseline branch back to the commit tagged demo-baseline-base.

  main is never touched. Run it from any clone of the repo; the checked-out branch does not matter
  (a checked-out demo-baseline is reset too, only when the working tree is clean).

.PARAMETER Yes
  Skip the confirmation prompt.

.PARAMETER DryRun
  Show what would be deleted/reset without changing anything.

.PARAMETER KeepAgentBranches
  Only reset demo-baseline; leave agent-fix branches alone.

.EXAMPLE
  .\scripts\reset-demo.ps1 -DryRun
  .\scripts\reset-demo.ps1 -Yes
#>
[CmdletBinding()]
param(
    [switch]$Yes,
    [switch]$DryRun,
    [switch]$KeepAgentBranches,
    [string]$Remote = 'origin',
    [string]$DemoBranch = 'demo-baseline',
    [string]$BaseTag = 'demo-baseline-base',
    [string]$AgentPrefix = 'agent-fix/tm-security-demo/'
)

$ErrorActionPreference = 'Stop'

function Invoke-Git {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue' # git writes progress to stderr; rely on the exit code instead
    try {
        $transient = 'unable to access|Connection was reset|Recv failure|timed out|Could not resolve|early EOF|RPC failed'
        for ($attempt = 1; $attempt -le 4; $attempt++) {
            $out = & git @args 2>&1 | ForEach-Object { "$_" }
            if ($LASTEXITCODE -eq 0) { return $out }
            $text = $out -join "`n"
            if ($attempt -lt 4 -and $text -match $transient) {
                Write-Warning "git $($args[0]) hit a network error, retrying ($attempt/3)..."
                Start-Sleep -Seconds (2 * $attempt)
                continue
            }
            throw "git $($args -join ' ') failed:`n$text"
        }
    } finally {
        $ErrorActionPreference = $prev
    }
}

Invoke-Git rev-parse --is-inside-work-tree | Out-Null

Write-Host "Fetching $Remote..."
Invoke-Git fetch --prune --force --tags $Remote | Out-Null

$baseSha = (Invoke-Git rev-parse "refs/tags/$BaseTag^{commit}") | Select-Object -First 1
$demoSha = (Invoke-Git ls-remote $Remote "refs/heads/$DemoBranch" | ForEach-Object { ($_ -split '\s+')[0] }) | Select-Object -First 1

$agentBranches = @()
if (-not $KeepAgentBranches) {
    $agentBranches = @(Invoke-Git ls-remote --heads $Remote "refs/heads/$AgentPrefix*" |
        ForEach-Object { ($_ -split '\s+')[1] -replace '^refs/heads/', '' })
}

Write-Host ""
Write-Host "Reset target : $DemoBranch -> $($baseSha.Substring(0,8)) (tag $BaseTag)"
Write-Host "Current      : $DemoBranch at $(if ($demoSha) { $demoSha.Substring(0,8) } else { '(does not exist)' })"
Write-Host "Agent branches to delete: $($agentBranches.Count)"
$agentBranches | ForEach-Object { Write-Host "  - $_" }
Write-Host ""

if ($DryRun) { Write-Host 'Dry run: no changes made.'; return }

if (-not $Yes) {
    $answer = Read-Host "Proceed? This force-pushes $DemoBranch and deletes the branches above (y/N)"
    if ($answer -notmatch '^(y|yes)$') { Write-Host 'Cancelled.'; return }
}

if ($agentBranches.Count -gt 0) {
    Write-Host 'Deleting agent branches (closes their PRs)...'
    Invoke-Git push $Remote --delete @agentBranches | Out-Null
}

Write-Host "Resetting $DemoBranch..."
Invoke-Git push $Remote "${baseSha}:refs/heads/$DemoBranch" --force | Out-Null

$current = (& git branch --show-current 2>$null)
if ($current -eq $DemoBranch) {
    if (-not (& git status --porcelain)) {
        Invoke-Git reset --hard $baseSha | Out-Null
    } else {
        Write-Warning "Working tree has changes; local $DemoBranch not reset."
    }
}

Invoke-Git fetch --prune $Remote | Out-Null
Write-Host ""
Write-Host "Done. $DemoBranch is at $($baseSha.Substring(0,8)). Next: run tm_secure_delivery with branch '$DemoBranch'."
