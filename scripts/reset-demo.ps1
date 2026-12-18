<#
.SYNOPSIS
  Resets the tm-security-demo demo so the next run starts clean.

.DESCRIPTION
  Default (fresh branch) mode:
    1. Deletes every remote agent-fix/tm-security-demo/* branch (this also closes their PRs).
    2. Deletes earlier timestamped demo branches (demo-yyyyMMdd-HHmm).
    3. Creates a new branch demo-<yyyyMMdd-HHmm> at the commit tagged demo-baseline-base.
    Scan results and agent state are tracked per branch, so a new branch name starts with no history.
    Run tm_secure_delivery on the branch the script prints.

  -InPlace mode:
    Same as above, but force-pushes the existing demo-baseline branch back to the tag instead.

  main is never touched. Run it from any clone of the repo; the checked-out branch does not matter.

.PARAMETER Yes
  Skip the confirmation prompt.

.PARAMETER DryRun
  Show what would be created/deleted without changing anything.

.PARAMETER InPlace
  Reset demo-baseline in place instead of creating a new branch.

.PARAMETER KeepOldDemos
  Do not delete earlier timestamped demo branches.

.PARAMETER KeepAgentBranches
  Leave agent-fix branches alone.

.EXAMPLE
  .\scripts\reset-demo.ps1 -DryRun
  .\scripts\reset-demo.ps1 -Yes
  .\scripts\reset-demo.ps1 -InPlace -Yes
#>
[CmdletBinding()]
param(
    [switch]$Yes,
    [switch]$DryRun,
    [switch]$InPlace = $true,
    [switch]$KeepOldDemos,
    [switch]$KeepAgentBranches,
    [string]$Remote = 'origin',
    [string]$DemoBranch = 'demo-baseline',
    [string]$BaseTag = 'demo-baseline-base',
    [string]$AgentPrefix = 'agent-fix/'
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

$targetBranch = if ($InPlace) { $DemoBranch } else { "demo-$(Get-Date -Format 'yyyyMMdd-HHmm')" }
if ($targetBranch -in @('main', 'master')) { throw "Refusing to reset $targetBranch." }
$targetSha = (Invoke-Git ls-remote $Remote "refs/heads/$targetBranch" | ForEach-Object { ($_ -split '\s+')[0] }) | Select-Object -First 1
if (-not $InPlace -and $targetSha) { throw "Branch $targetBranch already exists; wait a minute or use -InPlace." }

$agentBranches = @()
if (-not $KeepAgentBranches) {
    $agentBranches = @(Invoke-Git ls-remote --heads $Remote "refs/heads/$AgentPrefix*" |
        ForEach-Object { ($_ -split '\s+')[1] -replace '^refs/heads/', '' })
}

$oldDemoBranches = @()
if (-not $InPlace -and -not $KeepOldDemos) {
    $oldDemoBranches = @(Invoke-Git ls-remote --heads $Remote 'refs/heads/demo-*' |
        ForEach-Object { ($_ -split '\s+')[1] -replace '^refs/heads/', '' } |
        Where-Object { $_ -match '^demo-\d{8}-\d{4}$' -and $_ -ne $targetBranch })
}

Write-Host ""
Write-Host "Mode         : $(if ($InPlace) { 'in place' } else { 'fresh branch' })"
Write-Host "Target       : $targetBranch -> $($baseSha.Substring(0,8)) (tag $BaseTag)"
if ($InPlace) { Write-Host "Current      : $DemoBranch at $(if ($targetSha) { $targetSha.Substring(0,8) } else { '(does not exist)' })" }
Write-Host "Agent branches to delete: $($agentBranches.Count)"
$agentBranches | ForEach-Object { Write-Host "  - $_" }
Write-Host "Old demo branches to delete: $($oldDemoBranches.Count)"
$oldDemoBranches | ForEach-Object { Write-Host "  - $_" }
Write-Host ""

if ($DryRun) { Write-Host 'Dry run: no changes made.'; return }

if (-not $Yes) {
    $answer = Read-Host "Proceed? This $(if ($InPlace) { "force-pushes $targetBranch" } else { "creates $targetBranch" }) and deletes the branches above (y/N)"
    if ($answer -notmatch '^(y|yes)$') { Write-Host 'Cancelled.'; return }
}

$toDelete = @($agentBranches) + @($oldDemoBranches)
if ($toDelete.Count -gt 0) {
    Write-Host 'Deleting branches (closes their PRs)...'
    Invoke-Git push $Remote --delete @toDelete | Out-Null
}

Write-Host "Creating $targetBranch..."
Invoke-Git push $Remote "${baseSha}:refs/heads/$targetBranch" --force | Out-Null

$current = (& git branch --show-current 2>$null)
if ($InPlace -and $current -eq $targetBranch) {
    if (-not (& git status --porcelain)) {
        Invoke-Git reset --hard $baseSha | Out-Null
    } else {
        Write-Warning "Working tree has changes; local $targetBranch not reset."
    }
}

Invoke-Git fetch --prune $Remote | Out-Null
Write-Host ""
Write-Host "Done. $targetBranch is at $($baseSha.Substring(0,8))."
Write-Host "Next: run tm_secure_delivery with branch '$targetBranch'."
