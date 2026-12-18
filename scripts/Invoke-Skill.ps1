<#
.SYNOPSIS
PowerShell runner for standalone skill repository sec-container-kubernetes-hardening.
#>
[CmdletBinding()]
param(
    [ValidateSet('Info', 'Checklist', 'Template', 'Validate', 'InstallLocal')]
    [string]$Mode = 'Info',
    [string]$Path = '',
    [string]$TargetDir = '.agents/skills/sec-container-kubernetes-hardening'
)

$ErrorActionPreference = 'Stop'
$SkillId = '161'
$SkillSlug = 'sec-container-kubernetes-hardening'
$RepoUrl = 'https://github.com/vbc-official/sec-container-kubernetes-hardening.git'

$RequiredInputs = @(
    @{ Field = 'Dockerfile & Build Context'; Detail = 'Current Dockerfile(s), entrypoint scripts, and runtime dependencies.' },
    @{ Field = 'Kubernetes Manifests / Helm'; Detail = 'Pod specs, ServiceAccounts, RBAC roles, and NetworkPolicies.' },
    @{ Field = 'Runtime Needs'; Detail = 'Required writable paths (e.g., /tmp), listening ports (>= 1024), and external network egress.' },
    @{ Field = 'Cluster Version & CNI'; Detail = 'Kubernetes version and whether Calico/Cilium NetworkPolicies are enforced.' }
)
$Checklist = @(
    'Hardened multi-stage Dockerfile pinned by digest with non-root user.',
    'Kubernetes manifest / Helm values enforcing `restricted` SecurityContext and `automountServiceAccountToken: false`.',
    'Default-deny + explicit-allow NetworkPolicy manifests.',
    'Trivy image scan report and `kubectl` dry-run verification against Pod Security Admission.'
)

switch ($Mode) {
    'Info' {
        [PSCustomObject]@{
            Id = $SkillId
            Slug = $SkillSlug
            Title = 'Container Image Hardening, Seccomp, and Pod Security Standards'
            Category = 'Cybersecurity & AppSec'
            RequiredInputs = $RequiredInputs.Count
            ChecklistItems = $Checklist.Count
            CloneCommand = "git clone $RepoUrl $TargetDir"
        } | Format-List
    }
    'Checklist' {
        for ($i = 0; $i -lt $Checklist.Count; $i++) {
            Write-Output ("{0}. [ ] {1}" -f ($i + 1), $Checklist[$i])
        }
    }
    'Template' {
        $outPath = if ($Path) { $Path } else { "$SkillSlug-input.json" }
        $tpl = [ordered]@{}
        foreach ($item in $RequiredInputs) { $tpl[$item.Field] = '' }
        $tpl | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
        Write-Output "Created template at $outPath"
    }
    'Validate' {
        if (-not $Path -or -not (Test-Path $Path)) { throw "Provide an existing JSON file via -Path." }
        $payload = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = @()
        $present = @()
        foreach ($item in $RequiredInputs) {
            $f = $item.Field
            $val = $payload.$f
            if ($null -eq $val -or [string]::IsNullOrWhiteSpace([string]$val)) { $missing += $f } else { $present += $f }
        }
        [PSCustomObject]@{ Skill = $SkillSlug; Ready = ($missing.Count -eq 0); Present = $present; Missing = $missing } | ConvertTo-Json -Depth 4
        if ($missing.Count -gt 0) { exit 2 }
    }
    'InstallLocal' {
        git clone $RepoUrl $TargetDir
    }
}
