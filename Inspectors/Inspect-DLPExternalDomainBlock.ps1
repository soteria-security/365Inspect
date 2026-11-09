$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-DLPExternalDomainBlock {
    Try {
        # License gate: any DLP policy must exist (DLP requires E3+ in most tenants).
        # If no DLP policies exist, the inspector has nothing to evaluate — return $null.
        $dlpPolicies = $null
        Try {
            $dlpPolicies = Get-DlpCompliancePolicy -ErrorAction Stop
        }
        Catch {
            # Cmdlet unavailable in this session (no Security & Compliance connection or tenant lacks DLP).
            Return $null
        }

        if ($null -eq $dlpPolicies -or @($dlpPolicies).Count -eq 0) { Return $null }

        # Filter to policies that target SharePoint or OneDrive workloads.
        $relevantPolicies = @($dlpPolicies | Where-Object {
                $_.Mode -eq 'Enable' -and
                ($_.SharePointLocation -or $_.OneDriveLocation -or $_.Workload -match 'SharePoint|OneDrive')
            })

        if ($relevantPolicies.Count -eq 0) { Return $null }

        $rules = [System.Collections.Generic.List[Object]]::new()
        foreach ($policy in $relevantPolicies) {
            Try {
                $policyRules = Get-DlpComplianceRule -Policy $policy.Name -ErrorAction Stop
                foreach ($r in $policyRules) {
                    $r | Add-Member -MemberType NoteProperty -Name '_PolicyName' -Value $policy.Name -Force
                    $rules.Add($r)
                }
            }
            Catch { Continue }
        }

        $rows = [System.Collections.Generic.List[Object]]::new()

        foreach ($rule in $rules) {
            if ($rule.Disabled -eq $true) { continue }

            # Heuristic: rule detects sensitive content if it has any ContentContainsSensitiveInformation, ContentPropertyContainsWords, or HasSensitiveInformation conditions.
            $detectsSensitive = $false
            if ($rule.ContentContainsSensitiveInformation) { $detectsSensitive = $true }
            if ($rule.ContentPropertyContainsWords) { $detectsSensitive = $true }
            if ($rule.HasSensitiveInformation) { $detectsSensitive = $true }
            if (-not $detectsSensitive) { continue }

            # Detect whether the new BlockExternalDomain/User action is configured on the rule.
            $hasBlockAction = $false
            $actionDescription = ''

            if ($rule.BlockAccess -eq $true -and $rule.BlockAccessScope -eq 'ExternalUsers') {
                # Tenant-wide external block exists — but this isn't the new domain-scoped action.
                $actionDescription = "BlockAccessScope=ExternalUsers (tenant-wide; not domain-scoped)"
            }

            $blockExternalProp = $rule.PSObject.Properties['BlockExternalDomainOrUser']
            if ($null -ne $blockExternalProp) {
                $value = $rule.BlockExternalDomainOrUser
                if (-not [string]::IsNullOrEmpty($value)) {
                    $hasBlockAction = $true
                    $actionDescription = "BlockExternalDomainOrUser configured: $value"
                }
            }

            if ($hasBlockAction) { continue }

            $rows.Add([PSCustomObject]@{
                    Name  = "$($rule._PolicyName) / $($rule.Name)"
                    Prop  = [PSCustomObject]@{
                        'PolicyName'             = $rule._PolicyName
                        'RuleName'               = $rule.Name
                        'Mode'                   = $rule.Mode
                        'BlockAccess'            = if ($null -eq $rule.BlockAccess) { 'Not Set' } else { [string]$rule.BlockAccess }
                        'BlockAccessScope'       = if ([string]::IsNullOrEmpty($rule.BlockAccessScope)) { 'Not Set' } else { [string]$rule.BlockAccessScope }
                        'ExistingAction'         = if ([string]::IsNullOrEmpty($actionDescription)) { 'No domain-scoped action' } else { $actionDescription }
                        'Recommendation'         = 'Add BlockExternalDomainOrUser action to this rule with the organization-specific external block-list.'
                    }
                    State = ''
                })
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
        }

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
            Return $finding
        }
    }
    Catch {
        Write-Warning "Error message: $($_.Exception.Message)"
        $message = $_.ToString()
        $exception = $_.Exception
        $strace = $_.ScriptStackTrace
        $failingline = $_.InvocationInfo.Line
        $positionmsg = $_.InvocationInfo.PositionMessage
        $pscommandpath = $_.InvocationInfo.PSCommandPath
        $failinglinenumber = $_.InvocationInfo.ScriptLineNumber
        $scriptname = $_.InvocationInfo.ScriptName
        Write-Verbose "Write to log"
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $pscommandpath -stacktrace $strace
        Write-Verbose "Errors written to log"
        Return $null
    }
}

Return Inspect-DLPExternalDomainBlock
