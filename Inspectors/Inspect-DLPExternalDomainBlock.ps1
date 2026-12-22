$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-DLPExternalDomainBlock {
    Try {
        # License gate: the DLP cmdlets are unavailable when the tenant lacks Purview DLP (or the
        # Security & Compliance session is missing). A successful call that returns zero policies is
        # a configuration state, not a licensing state - missing DLP policies are covered by the
        # dedicated DLP inspectors, so that case returns clean here.
        $dlpAvailable = $true
        $dlpPolicies = $null
        $errorMark = $Error.Count
        Try {
            $dlpPolicies = Get-DlpCompliancePolicy -ErrorAction Stop
        }
        Catch {
            $dlpAvailable = $false
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        if (-not $dlpAvailable) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - DLP Policies Targeting SharePoint/OneDrive Lack External-Domain Block Action'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Purview Data Loss Prevention'
                        'Recommendation'  = 'Acquire Microsoft Purview Data Loss Prevention (Microsoft 365 E3 or higher) and deploy DLP policies to enable this capability.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Purview Data Loss Prevention'
            Return $finding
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
            $errorMark2 = $Error.Count
            Try {
                $policyRules = Get-DlpComplianceRule -Policy $policy.Name -ErrorAction Stop
                foreach ($r in $policyRules) {
                    $r | Add-Member -MemberType NoteProperty -Name '_PolicyName' -Value $policy.Name -Force
                    $rules.Add($r)
                }
            }
            Catch {
                While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
                Continue
            }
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

            if ($rule.BlockAccess -eq $true -and $rule.BlockAccessScope -eq 'PerUser') {
                $actionDescription = "BlockAccessScope=PerUser (blocks external users tenant-wide; not domain-scoped)"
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

        If (@($finding.AffectedObjects).Count -gt 0) {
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
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Write-Verbose "Errors written to log"
        Throw
    }
}

Return Inspect-DLPExternalDomainBlock
