$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-PurviewDLPExternalEmailCopilot {
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Purview Data Loss Prevention' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Purview Data Loss Prevention'
                        'Recommendation'  = "Acquire $('Microsoft Purview Data Loss Prevention') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Purview Data Loss Prevention'
            Return $finding
        }
        $policies = @(Get-DlpCompliancePolicy -ErrorAction Stop)

        if ($null -eq $policies -or $policies.Count -eq 0) { Return $null }

        $copilotPolicies = @($policies | Where-Object {
            $names = @($_.PSObject.Properties.Name)
            (($names -contains 'EnforcementPlanes') -and ("$($_.EnforcementPlanes)" -match 'CopilotExperiences')) -or
            (($names -contains 'Locations') -and ("$($_.Locations)" -match 'Copilot\.M365'))
        })

        $rows = [System.Collections.Generic.List[Object]]::new()

        if ($copilotPolicies.Count -eq 0) {
            $rows.Add([PSCustomObject]@{
                Name  = "Copilot DLP Coverage"
                Prop  = [PSCustomObject]@{
                    'CopilotDLPPolicies' = '0 policies found with Copilot workload'
                    'TotalDLPPolicies'   = [string]$policies.Count
                    'ExposureRisk'       = 'Copilot can process and surface sensitive data from external email without DLP controls'
                    'AffectedFeatures'   = 'Copilot in Outlook (email summaries), Microsoft 365 Chat (email search results)'
                    'Action'             = 'Create DLP policy with Copilot workload scope or apply sensitivity auto-labeling to external email'
                }
                State = ''
            })
        } else {
            foreach ($pol in $copilotPolicies) {
                $errorMark = $Error.Count
                Try {
                    $rules = Get-DlpComplianceRule -Policy $pol.Name -ErrorAction Stop
                    $hasExternalEmailRule = $false
                    foreach ($rule in $rules) {
                        if ($rule.Disabled -eq $true) { continue }
                        if ($rule.FromScope -match 'NotInOrganization' -or $rule.SentToScope -match 'NotInOrganization' -or
                            $rule.RecipientDomainIs -or $rule.FromDomainIs) {
                            $hasExternalEmailRule = $true
                            break
                        }
                    }
                    if (-not $hasExternalEmailRule) {
                        $rows.Add([PSCustomObject]@{
                            Name  = $pol.Name
                            Prop  = [PSCustomObject]@{
                                'PolicyName'         = $pol.Name
                                'CopilotWorkload'    = 'Included'
                                'ExternalEmailScope' = 'No rule scoped to external sender/recipient content'
                                'Gap'                = 'Copilot policy does not restrict processing of externally-sourced email'
                                'Action'             = 'Add a rule restricting Copilot from processing external email with sensitive content'
                            }
                            State = ''
                        })
                    }
                } Catch {
                    While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                    Continue
                }
            }
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
        }

        If (@($finding.AffectedObjects).Count -gt 0) { Return $finding }
    }
    Catch {
        Write-Warning "Error message: $($_.Exception.Message)"
        $message = $_.ToString(); $exception = $_.Exception; $strace = $_.ScriptStackTrace
        $failingline = $_.InvocationInfo.Line; $positionmsg = $_.InvocationInfo.PositionMessage
        $pscommandpath = $_.InvocationInfo.PSCommandPath; $failinglinenumber = $_.InvocationInfo.ScriptLineNumber
        $scriptname = $_.InvocationInfo.ScriptName
        Write-Verbose "Write to log"
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Write-Verbose "Errors written to log"
        Throw
    }
}

Return Inspect-PurviewDLPExternalEmailCopilot
