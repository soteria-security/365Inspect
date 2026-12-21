$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-PAMStatus {
    Try {
        $PAMLicensed = $false
        $PAMLicensed = Test-LicenseRequirement -Requirement 'Office 365 Privileged Access Management' -Catalog @(Get-TenantLicenseCatalogCached)
        If ($PAMLicensed -ne $true) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Organization Licensed for Privileged Access Management. No Configuration Found'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Office 365 Privileged Access Management'
                        'Recommendation'  = 'Acquire Microsoft 365 E5 or the E5 Compliance add-on to enable this capability.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Office 365 Privileged Access Management'
            Return $finding
        }

        If ($PAMLicensed -eq $true) {
            $orgs_with_PAM = [System.Collections.Generic.List[Object]]::new()
            Get-OrganizationConfig |
            ForEach-Object -Process {
                if ($null -eq $_.ElevatedAccessControl) {
                    $result = [PSCustomObject]@{
                        Name  = $_.name
                        Prop  = [PSCustomObject]@{
                            Enabled    = $false
                            Configured = $false
                        }
                        State = ''
                    }

                    $orgs_with_PAM.Add($result)
                }
                elseif ((($_.ElevatedAccessControl -split ";")[0]) -match "Enabled:False") {
                    $PAM = ($_).ElevatedAccessControl -split '; '

                    $result = [PSCustomObject]@{
                        Name  = $_.Name
                        Prop  = [PSCustomObject]@{
                            Enabled       = $false
                            Configured    = $true
                            Configuration = [PSCustomObject]@{
                                Enabled             = ($pam[0] -split ':')[1]
                                Mode                = ($pam[1] -split ':')[1]
                                AdminGroup          = ($pam[2] -split ':')[1]
                                ApprovalPolicyCount = ($pam[3] -split ':')[1]
                                SystemAccounts      = ($pam[4] -split ':')[1]
                                NotificationMailbox = ($pam[5] -split ':')[1]
                            }
                        }
                        State = ''
                    }

                    $orgs_with_PAM.Add($result)
                }
            }

            If ($orgs_with_PAM.Count -NE 0) {
                $finding.AffectedObjects = $orgs_with_PAM
                $discriminator = if ($orgs_with_PAM[$orgs_with_PAM.Count - 1].Prop.Configured) { 'ConfiguredNotEnabled' } else { 'NotConfigured' }
                If ($discriminator -eq 'Unlicensed') { Add-LicenseGateEvidence -Finding $finding -Requirement 'Office 365 Privileged Access Management'; Return $finding }
            }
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

return Inspect-PAMStatus
