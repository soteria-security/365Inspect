$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-TeamsMessagingSafetyPolicies {
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Defender for Office 365 Plan 1' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Defender for Office 365 Plan 1'
                        'Recommendation'  = "Acquire $('Microsoft Defender for Office 365 Plan 1') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Defender for Office 365 Plan 1'
            Return $finding
        }
        $rows = [System.Collections.Generic.List[Object]]::new()

        $errorMark = $Error.Count
        Try {
            $safeLinksSettings = Get-AtpPolicyForO365 -ErrorAction Stop
            if ($safeLinksSettings.EnableSafeLinksForO365Clients -ne $true) {
                $rows.Add([PSCustomObject]@{
                    Name  = "Safe Links for Microsoft 365 Apps"
                    Prop  = [PSCustomObject]@{
                        'PolicyType'      = 'Safe Links (Microsoft 365 Apps / Teams)'
                        'EnabledStatus'   = "EnableSafeLinksForO365Clients = $($safeLinksSettings.EnableSafeLinksForO365Clients)"
                        'TeamsProtection' = 'Not enabled at org policy level'
                        'Action'          = 'Enable Safe Links for Microsoft 365 Apps/Teams in Defender for Office 365 threat policies'
                    }
                    State = ''
                })
            }
        } Catch {
            Write-Warning "Inspect-TeamsMessagingSafetyPolicies: Get-AtpPolicyForO365 failed - $($_.Exception.Message)"
            Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        $errorMark2 = $Error.Count
        Try {
            $safeAttachSettings = Get-AtpPolicyForO365 -ErrorAction Stop
            if ($safeAttachSettings.EnableATPForSPOTeamsODB -ne $true) {
                $rows.Add([PSCustomObject]@{
                    Name  = "Safe Attachments for Teams / SharePoint / OneDrive"
                    Prop  = [PSCustomObject]@{
                        'PolicyType'      = 'Safe Attachments (Teams, SharePoint, OneDrive)'
                        'EnabledStatus'   = "EnableATPForSPOTeamsODB = $($safeAttachSettings.EnableATPForSPOTeamsODB)"
                        'TeamsProtection' = 'Files shared in Teams not scanned for malware'
                        'Action'          = 'Enable Safe Attachments for Teams in Defender for Office 365 threat policies'
                    }
                    State = ''
                })
            }
        } Catch {
            Write-Warning "Inspect-TeamsMessagingSafetyPolicies: Get-AtpPolicyForO365 failed - $($_.Exception.Message)"
            Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
            While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
        }

        $errorMark3 = $Error.Count
        Try {
            Get-SafeLinksPolicy -ErrorAction Stop | Out-Null
        } Catch {
            Write-Warning "Inspect-TeamsMessagingSafetyPolicies: Get-SafeLinksPolicy failed - $($_.Exception.Message)"
            Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
            While ($Error.Count -gt $errorMark3) { $Error.RemoveAt(0) }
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

Return Inspect-TeamsMessagingSafetyPolicies
