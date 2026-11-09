$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-TeamsMessagingSafetyPolicies {
    Try {
        $rows = [System.Collections.Generic.List[Object]]::new()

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
        } Catch { }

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
        } Catch { }

        Try {
            Get-SafeLinksPolicy -ErrorAction Stop | Out-Null
        } Catch { }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
        }

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) { Return $finding }
    }
    Catch {
        Write-Warning "Error message: $($_.Exception.Message)"
        $message = $_.ToString(); $exception = $_.Exception; $strace = $_.ScriptStackTrace
        $failingline = $_.InvocationInfo.Line; $positionmsg = $_.InvocationInfo.PositionMessage
        $pscommandpath = $_.InvocationInfo.PSCommandPath; $failinglinenumber = $_.InvocationInfo.ScriptLineNumber
        $scriptname = $_.InvocationInfo.ScriptName
        Write-Verbose "Write to log"
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $pscommandpath -stacktrace $strace
        Write-Verbose "Errors written to log"
        Return $null
    }
}

Return Inspect-TeamsMessagingSafetyPolicies
