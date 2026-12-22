$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-MailboxesWithIMAPEnabled {
    Try {
        $results = [System.Collections.Generic.List[Object]]::new()

        $IMAPEnabled = (Get-CasMailbox -ResultSize Unlimited | Where-Object { $_.ImapEnabled })

        ForEach ($mailbox in $IMAPEnabled) {
            $result = [PSCustomObject]@{
                Name  = $mailbox.DisplayName
                Prop  = [PSCustomObject]@{
                    PrimarySmtpAddress = $mailbox.PrimarySmtpAddress
                    ImapEnabled        = $mailbox.ImapEnabled
                }
                State = ''
            }

            $results.Add($result)
        }

        # Compensating controls (Security Defaults, or an enabled CA policy blocking all apps,
        # Office 365, or Exchange Online) downgrade severity but do not suppress the finding.
        $secureDefault = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/identitySecurityDefaultsEnforcementPolicy"))

        $blockingPolicies = [System.Collections.Generic.List[Object]]::new()

        If ($secureDefault.IsEnabled -eq $false) {
            $conditionalAccess = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/identity/conditionalAccess/policies").Value

            foreach ($policy in $conditionalAccess) {
                if (($policy.State -like 'enabled') -and ($policy.grantcontrols.builtincontrols -like 'Block') -and (($policy.conditions.applications.IncludeApplications -like 'All') -or ($policy.conditions.applications.IncludeApplications -like 'Office365') -or ($policy.conditions.applications.IncludeApplications -eq '00000002-0000-0ff1-ce00-000000000000'))) {
                    $blockingPolicies.Add($policy.DisplayName)
                }
            }
        }

        If ($results.Count -gt 0) {
            $finding.AffectedObjects = $results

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

return Inspect-MailboxesWithIMAPEnabled
