$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-MailboxesWithSMTPEnabled {
    Try {
        $results = [System.Collections.Generic.List[Object]]::new()

        # Query Security defaults to see if it's enabled. If it is, skip this check.
        $secureDefault = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/identitySecurityDefaultsEnforcementPolicy"))

        If ($secureDefault.IsEnabled -eq $false) {
            $conditionalAccess = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/identity/conditionalAccess/policies").Value

            $blockingPolicies = [System.Collections.Generic.List[Object]]::new()

            foreach ($policy in $conditionalAccess) {
                if (($policy.State -like 'enabled') -and ($policy.grantcontrols.builtincontrols -like 'block') -and (($policy.conditions.clientAppTypes -contains "other") -or ($policy.conditions.clientAppTypes -contains "exchangeActiveSync")) -and (($policy.conditions.applications.IncludeApplications -like 'All') -or ($policy.conditions.applications.IncludeApplications -like 'Office365') -or ($policy.conditions.applications.IncludeApplications -eq '00000002-0000-0ff1-ce00-000000000000'))) {
                    $blockingPolicies.Add($policy.DisplayName)
                }
            }

            If (($blockingPolicies | measure-object).count -eq 0) {
                $globalDisable = (Get-TransportConfig).SmtpClientAuthenticationDisabled

                $smtp = (Get-CasMailbox -ResultSize Unlimited | Where-Object { !$_.SmtpClientAuthenticationDisabled })

                ForEach ($mailbox in $smtp) {

                    $result = [PSCustomObject]@{
                        Name  = $mailbox.DisplayName
                        Prop  = [PSCustomObject]@{
                            PrimarySmtpAddress = $mailbox.PrimarySmtpAddress
                            SMTPAuthEnabled    = ''
                        }
                        State = ''
                    }

                    $smtpAuth = $mailbox.SmtpClientAuthenticationDisabled

                    If ($null -eq $smtpAuth) {
                        $result.Prop.SMTPAuthEnabled = 'Controlled by Global Settings'
                    }
                    ElseIf ($smtpAuth -eq $false) {
                        $result.Prop.SMTPAuthEnabled = $smtpAuth
                    }

                    If ((-NOT $globalDisable) -and ($result.Prop.SMTPAuthEnabled -eq 'Controlled by Global Settings') -or ($smtpAuth -eq $false)) {
                        $results.Add($result)
                    }
                }
            }
        }

        $finding.AffectedObjects = $results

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

return Inspect-MailboxesWithSMTPEnabled
