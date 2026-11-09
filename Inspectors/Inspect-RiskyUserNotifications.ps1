$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-RiskyUserNotifications {
    Try {
        $license = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value.ServicePlans | Where-Object { $_.ServicePlanName -eq 'AAD_PREMIUM_P2' }

        If ($license) {
            $policy = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identityProtection/settings/notifications")

            $results = [System.Collections.Generic.List[Object]]::new()

            $results.Add("Weekly Digest Emails Enabled: $($policy.isWeeklyDigestEnabled)")
            $results.Add("Minimum Risk Level to Trigger Alert: $($policy.minRiskLevel)")

            $recipients = $policy.notificationRecipients
            $additionalRecipients = $policy.additionalRecipients

            ForEach ($recipient in $recipients) {
                $result = [PSCustomObject]@{
                    Name  = $recipient.displayName
                    Prop  = [PSCustomObject]@{
                        Email            = $recipient.email
                        DefaultRecipient = $true
                        Alerts           = $recipient.isRiskyUsersAlertsRecipient
                        WeeklyDigest     = $recipient.isWeeklyDigestRecipient
                    }
                    State = ''
                }

                $results.Add($result)
            }

            If ($additionalRecipients) {
                ForEach ($account in $additionalRecipients) {
                    $result = [PSCustomObject]@{
                        Name  = $account.email
                        Prop  = [PSCustomObject]@{
                            Email            = $account.email
                            DefaultRecipient = $false
                            Alerts           = $account.isRiskyUsersAlertsRecipient
                            WeeklyDigest     = $account.isWeeklyDigestRecipient
                        }
                        State = ''
                    }

                    $results.Add($result)
                }
            }

            $finding.AffectedObjects = $results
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

Return Inspect-RiskyUserNotifications
