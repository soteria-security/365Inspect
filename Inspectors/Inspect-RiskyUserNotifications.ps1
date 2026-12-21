$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$path = @($global:deliverables_path)

Function Inspect-RiskyUserNotifications {
    Try {
        # SOTERIA-VERIFIED 2026-10-19: Microsoft Entra ID Protection requires Entra ID P2.
        # "Using this feature requires Microsoft Entra ID P2 licenses", and the capability table
        # lists Risk policies, "Users at risk detected alerts", "Weekly digest", and "Microsoft
        # Graph | All risk reports" as No for Free and No for P1, Yes only for P2 / Entra Suite.
        #   https://learn.microsoft.com/en-us/entra/id-protection/overview-identity-protection
        # Routed through the shared resolver rather than comparing one service plan with -eq, so the
        # satisfying set stays in one place and the catalog is read once per run.
        $license = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P2' -Catalog @(Get-TenantLicenseCatalogCached)

        If (-not $license) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Risky User Notification Policy Configuration'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P2'
                        'Recommendation'  = 'Acquire Microsoft Entra ID P2 to enable this capability.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P2'
            Return $finding
        }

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

Return Inspect-RiskyUserNotifications
