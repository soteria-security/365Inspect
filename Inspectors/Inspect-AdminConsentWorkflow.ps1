$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-AdminConsentWorkflow {
    Try {
        $adminConsent = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/adminConsentRequestPolicy" -ErrorAction Stop)
        $notify = $adminConsent.NotifyReviewers

        If (($adminConsent.isEnabled) -eq $true -and ($notify -eq $true)) {
            $reviewers = $adminConsent.Reviewers.Query

            $adminReviewers = [System.Collections.Generic.List[Object]]::new()
            $roleIds = [System.Collections.Generic.List[Object]]::new()

            Foreach ($reviewer in $reviewers) {
                [string]$url = $reviewer 
                $authorizedAgent = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))$url" -ErrorAction Stop)

                If ($authorizedAgent.'@odata.context' -eq '/v1.0/$metadata#users/$entity') {
                    $adminReviewers.Add(($authorizedAgent).displayName)
                }
                ElseIf ($authorizedAgent.'@odata.context' -eq '/beta/$metadata#roleManagement/directory/roleAssignments') {
                    $roleIds.Add((($reviewer) -split 'eq ')[1])
                    foreach ($roleId in $roleIds) {
                        $adminReviewers.Add((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryRoles?`$filter=roleTemplateId eq $roleId" -ErrorAction Stop).Value.displayName)
                    }
                }
            }

            $reviewerNames = ($adminReviewers | Where-Object { -NOT [string]::IsNullOrWhiteSpace($_) }) -join ", "
            If ([string]::IsNullOrWhiteSpace($reviewerNames)) { $reviewerNames = 'None' }

            $result = @{
                State                = $adminConsent.IsEnabled
                Notification         = $adminConsent.NotifyReviewers
                Reminders            = $adminConsent.RemindersEnabled
                'Consent Expiration' = $adminConsent.RequestDurationInDays
                Reviewers            = $reviewerNames
            }

            $consent = [PSCustomObject]@{
                Name  = "Admin Consent Policy"
                Prop  = [PSCustomObject]@{
                    Enabled                        = $($result.State)
                    Notify                         = $($result.Notification)
                    Reminders                      = $($result.Reminders)
                    'Request Expiration (in days)' = $($result.'Consent Expiration')
                    Reviewers                      = $($result.Reviewers)
                }
                State = ''
            }

            $finding.AffectedObjects = $consent

            If ($result.Reviewers -eq 'None') {
                $discriminator = 'EnabledNoReviewers'
            }
            Else {
                $discriminator = 'EnabledWithReviewers'
            }
        }
        ElseIf (($adminConsent.isEnabled) -eq $true -and ($notify -eq $false)) {
            $finding.AffectedObjects = "Administrator Consent Workflow is not configured."
            $discriminator = 'EnabledNotConfigured'
        }
        Else {
            $finding.AffectedObjects = "Administrator Consent Workflow is not enabled."
            $discriminator = 'NotEnabled'
        }

        If (@($finding.AffectedObjects).Count -gt 0) {
            If ($discriminator -in @('EnabledWithReviewers')) { Return $null }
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

return Inspect-AdminConsentWorkflow
