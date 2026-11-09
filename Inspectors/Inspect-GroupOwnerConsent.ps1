$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-GroupOwnerConsent {
    Try {
        $groupownerConsent = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/settings").value | Where-Object { $_.templateId -eq 'dffd5d46-495d-40a9-8e21-954ff55e198a' }).Values

        $settings = @{}

        For ($i = 0; $i -lt ($groupownerConsent).Count ; $i++) {
            $key = $groupownerConsent[$i].name
            $value = $groupownerConsent[$i].value
            $settings[$key] = $value
        }

        If ($settings.EnableGroupSpecificConsent -and [string]::IsNullOrEmpty($settings.ConstrainGroupSpecificConsentToMembersOfGroupId)) {
            $finding.AffectedObjects = $settings.EnableGroupSpecificConsent
        }
        ElseIf ($settings.EnableGroupSpecificConsent -and (-NOT [string]::IsNullOrEmpty($settings.ConstrainGroupSpecificConsentToMembersOfGroupId))) {
            $assignedGroup = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/groups/$($settings.ConstrainGroupSpecificConsentToMembersOfGroupId)").displayName

            $owners = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/groups/$($settings.ConstrainGroupSpecificConsentToMembersOfGroupId)/Owners?`$select=userPrincipalName").value.userPrincipalName -join ", "

            $result = [PSCustomObject]@{
                Name  = $assignedGroup
                Prop  = [PSCustomObject]@{
                    'Group Owners' = $owners
                }
                State = ''
            }

            $finding.AffectedObjects = $result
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

return Inspect-GroupOwnerConsent
