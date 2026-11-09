$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-PermissionGrantPolicyAssignment {
    Try {
        $authPolicy = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/authorizationPolicy").Value
        $assigned   = $authPolicy.defaultUserRolePermissions.permissionGrantPoliciesAssigned
        $hardened   = "ManagePermissionGrantsForSelf.microsoft-user-default-low"

        $issue = $null
        If ($null -eq $assigned -or @($assigned).Count -eq 0) {
            $issue = "No user permission grant policy is assigned — default user role has no consent restrictions applied."
        }
        ElseIf ($assigned -notcontains $hardened) {
            $issue = "Default user role permission grant policy is '$($assigned -join ', ')'. Recommended hardened value is '$hardened'."
        }

        If ($null -ne $issue) {
            $finding.AffectedObjects.Add(
                [PSCustomObject]@{
                    Name  = "Default User Role Permission Grant Policy"
                    Prop  = [PSCustomObject]@{
                        'Current Policy' = if ($assigned) { $assigned -join ', ' } else { '(none assigned)' }
                        'Expected Policy' = $hardened
                        'Issue'          = $issue
                    }
                    State = ''
                }
            ) | Out-Null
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

Return Inspect-PermissionGrantPolicyAssignment
