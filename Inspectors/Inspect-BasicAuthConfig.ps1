$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-BasicAuthConfig {
    Try {
        $authMethods = @("AllowBasicAuthActiveSync", "AllowBasicAuthAutodiscover", "AllowBasicAuthImap", "AllowBasicAuthMapi", "AllowBasicAuthOfflineAddressBook", "AllowBasicAuthOutlookService", "AllowBasicAuthPop", "AllowBasicAuthReportingWebServices", "AllowBasicAuthRest", "AllowBasicAuthRpc", "AllowBasicAuthSmtp", "AllowBasicAuthWebServices", "AllowBasicAuthPowershell")

        $authPolicies = @(Get-AuthenticationPolicy)

        If ($authPolicies.Count -eq 0) {
            $finding.AffectedObjects = 'No authentication policy exists in the tenant.'
            Return $finding
        }

        $defaultPolicy = ''
        Try { $defaultPolicy = [string](Get-OrganizationConfig -ErrorAction Stop).DefaultAuthenticationPolicy }
        Catch { $defaultPolicy = '' }

        $assignedUserCount = -1
        $assignmentLookupError = ''
        If ([string]::IsNullOrWhiteSpace($defaultPolicy)) {
            $errorMark = $Error.Count
            Try {
                $assignedUserCount = @(Get-User -ResultSize 1 -Filter 'AuthenticationPolicy -ne $null' -ErrorAction Stop).Count
            }
            Catch {
                $assignmentLookupError = $_.Exception.Message
                Write-Warning "Inspect-BasicAuthConfig: per-user authentication policy assignment could not be enumerated - $assignmentLookupError"
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }
        }

        If ([string]::IsNullOrWhiteSpace($defaultPolicy) -and ($assignedUserCount -ne 1)) {
            $perUserState = If ($assignedUserCount -eq 0) {
                'None found'
            }
            Else {
                "Could not be enumerated. $assignmentLookupError".Trim()
            }

            $rows = [System.Collections.Generic.List[Object]]::new()
            ForEach ($p in $authPolicies) {
                $rows.Add([PSCustomObject]@{
                        Name  = [string]$p.Name
                        Prop  = [PSCustomObject]@{
                            'Organization Default' = 'Not set'
                            'Per-User Assignments' = $perUserState
                        }
                        State = ''
                    })
            }
            $finding.AffectedObjects = $rows
            Return $finding
        }

        $methods = [System.Collections.Generic.List[Object]]::new()
        foreach ($method in $authMethods) {
            If (@($authPolicies | Where-Object { $_.$method -eq $true }).Count -gt 0) {
                $methods.Add($method)
            }
        }

        If ($methods.Count -eq $authMethods.Count) {
            $discriminator = 'AllProtocols'
        }
        Else {
            $discriminator = 'SomeProtocols'
        }

        If ($methods.Count -gt 0) {
            $finding.AffectedObjects = $methods
            If ($discriminator -in @('SomeProtocols')) { Return $null }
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

Return Inspect-BasicAuthConfig
