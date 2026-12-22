$ErrorActionPreference = "Stop"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-VerifiableCredentialsAuthMethod {
    Try {
        $vcUri = "https://$(@($global:graphURI))/beta/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/VerifiableCredentials"

        $config = Invoke-MgGraphRequest -Uri $vcUri -Method GET -ErrorAction Stop

        if ($null -eq $config) {
            Return $null
        }

        if ($config.state -ne 'enabled') {
            Return $null
        }

        $includeTargets = @($config.includeTargets)
        $allUsersTarget = $includeTargets | Where-Object { $_.id -eq 'all_users' -or $_.targetType -eq 'group' -and $_.id -eq 'all_users' }

        if ($includeTargets.Count -eq 0 -or $allUsersTarget) {
            $targetSummary = if ($includeTargets.Count -eq 0) { 'None (empty - method scoped to all users)' } else { 'all_users' }
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Verifiable Credentials Authentication Method'
                    Prop  = [PSCustomObject]@{
                        'State'          = $config.state
                        'IncludeTargets' = $targetSummary
                        'Risk'           = 'Method is enabled without an explicit include-targets scope'
                        'Action'         = 'Define explicit includeTargets in Entra admin center > Protection > Authentication methods > Policies > Verifiable Credentials, or disable the method if not in use'
                    }
                    State = ''
                }) | Out-Null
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

Return Inspect-VerifiableCredentialsAuthMethod
