$ErrorActionPreference = "Stop"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-VerifiableCredentialsAuthMethod {
    Try {
        $config = $null
        Try {
            $config = Invoke-MgGraphRequest -Uri 'https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/verifiableCredential' -Method GET -ErrorAction Stop
        }
        Catch {
            Return $null
        }

        if ($null -eq $config) {
            Return $null
        }

        if ($config.state -ne 'enabled') {
            Return $null
        }

        $includeTargets = @($config.includeTargets)
        $allUsersTarget = $includeTargets | Where-Object { $_.id -eq 'all_users' -or $_.targetType -eq 'group' -and $_.id -eq 'all_users' }

        if ($includeTargets.Count -eq 0 -or $allUsersTarget) {
            $targetSummary = if ($includeTargets.Count -eq 0) { 'None (empty — method scoped to all users)' } else { 'all_users' }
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

Return Inspect-VerifiableCredentialsAuthMethod
