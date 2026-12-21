$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-ExternalIdentityPolicies {
    Try {
        $ctpExternal = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/externalIdentitiesPolicy")

        $results = [System.Collections.ArrayList]::new()

        $discriminator = $null

        If ((! $ctpExternal.allowExternalIdentitiesToLeave) -and (! $ctpExternal.allowDeletedIdentitiesDataRemoval)) {
            $results.Add("External identities cannot utilize self-service methods to Leave the tenant") | Out-Null
            $discriminator = 'SelfServiceLeaveDisabled'
        }
        If ($ctpExternal.allowDeletedIdentitiesDataRemoval) {
            $results.Add("External identities data is automatically deleted when an external user is removed from the tenant.") | Out-Null
            $discriminator = 'DeletedIdentitiesDataRemovalEnabled'
        }

        If ($results) {
            $finding.AffectedObjects = $results

            If (@($finding.AffectedObjects).Count -gt 0) {
                If ($discriminator -in @('SelfServiceLeaveDisabled')) { Return $null }
                Return $finding
            }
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

Return Inspect-ExternalIdentityPolicies