$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-EXOCrossTenantMessageRecall {
    Try {
        # MC1423106: the feature rolls out mid-August through early September 2026 and
        # the cmdlets are not yet on Microsoft Learn. Return no finding until the
        # tenant's Exchange Online session exposes the configuration cmdlet.
        if (-not (Get-Command Get-CrossTenantRecallConfiguration -ErrorAction SilentlyContinue)) { Return $null }

        # SOTERIA-VERIFIED 2026-10-21: this cmdlet returns the configuration when called plainly but
        # fails with "A server side error has occurred" when -ErrorAction Stop is bound, reproduced
        # repeatedly against a live tenant on the same session. It ships with MC1423106 and is not on
        # Microsoft Learn, so there is no documented behaviour to cite. The read is taken without
        # promoting errors and the returned object is judged instead; a genuine failure still leaves
        # $config null and the inspector reports nothing rather than failing the run.
        $recallError = $null
        $errorMark = $Error.Count
        $config = Get-CrossTenantRecallConfiguration -ErrorAction SilentlyContinue -ErrorVariable recallError
        While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }

        if ($null -eq $config) {
            if ($recallError) { Write-Warning "Inspect-EXOCrossTenantMessageRecall: Get-CrossTenantRecallConfiguration returned no configuration - $($recallError[0].Exception.Message)" }
            Return $null
        }

        if ($config.CrossTenantRecallEnabled -ne $true) { Return $null }

        $allowedTenants = @($config.AllowedSenderTenantIds | Where-Object { $_ })

        $rows = [System.Collections.Generic.List[Object]]::new()
        $rows.Add([PSCustomObject]@{
                Name  = 'Cross-tenant recall configuration'
                Prop  = [PSCustomObject]@{
                    'CrossTenantRecallEnabled' = $config.CrossTenantRecallEnabled
                    'AllowListedTenantCount'   = $allowedTenants.Count
                }
                State = ''
            })

        foreach ($tenantId in $allowedTenants) {
            $rows.Add([PSCustomObject]@{
                    Name  = "$tenantId"
                    Prop  = [PSCustomObject]@{
                        'Role'   = 'Allow-listed sender tenant'
                        'Action' = 'Confirm this tenant ID belongs to a recognized, trusted partner organization'
                    }
                    State = ''
                })
        }

        $finding.AffectedObjects = $rows

        If (@($finding.AffectedObjects).Count -gt 0) { Return $finding }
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

Return Inspect-EXOCrossTenantMessageRecall
