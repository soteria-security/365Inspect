$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-EXOCrossTenantMessageRecall {
    Try {
        # MC1423106: the feature rolls out mid-August through early September 2026 and
        # the cmdlets are not yet on Microsoft Learn. Return no finding until the
        # tenant's Exchange Online session exposes the configuration cmdlet.
        if (-not (Get-Command Get-CrossTenantRecallConfiguration -ErrorAction SilentlyContinue)) { Return $null }

        $config = Get-CrossTenantRecallConfiguration -ErrorAction Stop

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

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) { Return $finding }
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

Return Inspect-EXOCrossTenantMessageRecall
