$ErrorActionPreference = "Stop"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-IntuneEPMConfiguration {
    Try {
        $elevationPolicies = $null
        Try {
            $resp = Invoke-MgGraphRequest -Uri 'https://graph.microsoft.com/beta/deviceManagement/privilegeManagementElevations' -Method GET -ErrorAction Stop
            $elevationPolicies = @($resp.value)
        }
        Catch {
            Return $null
        }

        $elevationRequests = $null
        Try {
            $reqResp = Invoke-MgGraphRequest -Uri 'https://graph.microsoft.com/beta/deviceManagement/elevationRequests' -Method GET -ErrorAction Stop
            $elevationRequests = @($reqResp.value)
        }
        Catch {
            $elevationRequests = @()
        }

        $epmActive = ($null -ne $elevationPolicies -and $elevationPolicies.Count -gt 0) -or
                     ($null -ne $elevationRequests -and $elevationRequests.Count -gt 0)

        if (-not $epmActive) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                Name  = 'Intune Endpoint Privilege Management'
                Prop  = [PSCustomObject]@{
                    'ElevationPoliciesFound'  = if ($null -eq $elevationPolicies) { 'API unavailable' } else { [string]$elevationPolicies.Count }
                    'ElevationRequestsFound'  = if ($null -eq $elevationRequests) { 'API unavailable' } else { [string]$elevationRequests.Count }
                    'Status'                  = 'EPM appears unconfigured — no elevation policies or requests found'
                    'LicenseNote'             = 'EPM requires Intune Plan 2, now included in broad Microsoft 365 suites from mid-June 2026 (MC1304290)'
                    'Action'                  = 'Navigate to Microsoft Intune admin center > Endpoint security > Endpoint Privilege Management to configure EPM policies'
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

Return Inspect-IntuneEPMConfiguration
