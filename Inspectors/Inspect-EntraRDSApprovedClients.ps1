$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-EntraRDSApprovedClients {
    Try {
        # SOTERIA-VERIFIED 2026-10-19: deliberately NO license gate, on a fail-open decision rather
        # than a positive determination. Microsoft publishes no licence requirement for the Microsoft
        # Entra RDS authentication protocol or for configuring remoteDesktopSecurityConfiguration:
        # the Graph resource page states none, and the comprehensive Microsoft Entra licensing
        # reference, which enumerates premium features down to terms-of-use attestation and custom
        # security attributes, does not list it.
        #   https://learn.microsoft.com/en-us/entra/fundamentals/licensing
        #   https://learn.microsoft.com/en-us/graph/api/resources/remotedesktopsecurityconfiguration
        # The documented prerequisite is a role, Application Administrator or Cloud Application
        # Administrator, and "Using built-in roles in Microsoft Entra ID is free."
        #
        # Absence from documentation does not prove absence of a requirement, so this is recorded as
        # unverified rather than confirmed free. The previous gate suppressed on that unverified
        # requirement, and suppression is the unsafe direction: a false positive is reviewable, a
        # hidden finding is not. If a licence requirement is later documented, restore the gate here
        # and declare it on the finding rather than reverting this comment.

        # Page through service principals.
        $servicePrincipals = [System.Collections.Generic.List[Object]]::new()
        $query = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/servicePrincipals?`$select=id,appId,displayName,servicePrincipalType,appOwnerOrganizationId&`$top=999"
        if ($null -ne $query.Value) { $servicePrincipals.AddRange($query.Value) }
        while ($null -ne $query.'@odata.nextlink') {
            $query = Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')"
            if ($null -ne $query.Value) { $servicePrincipals.AddRange($query.Value) }
        }

        $rows = [System.Collections.Generic.List[Object]]::new()
        $configReadFailures = 0

        foreach ($sp in $servicePrincipals) {
            $config = $null
            $errorMark = $Error.Count
            Try {
                $config = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/servicePrincipals/$($sp.id)/remoteDesktopSecurityConfiguration"
            }
            Catch {
                $detail = "$($_.Exception.Message)"
                If ($detail -notmatch '404|NotFound') {
                    $configReadFailures++
                    Write-Warning "Inspect-EntraRDSApprovedClients: could not read remoteDesktopSecurityConfiguration for servicePrincipal $($sp.id) - $($detail)"
                    Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
                }
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                Continue
            }

            if ($null -eq $config) { continue }
            if ($config.isRemoteDesktopProtocolEnabled -ne $true) { continue }

            $approvedClients = @($config.approvedClientApps | Where-Object { $null -ne $_ })

            if ($approvedClients.Count -gt 0) { continue }

            $rows.Add([PSCustomObject]@{
                    Name  = $sp.displayName
                    Prop  = [PSCustomObject]@{
                        'AppId'                          = $sp.appId
                        'IsRemoteDesktopProtocolEnabled' = 'True'
                        'ApprovedClientAppCount'         = 0
                        'Recommendation'                 = 'Populate approvedClientApps on remoteDesktopSecurityConfiguration with the explicit list of client apps allowed to obtain RDS single sign-on tokens, or disable remote desktop protocol authentication on this service principal.'
                    }
                    State = ''
                })
        }

        If ($configReadFailures -gt 0 -and $rows.Count -gt 0) {
            $rows.Add([PSCustomObject]@{
                    Name  = 'Partial Coverage Warning'
                    Prop  = [PSCustomObject]@{
                        'UnreadableServicePrincipals' = [string]$configReadFailures
                        'Meaning'                     = 'One or more service principals could not be read, so this list may be incomplete.'
                        'Action'                      = 'Review the assessment error log and re-run this inspector once the underlying failures are resolved.'
                        'Assessment Coverage'         = 'Partial.'
                    }
                    State = ''
                })
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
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

Return Inspect-EntraRDSApprovedClients
