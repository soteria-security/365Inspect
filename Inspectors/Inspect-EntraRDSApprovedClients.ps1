$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-EntraRDSApprovedClients {
    Try {
        # License gate: Entra ID P1+ is required for tenant-published RDS authentication SPs.
        $skus = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/subscribedSkus").Value
        $hasPremium = $false
        foreach ($sku in $skus) {
            foreach ($plan in $sku.servicePlans) {
                if (($plan.servicePlanName -eq 'AAD_PREMIUM' -or $plan.servicePlanName -eq 'AAD_PREMIUM_P2') -and $plan.provisioningStatus -eq 'Success') {
                    $hasPremium = $true; break
                }
            }
            if ($hasPremium) { break }
        }
        if (-not $hasPremium) { Return $null }

        # Page through service principals.
        $servicePrincipals = [System.Collections.Generic.List[Object]]::new()
        $query = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/servicePrincipals?`$select=id,appId,displayName,servicePrincipalType,appOwnerOrganizationId&`$top=999"
        if ($null -ne $query.Value) { $servicePrincipals.AddRange($query.Value) }
        while ($null -ne $query.'@odata.nextlink') {
            $query = Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')"
            if ($null -ne $query.Value) { $servicePrincipals.AddRange($query.Value) }
        }

        $rows = [System.Collections.Generic.List[Object]]::new()

        foreach ($sp in $servicePrincipals) {
            $config = $null
            Try {
                $config = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/servicePrincipals/$($sp.id)/remoteDesktopSecurityConfiguration"
            }
            Catch {
                # 404 / not configured / not enabled — skip silently.
                Continue
            }

            if ($null -eq $config) { continue }
            if ($config.isRemoteDesktopProtocolEnabled -ne $true) { continue }

            # Fetch the approvedClientApp collection (separate sub-collection).
            $approvedClients = @()
            Try {
                $clientResp = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/servicePrincipals/$($sp.id)/remoteDesktopSecurityConfiguration/approvedClientApp"
                if ($null -ne $clientResp.Value) { $approvedClients = @($clientResp.Value) }
            }
            Catch {
                # If the collection 404s, treat as empty (no restriction in place).
            }

            if ($approvedClients.Count -gt 0) { continue }

            $rows.Add([PSCustomObject]@{
                    Name  = $sp.displayName
                    Prop  = [PSCustomObject]@{
                        'AppId'                          = $sp.appId
                        'IsRemoteDesktopProtocolEnabled' = 'True'
                        'ApprovedClientAppCount'         = 0
                        'Recommendation'                 = 'Populate approvedClientApp on remoteDesktopSecurityConfiguration with the explicit list of client apps allowed to obtain RDS SSO tokens, or disable RDS authentication on this service principal.'
                    }
                    State = ''
                })
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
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

Return Inspect-EntraRDSApprovedClients
