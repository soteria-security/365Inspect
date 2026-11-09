$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-AAGOrphanedConnectedAppAccounts {
    Try {
        # License gate: Entra ID Governance.
        $skus = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/subscribedSkus").Value
        $govPlanNames = @('Microsoft_Entra_ID_Governance', 'EID_GOVERNANCE', 'IDGOVERNANCE_E5', 'AAD_PREMIUM_P2_FACULTY')
        $govSkuParts = @('IDGOVERNANCE_E5', 'EID_GOVERNANCE', 'Microsoft_Entra_ID_Governance', 'IDENTITY_GOVERNANCE')
        $hasGovernance = $false
        foreach ($sku in $skus) {
            if ($govSkuParts -contains $sku.skuPartNumber) { $hasGovernance = $true; break }
            foreach ($plan in $sku.servicePlans) {
                if ($govPlanNames -contains $plan.servicePlanName -and $plan.provisioningStatus -eq 'Success') {
                    $hasGovernance = $true; break
                }
            }
            if ($hasGovernance) { break }
        }
        if (-not $hasGovernance) { Return $null }

        # Query AAG account discovery findings. Endpoint shape may vary as the feature ships;
        # gracefully return $null on 404/400.
        $discoveries = [System.Collections.Generic.List[Object]]::new()
        Try {
            $q = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/identityGovernance/applicationAccessGovernance/accountDiscoveryResults"
            if ($null -ne $q.Value) { $discoveries.AddRange($q.Value) }
            while ($null -ne $q.'@odata.nextlink') {
                $q = Invoke-GraphRequest -Method GET -Uri "$($q.'@odata.nextlink')"
                if ($null -ne $q.Value) { $discoveries.AddRange($q.Value) }
            }
        }
        Catch {
            If ($_.Exception.Message -match "(404|NotFound|400|BadRequest|ResourceNotFound)") {
                Return $null
            }
            Throw
        }

        $rows = [System.Collections.Generic.List[Object]]::new()

        foreach ($d in $discoveries) {
            # Filter to entries marked as orphaned, local-only, or unlinked.
            $kind = "$($d.accountKind)$($d.linkStatus)$($d.discoveryStatus)"
            if ($kind -notmatch 'orphan|local|unlinked|unmatched') { continue }

            $rows.Add([PSCustomObject]@{
                    Name  = if ($null -ne $d.accountName) { $d.accountName } elseif ($null -ne $d.userPrincipalName) { $d.userPrincipalName } else { "Account $($d.id)" }
                    Prop  = [PSCustomObject]@{
                        'ConnectedApp'    = if ($null -ne $d.applicationDisplayName) { $d.applicationDisplayName } else { 'Unknown' }
                        'AccountKind'     = if ($null -ne $d.accountKind) { [string]$d.accountKind } else { 'Unknown' }
                        'LinkStatus'      = if ($null -ne $d.linkStatus) { [string]$d.linkStatus } else { 'Unknown' }
                        'LastSignIn'      = if ($null -ne $d.lastSignInDateTime) { [string]$d.lastSignInDateTime } else { 'Never' }
                        'DiscoveredOn'    = if ($null -ne $d.discoveredDateTime) { [string]$d.discoveredDateTime } else { 'Unknown' }
                        'Recommendation'  = 'Link this account to an Entra identity, remove from the connected app, or document an explicit break-glass exception.'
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

Return Inspect-AAGOrphanedConnectedAppAccounts
