$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$licenseError = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseError.ps1')

. $licenseError

Function Inspect-RiskyAgents {
    Try {
        # SOTERIA-VERIFIED 2026-10-19: Microsoft Entra ID Protection requires Entra ID P2.
        # "Using this feature requires Microsoft Entra ID P2 licenses", and the capability table
        # lists Risk policies, "Users at risk detected alerts", "Weekly digest", and "Microsoft
        # Graph | All risk reports" as No for Free and No for P1, Yes only for P2 / Entra Suite.
        #   https://learn.microsoft.com/en-us/entra/id-protection/overview-identity-protection
        # Routed through the shared resolver rather than comparing one service plan with -eq, so the
        # satisfying set stays in one place and the catalog is read once per run.
        $hasP2 = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P2' -Catalog @(Get-TenantLicenseCatalogCached)
        if (-not $hasP2) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Microsoft Entra Identity Protection: Risky Agents Detected'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P2'
                        'Recommendation'  = 'Acquire Microsoft Entra ID P2 to enable this capability.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P2'
            Return $finding
        }

        $rows = [System.Collections.Generic.List[Object]]::new()

        # Endpoint 1: riskyAgents - current state per agent.
        $riskyAgents = [System.Collections.Generic.List[Object]]::new()
        Try {
            $q = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/identityProtection/riskyAgents"
            if ($null -ne $q.Value) { $riskyAgents.AddRange($q.Value) }
            while ($null -ne $q.'@odata.nextlink') {
                $q = Invoke-GraphRequest -Method GET -Uri "$($q.'@odata.nextlink')"
                if ($null -ne $q.Value) { $riskyAgents.AddRange($q.Value) }
            }
        }
        Catch {
            If ($_.Exception.Message -match "(404|NotFound|400|BadRequest|ResourceNotFound)") {
                Return $null
            }
            Throw
        }

        foreach ($agent in $riskyAgents) {
            $level = "$($agent.riskLevel)"
            if ($level -notin @('medium', 'high')) { continue }
            $state = "$($agent.riskState)"
            if ($state -in @('remediated', 'dismissed', 'none', 'confirmedSafe')) { continue }

            $rows.Add([PSCustomObject]@{
                    Name  = if ([string]::IsNullOrEmpty($agent.displayName)) { "Agent $($agent.id)" } else { $agent.displayName }
                    Prop  = [PSCustomObject]@{
                        'AgentId'              = $agent.id
                        'RiskLevel'            = $level
                        'RiskState'            = $state
                        'RiskDetail'           = if ($null -ne $agent.riskDetail) { [string]$agent.riskDetail } else { 'Unknown' }
                        'RiskLastUpdated'      = if ($null -ne $agent.riskLastUpdatedDateTime) { [string]$agent.riskLastUpdatedDateTime } else { 'Unknown' }
                        'ManagerApplicationId' = if ($null -ne $agent.managerApplicationId) { [string]$agent.managerApplicationId } else { 'Unknown' }
                        'Recommendation'       = 'Triage in the Entra admin center under Identity Protection > Risky Agents. Reset session, rotate associated credentials, and investigate manager application if compromise suspected.'
                    }
                    State = ''
                })
        }

        if ($rows.Count -gt 0) {
            $hasHigh = $rows | Where-Object { $_.Prop.RiskLevel -eq 'high' }
            $finding.AffectedObjects = $rows
        }

        If (@($finding.AffectedObjects).Count -gt 0) {
            Return $finding
        }
    }
    Catch {
        If (Test-LicenseBlockedError -ErrorRecord $_) {
            $gated = [System.Collections.Generic.List[Object]]::new()
            If (Test-LicenseRequirement -Requirement 'Microsoft Entra ID P2' -Catalog @(Get-TenantLicenseCatalogCached)) {
                $gated.Add([PSCustomObject]@{
                        Name  = 'Capability - Microsoft Entra Identity Protection: Risky Agents Detected'
                        Prop  = [PSCustomObject]@{
                            'Status'         = 'CapabilityUnavailable'
                            'Entitlement'    = 'Microsoft Entra ID P2 is present in this tenant'
                            'Recommendation' = 'Confirm whether the capability is available to this tenant; this is not a licensing gap.'
                            'Detail'         = "$($_.Exception.Message)"
                        }
                        State = ''
                    })
                Return $null
            }
            $gated.Add([PSCustomObject]@{
                    Name  = 'Licensing - Microsoft Entra Identity Protection: Risky Agents Detected'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P2'
                        'Recommendation'  = 'Acquire Microsoft Entra ID P2 to enable this capability.'
                        'Detail'          = "$($_.Exception.Message)"
                    }
                    State = ''
                })
            $finding.AffectedObjects = $gated
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P2'
            Return $finding
        }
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

Return Inspect-RiskyAgents
