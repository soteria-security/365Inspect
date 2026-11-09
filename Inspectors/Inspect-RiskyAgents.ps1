$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-RiskyAgents {
    Try {
        # License gate: Identity Protection (riskyAgents/agentRiskDetections) requires Entra ID P2.
        $skus = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/subscribedSkus").Value
        $hasP2 = $false
        foreach ($sku in $skus) {
            foreach ($plan in $sku.servicePlans) {
                if ($plan.servicePlanName -eq 'AAD_PREMIUM_P2' -and $plan.provisioningStatus -eq 'Success') {
                    $hasP2 = $true; break
                }
            }
            if ($hasP2) { break }
        }
        if (-not $hasP2) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()

        # Endpoint 1: riskyAgents — current state per agent.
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

Return Inspect-RiskyAgents
