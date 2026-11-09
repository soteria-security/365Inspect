$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-AgentIdentities {
    Try {
        # License gate: agent identities require Entra ID Premium (P1+).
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

        $rows = [System.Collections.Generic.List[Object]]::new()

        # 1. Enumerate agent identity blueprints.
        $blueprints = [System.Collections.Generic.List[Object]]::new()
        Try {
            $bp = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/identity/conditionalAccess/agentIdentityBlueprints"
            if ($null -ne $bp.Value) { $blueprints.AddRange($bp.Value) }
            while ($null -ne $bp.'@odata.nextlink') {
                $bp = Invoke-GraphRequest -Method GET -Uri "$($bp.'@odata.nextlink')"
                if ($null -ne $bp.Value) { $blueprints.AddRange($bp.Value) }
            }
        }
        Catch {
            # Endpoint not yet available in this tenant — feature gate via 404 / 400.
            If ($_.Exception.Message -match "(404|NotFound|400|BadRequest|ResourceNotFound)") {
                Return $null
            }
            Throw
        }

        foreach ($b in $blueprints) {
            $rows.Add([PSCustomObject]@{
                    Name  = if ([string]::IsNullOrEmpty($b.displayName)) { "Agent Blueprint $($b.id)" } else { $b.displayName }
                    Prop  = [PSCustomObject]@{
                        'BlueprintId'        = $b.id
                        'ObjectType'         = 'AgentIdentityBlueprint'
                        'ManagerApplication' = if ($null -ne $b.managerApplication.displayName) { "$($b.managerApplication.displayName) ($($b.managerApplication.id))" } else { 'Not Set' }
                        'CreatedDateTime'    = if ($null -ne $b.createdDateTime) { [string]$b.createdDateTime } else { 'Unknown' }
                        'Recommendation'     = 'Confirm the agent identity has a documented owner, scoped permissions, and an active business purpose.'
                    }
                    State = ''
                })
        }

        # 2. Enumerate apps that expose managerApplications relationships.
        Try {
            $apps = [System.Collections.Generic.List[Object]]::new()
            $q = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/v1.0/applications?`$select=id,appId,displayName,managerApplications&`$top=999"
            if ($null -ne $q.Value) { $apps.AddRange($q.Value) }
            while ($null -ne $q.'@odata.nextlink') {
                $q = Invoke-GraphRequest -Method GET -Uri "$($q.'@odata.nextlink')"
                if ($null -ne $q.Value) { $apps.AddRange($q.Value) }
            }

            foreach ($app in $apps) {
                $managers = @($app.managerApplications)
                if ($managers.Count -eq 0) { continue }

                $rows.Add([PSCustomObject]@{
                        Name  = $app.displayName
                        Prop  = [PSCustomObject]@{
                            'AppId'                  = $app.appId
                            'ObjectType'             = 'Application'
                            'ManagerApplicationCount' = $managers.Count
                            'ManagerApplications'    = (($managers | ForEach-Object { if ($_.displayName) { $_.displayName } else { $_.id } }) -join ', ')
                            'Recommendation'         = 'Verify each manager application has appropriate ownership and permissions to govern this agent application.'
                        }
                        State = ''
                    })
            }
        }
        Catch {
            # managerApplications property may not be exposed in v1.0 yet — non-fatal.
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

Return Inspect-AgentIdentities
