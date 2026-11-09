$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-LifecycleWorkflows {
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

        # Enumerate workflows.
        $workflows = [System.Collections.Generic.List[Object]]::new()
        Try {
            $q = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/identityGovernance/lifecycleWorkflows/workflows"
            if ($null -ne $q.Value) { $workflows.AddRange($q.Value) }
            while ($null -ne $q.'@odata.nextlink') {
                $q = Invoke-GraphRequest -Method GET -Uri "$($q.'@odata.nextlink')"
                if ($null -ne $q.Value) { $workflows.AddRange($q.Value) }
            }
        }
        Catch {
            If ($_.Exception.Message -match "(404|NotFound|400|BadRequest|ResourceNotFound)") {
                Return $null
            }
            Throw
        }

        if ($workflows.Count -eq 0) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()

        foreach ($wf in $workflows) {
            # Only report enabled workflows. Disabled ones don't execute.
            $isEnabled = $wf.isEnabled -eq $true
            if (-not $isEnabled) { continue }

            $taskCount = if ($null -ne $wf.tasks) { @($wf.tasks).Count } else { 0 }
            $category = "$($wf.category)"

            $rows.Add([PSCustomObject]@{
                    Name  = if ([string]::IsNullOrEmpty($wf.displayName)) { "Workflow $($wf.id)" } else { $wf.displayName }
                    Prop  = [PSCustomObject]@{
                        'WorkflowId'           = $wf.id
                        'Category'             = if ([string]::IsNullOrEmpty($category)) { 'Unknown' } else { $category }
                        'IsEnabled'            = 'True'
                        'IsSchedulingEnabled'  = if ($null -eq $wf.isSchedulingEnabled) { 'Not Set' } else { [string]$wf.isSchedulingEnabled }
                        'TaskCount'            = $taskCount
                        'ExecutionConditions'  = if ($null -ne $wf.executionConditions.scope.rule) { [string]$wf.executionConditions.scope.rule } else { 'Unknown' }
                        'CreatedBy'            = if ($null -ne $wf.createdBy.user.userPrincipalName) { $wf.createdBy.user.userPrincipalName } else { 'Unknown' }
                        'LastModifiedDateTime' = if ($null -ne $wf.lastModifiedDateTime) { [string]$wf.lastModifiedDateTime } else { 'Unknown' }
                        'Recommendation'       = 'Validate scope rule, task list, and ownership. Test via Preview Scope before relying on this workflow in production.'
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

Return Inspect-LifecycleWorkflows
