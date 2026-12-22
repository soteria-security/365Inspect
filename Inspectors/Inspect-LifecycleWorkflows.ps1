$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-LifecycleWorkflows {
    Try {
        # SOTERIA-VERIFIED 2026-10-20: gates on the requirement this inspector's own finding definitions
        # declare, resolved through the shared rule table rather than a token comparison kept here. One
        # vocabulary, one place to correct a rule, and the catalog is read once per run.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID Governance' -Catalog @(Get-TenantLicenseCatalogCached)

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Microsoft Entra Lifecycle Workflows Inventory and Posture Review'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID Governance'
                        'Recommendation'  = 'Acquire Microsoft Entra ID Governance to enable this capability.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID Governance'
            Return $finding
        }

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

Return Inspect-LifecycleWorkflows
