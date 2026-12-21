$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-DefenderUnifiedRBAC {
    Try {
        $assignments = [System.Collections.Generic.List[Object]]::new()
        $definitions = [System.Collections.Generic.List[Object]]::new()

        $assignmentQuery = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/roleManagement/defender/roleAssignments")
        if ($null -ne $assignmentQuery.Value) { $assignments.AddRange($assignmentQuery.Value) }
        while ($null -ne $assignmentQuery.'@odata.nextlink') {
            $assignmentQuery = (Invoke-GraphRequest -Method GET -Uri "$($assignmentQuery.'@odata.nextlink')")
            if ($null -ne $assignmentQuery.Value) { $assignments.AddRange($assignmentQuery.Value) }
        }

        If ($assignments.Count -eq 0) { Return $null }

        $definitionQuery = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/roleManagement/defender/roleDefinitions")
        if ($null -ne $definitionQuery.Value) { $definitions.AddRange($definitionQuery.Value) }
        while ($null -ne $definitionQuery.'@odata.nextlink') {
            $definitionQuery = (Invoke-GraphRequest -Method GET -Uri "$($definitionQuery.'@odata.nextlink')")
            if ($null -ne $definitionQuery.Value) { $definitions.AddRange($definitionQuery.Value) }
        }

        $definitionsById = @{}
        foreach ($definition in $definitions) {
            $actions = [System.Collections.Generic.List[string]]::new()
            foreach ($permission in @($definition.rolePermissions)) {
                foreach ($action in @($permission.allowedResourceActions)) {
                    if (-not [string]::IsNullOrWhiteSpace($action)) { $actions.Add("$action") | Out-Null }
                }
            }
            $definitionsById["$($definition.id)"] = [PSCustomObject]@{
                DisplayName = "$($definition.displayName)"
                Actions     = @($actions | Select-Object -Unique)
            }
        }

        $rows = [System.Collections.Generic.List[Object]]::new()
        $sawAuthorizationControl = $false
        $sawTenantWideManage = $false

        foreach ($assignment in $assignments) {
            $definitionId = "$($assignment.roleDefinitionId)"
            $definition = $definitionsById[$definitionId]
            $actions = if ($definition) { @($definition.Actions) } else { @() }

            $appScopes = @($assignment.appScopeIds | Where-Object { $_ })
            $directoryScopes = @($assignment.directoryScopeIds | Where-Object { $_ })

            $isTenantWide = ($appScopes -contains '/')

            $manageActions = @($actions | Where-Object { $_ -like '*/manage' })

            $authorizationActions = @($actions | Where-Object { $_ -match '(?i)/authorization/' })

            $flagReasons = [System.Collections.Generic.List[string]]::new()
            if ($authorizationActions.Count -gt 0) {
                $flagReasons.Add('Grants Authorization-class permissions (can change who holds Defender access)') | Out-Null
            }
            if ($isTenantWide -and $manageActions.Count -gt 0) {
                $flagReasons.Add('Scoped tenant-wide (appScopeIds contains "/") and grants write-capable /manage actions') | Out-Null
            }

            if ($flagReasons.Count -eq 0) { continue }

            if ($authorizationActions.Count -gt 0) { $sawAuthorizationControl = $true }
            if ($isTenantWide -and $manageActions.Count -gt 0) { $sawTenantWideManage = $true }

            $scopeLabel = if ($isTenantWide) { 'Tenant-wide (/)' }
            elseif ($appScopes.Count -gt 0) { ($appScopes -join ', ') }
            else { 'No application scope reported' }

            $rows.Add([PSCustomObject]@{
                    Name  = "$($assignment.displayName)"
                    Prop  = [PSCustomObject]@{
                        'Role Definition'          = if ($definition) { $definition.DisplayName } else { "Unresolved role definition ($definitionId)" }
                        'Role Definition ID'       = $definitionId
                        'Application Scope'        = $scopeLabel
                        'Directory Scope'          = if ($directoryScopes.Count -gt 0) { ($directoryScopes -join ', ') } else { 'None reported' }
                        'Principals Assigned'      = "$(@($assignment.principalIds | Where-Object { $_ }).Count)"
                        'Write Actions Granted'    = if ($manageActions.Count -gt 0) { ($manageActions -join ', ') } else { 'None' }
                        'Authorization Actions'    = if ($authorizationActions.Count -gt 0) { ($authorizationActions -join ', ') } else { 'None' }
                        'Why This Is Listed'       = ($flagReasons -join '; ')
                    }
                    State = ''
                }) | Out-Null
        }

        If ($rows.Count -eq 0) { Return $null }

        $finding.AffectedObjects = $rows

        Return $finding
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

Return Inspect-DefenderUnifiedRBAC
