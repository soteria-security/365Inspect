$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-AgentIdentities {
    Try {

        Function Get-AgentGraphCollection {
            param([string]$Uri)
            $items = [System.Collections.Generic.List[Object]]::new()
            $q = Invoke-GraphRequest -Method GET -Uri $Uri
            if ($null -ne $q.Value) { $items.AddRange($q.Value) }
            while ($null -ne $q.'@odata.nextLink') {
                $q = Invoke-GraphRequest -Method GET -Uri "$($q.'@odata.nextLink')"
                if ($null -ne $q.Value) { $items.AddRange($q.Value) }
            }
            Return $items
        }

        Function Get-DirectoryObjectNames {
            param([string]$Uri)
            $names = [System.Collections.Generic.List[string]]::new()
            $errorMark = $Error.Count
            Try {
                foreach ($o in (Get-AgentGraphCollection -Uri $Uri)) {
                    $n = if (-not [string]::IsNullOrWhiteSpace($o.displayName)) { $o.displayName }
                    elseif (-not [string]::IsNullOrWhiteSpace($o.userPrincipalName)) { $o.userPrincipalName }
                    else { [string]$o.id }
                    if (-not [string]::IsNullOrWhiteSpace($n)) { $names.Add($n) }
                }
            }
            Catch {
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }
            Return $names
        }

        $blueprintSelect = 'id,appId,displayName,description,createdDateTime,disabledByMicrosoftStatus,managerApplications,publisherDomain,signInAudience,tags'
        $blueprints = Get-AgentGraphCollection -Uri "https://$($global:graphURI)/v1.0/applications/microsoft.graph.agentIdentityBlueprint?`$select=$blueprintSelect"
        $agents = Get-AgentGraphCollection -Uri "https://$($global:graphURI)/v1.0/servicePrincipals/microsoft.graph.agentIdentity"

        $blueprintByAppId = @{}
        foreach ($b in $blueprints) {
            if (-not [string]::IsNullOrWhiteSpace($b.appId)) { $blueprintByAppId[[string]$b.appId] = $b }
        }

        $rows = [System.Collections.Generic.List[Object]]::new()
        $disabledCount = 0
        $unownedCount = 0

        foreach ($a in $agents) {
            $owners = Get-DirectoryObjectNames -Uri "https://$($global:graphURI)/v1.0/servicePrincipals/$($a.id)/owners"
            $sponsors = Get-DirectoryObjectNames -Uri "https://$($global:graphURI)/v1.0/servicePrincipals/$($a.id)/sponsors"

            $msStatus = if ([string]::IsNullOrWhiteSpace($a.disabledByMicrosoftStatus)) { 'NotDisabled' } else { [string]$a.disabledByMicrosoftStatus }
            $isMsDisabled = $msStatus -ne 'NotDisabled'
            $isUnowned = ($owners.Count -eq 0 -and $sponsors.Count -eq 0)

            if ($isMsDisabled) { $disabledCount++ }
            if ($isUnowned) { $unownedCount++ }

            $issue = if ($isMsDisabled) { "Disabled by Microsoft ($msStatus)" }
            elseif ($isUnowned) { 'No owner and no sponsor assigned' }
            else { 'Inventory - review business purpose and scope' }

            $blueprintName = 'Unknown'
            if (-not [string]::IsNullOrWhiteSpace($a.agentIdentityBlueprintId)) {
                $bp = $blueprintByAppId[[string]$a.agentIdentityBlueprintId]
                $blueprintName = if ($null -ne $bp -and -not [string]::IsNullOrWhiteSpace($bp.displayName)) { "$($bp.displayName) ($($a.agentIdentityBlueprintId))" } else { [string]$a.agentIdentityBlueprintId }
            }

            $rows.Add([PSCustomObject]@{
                    Name  = if (-not [string]::IsNullOrWhiteSpace($a.displayName)) { $a.displayName } else { "Agent Identity $($a.id)" }
                    Prop  = [PSCustomObject]@{
                        'Issue'                     = $issue
                        'ObjectType'                = 'AgentIdentity'
                        'ObjectId'                  = [string]$a.id
                        'AgentIdentityBlueprint'    = $blueprintName
                        'AccountEnabled'            = if ($null -ne $a.accountEnabled) { [string]$a.accountEnabled } else { 'Unknown' }
                        'DisabledByMicrosoftStatus' = $msStatus
                        'Owners'                    = if ($owners.Count -gt 0) { ($owners -join ', ') } else { 'None' }
                        'Sponsors'                  = if ($sponsors.Count -gt 0) { ($sponsors -join ', ') } else { 'None' }
                        'CreatedDateTime'           = if ($null -ne $a.createdDateTime) { [string]$a.createdDateTime } else { 'Unknown' }
                        'CreatedByAppId'            = if (-not [string]::IsNullOrWhiteSpace($a.createdByAppId)) { [string]$a.createdByAppId } else { 'Unknown' }
                        'Tags'                      = if (@($a.tags).Count -gt 0) { (@($a.tags) -join ', ') } else { 'None' }
                        'Recommendation'            = if ($isMsDisabled) { 'Microsoft disabled this agent identity for suspicious, abusive, or malicious activity, or for a Microsoft Services Agreement violation. Investigate immediately, determine what the agent accessed, and remove it if it is not legitimate.' }
                        elseif ($isUnowned) { 'Assign an accountable owner and sponsor to this agent identity so its lifecycle and access decisions have a responsible party.' }
                        else { 'Confirm the agent has a documented business purpose, an accurate owner and sponsor, and least-privilege permissions.' }
                    }
                    State = ''
                })
        }

        foreach ($b in $blueprints) {
            $owners = Get-DirectoryObjectNames -Uri "https://$($global:graphURI)/v1.0/applications/$($b.id)/owners"
            $sponsors = Get-DirectoryObjectNames -Uri "https://$($global:graphURI)/v1.0/applications/$($b.id)/sponsors"

            $msStatus = if ([string]::IsNullOrWhiteSpace($b.disabledByMicrosoftStatus)) { 'NotDisabled' } else { [string]$b.disabledByMicrosoftStatus }
            $isMsDisabled = $msStatus -ne 'NotDisabled'
            $isUnowned = ($owners.Count -eq 0 -and $sponsors.Count -eq 0)

            if ($isMsDisabled) { $disabledCount++ }
            if ($isUnowned) { $unownedCount++ }

            $issue = if ($isMsDisabled) { "Disabled by Microsoft ($msStatus)" }
            elseif ($isUnowned) { 'No owner and no sponsor assigned' }
            else { 'Inventory - review business purpose and scope' }

            $managers = @($b.managerApplications)
            $agentCount = @($agents | Where-Object { "$($_.agentIdentityBlueprintId)" -eq "$($b.appId)" }).Count

            $rows.Add([PSCustomObject]@{
                    Name  = if (-not [string]::IsNullOrWhiteSpace($b.displayName)) { $b.displayName } else { "Agent Blueprint $($b.id)" }
                    Prop  = [PSCustomObject]@{
                        'Issue'                     = $issue
                        'ObjectType'                = 'AgentIdentityBlueprint'
                        'ObjectId'                  = [string]$b.id
                        'AppId'                     = if (-not [string]::IsNullOrWhiteSpace($b.appId)) { [string]$b.appId } else { 'Unknown' }
                        'AgentIdentitiesFromThis'   = [string]$agentCount
                        'DisabledByMicrosoftStatus' = $msStatus
                        'Owners'                    = if ($owners.Count -gt 0) { ($owners -join ', ') } else { 'None' }
                        'Sponsors'                  = if ($sponsors.Count -gt 0) { ($sponsors -join ', ') } else { 'None' }
                        'ManagerApplications'       = if ($managers.Count -gt 0) { ($managers -join ', ') } else { 'None' }
                        'SignInAudience'            = if (-not [string]::IsNullOrWhiteSpace($b.signInAudience)) { [string]$b.signInAudience } else { 'Unknown' }
                        'PublisherDomain'           = if (-not [string]::IsNullOrWhiteSpace($b.publisherDomain)) { [string]$b.publisherDomain } else { 'Unknown' }
                        'CreatedDateTime'           = if ($null -ne $b.createdDateTime) { [string]$b.createdDateTime } else { 'Unknown' }
                        'Recommendation'            = if ($isMsDisabled) { 'Microsoft disabled this agent identity blueprint for suspicious, abusive, or malicious activity, or for a Microsoft Services Agreement violation. Investigate immediately and remove it if it is not legitimate.' }
                        elseif ($isUnowned) { 'Assign an accountable owner and sponsor to this blueprint. Sponsors authorize and manage the lifecycle of every agent identity created from it.' }
                        else { 'Confirm the blueprint is intended, that its manager applications are the expected Microsoft first-party applications, and that the permissions it preauthorizes to inheriting agents are least privilege.' }
                    }
                    State = ''
                })
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
            if ($disabledCount -gt 0) {
            }
            elseif ($unownedCount -gt 0) {
            }
            else {
                Return $null
            }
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

Return Inspect-AgentIdentities
