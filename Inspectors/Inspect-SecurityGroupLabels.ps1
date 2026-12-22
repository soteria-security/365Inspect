$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

. (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseError.ps1')

Function Inspect-SecurityGroupLabels {
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Sensitivity labels on cloud security groups require Microsoft Entra ID P1'
                    Prop  = [PSCustomObject]@{
                        'Requirement' = 'At least one active Microsoft Entra ID P1 licence must exist in the organization before this feature can be configured.'
                        'Effect'      = 'No assessment of labelled cloud security groups was performed.'
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
            Return $finding
        }

        Function Get-LabelGroupCollection {
            Param([string]$Uri)
            $items = [System.Collections.Generic.List[Object]]::new()
            $query = (Invoke-GraphRequest -Method GET -Uri $Uri)
            if ($null -ne $query.Value) { $items.AddRange($query.Value) }
            while ($null -ne $query.'@odata.nextlink') {
                $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
                if ($null -ne $query.Value) { $items.AddRange($query.Value) }
            }
            return $items
        }

        $mipLabelsEnabled = $null
        $securitySettingPresent = $false
        $errorMark = $Error.Count
        Try {
            $settings = @(Get-LabelGroupCollection -Uri "https://$($global:graphURI)/v1.0/groupSettings")
            $securitySetting = @($settings | Where-Object { "$($_.displayName)" -eq 'Group.Security' })[0]
            If ($null -ne $securitySetting) {
                $securitySettingPresent = $true
                $value = @($securitySetting.values | Where-Object { "$($_.name)" -eq 'EnableMIPLabels' })[0]
                If ($null -ne $value) { $mipLabelsEnabled = ("$($value.value)" -eq 'True') }
            }
        }
        Catch {
            $securitySettingPresent = $false
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        $select = 'id,displayName,securityEnabled,mailEnabled,groupTypes,onPremisesSyncEnabled,assignedLabels,membershipRule,visibility'
        $groups = @(Get-LabelGroupCollection -Uri "https://$($global:graphURI)/v1.0/groups?`$select=$select&`$top=100")

        $cloudSecurityGroups = @($groups | Where-Object {
                $types = @($_.groupTypes)
                $_.securityEnabled -eq $true -and
                $_.mailEnabled -ne $true -and
                $_.onPremisesSyncEnabled -ne $true -and
                ($types -notcontains 'Unified') -and
                ($types -notcontains 'DynamicMembership')
            })

        $labelled = @($cloudSecurityGroups | Where-Object { @($_.assignedLabels).Count -gt 0 })

        If ($labelled.Count -eq 0) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()
        $groupsWithGuests = 0

        foreach ($group in $labelled) {
            $labelNames = @($group.assignedLabels | ForEach-Object {
                    if ([string]::IsNullOrWhiteSpace("$($_.displayName)")) { "$($_.labelId)" } else { "$($_.displayName)" }
                })

            $guests = @()
            $errorMark2 = $Error.Count
            Try {
                $members = @(Get-LabelGroupCollection -Uri "https://$($global:graphURI)/v1.0/groups/$($group.id)/members/microsoft.graph.user?`$select=id,userPrincipalName,userType&`$top=999")
                $guests = @($members | Where-Object { "$($_.userType)" -eq 'Guest' })
            }
            Catch {
                $rows.Add([PSCustomObject]@{
                        Name  = "Coverage gap: membership of '$($group.displayName)' could not be read"
                        Prop  = [PSCustomObject]@{
                            'Detail' = "$($_.Exception.Message)"
                            'Effect' = 'Guest drift for this labelled group was not evaluated.'
                        }
                        State = ''
                    }) | Out-Null
                While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
                continue
            }

            If ($guests.Count -gt 0) { $groupsWithGuests++ }

            $rows.Add([PSCustomObject]@{
                    Name  = "$($group.displayName)"
                    Prop  = [PSCustomObject]@{
                        'Group ID'              = "$($group.id)"
                        'Assigned Labels'       = ($labelNames -join ', ')
                        'Guest Members Present' = "$($guests.Count)"
                        'Guest Members'         = if ($guests.Count -gt 0) { (@($guests | Select-Object -First 20 | ForEach-Object { "$($_.userPrincipalName)" }) -join ', ') } else { 'None' }
                        'Visibility'            = "$($group.visibility)"
                        'Label Enforcement'     = if ($mipLabelsEnabled -eq $true) { 'EnableMIPLabels is True on the Group.Security directory setting.' }
                        elseif ($mipLabelsEnabled -eq $false) { 'EnableMIPLabels is False on the Group.Security directory setting, so any label present is unenforced rather than absent.' }
                        elseif ($securitySettingPresent) { 'The Group.Security directory setting exists but EnableMIPLabels was not returned.' }
                        else { 'No Group.Security directory setting exists in this tenant, so label enforcement for cloud security groups has not been enabled.' }
                        'Reversibility'         = 'Microsoft documents that labels on cloud security groups are immutable once applied. Correcting a wrong label requires creating a replacement group and re-adding the members.'
                    }
                    State = ''
                }) | Out-Null
        }

        If ($rows.Count -eq 0) { Return $null }

        $finding.AffectedObjects = $rows

        Return $finding
    }
    Catch {
        If (Test-LicenseBlockedError -ErrorRecord $_) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Sensitivity labels on cloud security groups are not available to this tenant'
                    Prop  = [PSCustomObject]@{ 'Detail' = "$($_.Exception.Message)" }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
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

Return Inspect-SecurityGroupLabels
