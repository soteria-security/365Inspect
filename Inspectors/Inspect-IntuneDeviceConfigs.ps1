$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$path = @($global:deliverables_path)

Function Inspect-IntuneDeviceConfigs {
    Try {
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Intune Plan 1' -Catalog @(Get-TenantLicenseCatalogCached)

        $results = [System.Collections.ArrayList]::new()

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Intune Device Configuration Policies'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Intune Plan 1'
                        'Recommendation'  = 'Acquire Microsoft Intune Plan 1 (standalone or via Microsoft 365 E3/E5 or EMS) to enable this capability.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Intune Plan 1'
            Return $finding
        }

        If ($licensed) {
            $policies = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/deviceManagement/deviceConfigurations").Value

            If (($policies | Measure-Object).count -ne 0) {
                $path = New-Item -ItemType Directory -Force -Path (Join-Path (Join-Path $path 'Intune') 'Device-Configuration-Policies')

                ForEach ($policy in $policies) {
                    $assignment = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/deviceManagement/deviceConfigurations/$($policy.id)/assignments" -ErrorAction Stop).Value

                    $result = [PSCustomObject]@{
                        Name  = $policy.displayName
                        Prop  = [PSCustomObject]@{
                            CreationDate = $policy.createdDateTime
                            ModifiedDate = $policy.lastModifiedDateTime
                            isAssigned   = ''
                        }
                        State = ''
                    }

                    If (-NOT [string]::IsNullOrEmpty($assignment)) {
                        $result.Prop.isAssigned = $true

                        $assignmentDetails = [PSCustomObject]@{
                            Target         = $assignment.target.'@odata.type'
                            SourcePolicyID = $assignment.sourceId

                        }

                        If ($assignment.target.'@odata.type' -eq '#microsoft.graph.groupAssignmentTarget') {
                            $groups = [System.Collections.ArrayList]::new()
                            ForEach ($groupId in $assignment.target.groupIds) {
                                $group = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/groups/$groupId").displayName
                            
                                $groups.Add($group) | Out-Null
                            }
                            
                            $assignmentDetails | Add-Member -MemberType NoteProperty -name GroupName -Value $groups
                        }

                        If ($assignment.target.deviceAndAppManagementAssignmentFilterType -ne 'none') {
                            $filter = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/deviceManagement/assignmentFilters/$($assignment.target.deviceAndAppManagementAssignmentFilterId)")

                            $filterDetails = [PSCustomObject]@{
                                Name           = $filter.displayName
                                ID             = $filter.id
                                FilterTarget   = $filter.assignmentFilterManagementType
                                PlatformTarget = $filter.platform
                                FilterRule     = $filter.rule
                            }

                            $assignmentDetails | Add-Member -MemberType NoteProperty -name AssignmentFilter -Value $filterDetails
                        }

                        $result.Prop | Add-Member -MemberType NoteProperty -name AssignmentDetails -Value $assignmentDetails 
                    }
                    Else {
                        $result.Prop.isAssigned = $false
                    }

                    $results.Add($result) | Out-Null

                    $invalidChars = [System.IO.Path]::GetInvalidFileNameChars()

                    $safeName = [string]$policy.DisplayName
                    foreach ($char in $invalidChars) {
                        $safeName = $safeName -replace [regex]::Escape($char), '_'
                    }
                    $safeName = $safeName.Trim().TrimEnd('.', ' ')
                    If ([string]::IsNullOrWhiteSpace($safeName)) { $safeName = [string]$policy.id }
                    If ($safeName.Length -gt 80) { $safeName = $safeName.Substring(0, 80).TrimEnd('.', ' ') }

                    $exportMark = $Error.Count
                    Try {
                        $result | ConvertTo-Json -Depth 10 | Out-File -LiteralPath (Join-Path $path "$($safeName)_Device-Configuration-Policy_Overview.json") -ErrorAction Stop
                        $policy | ConvertTo-Json -Depth 10 | Out-File -LiteralPath (Join-Path $path "$($safeName)_Device-Configuration-Policy.json") -ErrorAction Stop
                    }
                    Catch {
                        Write-Warning "Inspect-IntuneDeviceConfigs: could not write the artefact for policy '$($policy.displayName)' - $($_.Exception.Message). The finding is unaffected."
                        While ($Error.Count -gt $exportMark) { $Error.RemoveAt(0) }
                    }
                }

                Return $null
            }
            Else {
                $finding.AffectedObjects.Add("No Device Configuration Policies Found") | Out-Null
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

Return Inspect-IntuneDeviceConfigs
