$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-IntuneDeviceConfigs {
    Try {
        $Licenses = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans

        $licensed = $Licenses.servicePlanName | Where-Object { $_ -match 'Intune' }

        $results = [System.Collections.ArrayList]::new()

        If ((($licensed | Measure-Object).Count -gt 1) -and (($licensed -match "intune") -and ($licensed -ne "INTUNE_O365"))) {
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

                    # Replace each invalid character with underscore
                    $safeName = $policy.DisplayName
                    foreach ($char in $invalidChars) {
                        $safeName = $safeName -replace [regex]::Escape($char), '_'
                    }

                    $result | ConvertTo-Json -Depth 10 | Out-File -LiteralPath (Join-Path $path "$($safeName)_Device-Configuration-Policy_Overview.json")
                    $policy | ConvertTo-Json -Depth 10 | Out-File -LiteralPath (Join-Path $path "$($safeName)_Device-Configuration-Policy.json")
                }

                $finding.AffectedObjects.AddRange([object[]]@($results)) | Out-Null
            }
            Else {
                $finding.AffectedObjects.Add("No Device Configuration Policies Found") | Out-Null
            }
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

Return Inspect-IntuneDeviceConfigs
