$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-IntuneCompliancePolicies {
    Try {
        $Licenses = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans

        $licensed = $Licenses.servicePlanName | Where-Object { $_ -match 'Intune' }

        $results = [System.Collections.Generic.List[Object]]::new()

        If ((($licensed | Measure-Object).Count -gt 1) -and (($licensed -match "intune") -and ($licensed -ne "INTUNE_O365"))) {
            $compliancePolicies = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/deviceManagement/deviceCompliancePolicies").Value

            <# $iosPolicies = $compliancePolicies | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.iosCompliancePolicy' }

            $androidPolicies = $compliancePolicies | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.androidCompliancePolicy' }

            $windowsPolicies = $compliancePolicies | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.windows10CompliancePolicy' }

            $macOSPolicies = $compliancePolicies | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.macOSCompliancePolicy' } #>

            #$policies = @($iosPolicies, $androidPolicies, $windowsPolicies, $macOSPolicies)

            If ($compliancePolicies.count -ne 0) {
                $path = New-Item -ItemType Directory -Force -Path (Join-Path (Join-Path $path 'Intune') 'Compliance-Policies')

                ForEach ($policy in $compliancePolicies) {
                    $assignments = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/deviceManagement/deviceCompliancePolicies/$($policy.id)/assignments").Value

                    If ($policy.'@odata.type' -eq '#microsoft.graph.iosCompliancePolicy') {
                        $policyType = 'iOS'
                    }
                    If ($policy.'@odata.type' -eq '#microsoft.graph.androidCompliancePolicy') {
                        $policyType = 'Android Device Admin (Legacy)'
                    }
                    If ($policy.'@odata.type' -eq '#microsoft.graph.aospDeviceOwnerCompliancePolicy') {
                        $policyType = 'Android AOSP (Legacy)'
                    }
                    If ($policy.'@odata.type' -eq '#microsoft.graph.androidWorkProfileCompliancePolicy') {
                        $policyType = 'Android Enterprise Work Profile (Personal Devices)'
                    }
                    If ($policy.'@odata.type' -eq '#microsoft.graph.androidDeviceOwnerCompliancePolicy') {
                        $policyType = 'Android Enterprise Fully Managed (Company-owned Devices)'
                    }
                    If ($policy.'@odata.type' -eq '#microsoft.graph.windows10CompliancePolicy') {
                        $policyType = 'Windows'
                    }
                    If ($policy.'@odata.type' -eq '#microsoft.graph.macOSCompliancePolicy') {
                        $policyType = 'MacOS'
                    }
                    
                    $assigned = [System.Collections.Generic.List[Object]]::new()

                    ForEach ($assignment in $assignments) {
                        If ($assignment.target.'@odata.type' -eq '#microsoft.graph.allLicensedUsersAssignmentTarget') {
                            $assigned.Add('All Users')
                        }
                        If ($assignment.target.'@odata.type' -eq '#microsoft.graph.allLicensedUsersAssignmentTarget') {
                            $assigned.Add('All Devices')
                        }
                        If ($assignment.target.'@odata.type' -eq '#microsoft.graph.groupAssignmentTarget') {
                            Try {
                                $groupName = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/groups/$($assignment.target.groupId)" -ErrorAction Stop).displayName
                            }
                            Catch {
                                $groupName = "Group ID: $($assignment.target.groupId)"
                            }
                            $assigned.Add($groupName)
                        }
                    }

                    $invalidChars = [System.IO.Path]::GetInvalidFileNameChars()

                    # Replace each invalid character with underscore
                    $safeName = $policy.Name
                    foreach ($char in $invalidChars) {
                        $safeName = $safeName -replace [regex]::Escape($char), '_'
                    }

                    $policy | ConvertTo-Json -Depth 10 | Out-File -LiteralPath (Join-Path $path "$($safeName)_Compliance-Policy.json")

                    $result = [PSCustomObject]@{
                        Name  = $policy.displayName
                        Prop  = [PSCustomObject]@{
                            PolicyType   = $policyType
                            CreationDate = $policy.createdDateTime
                            ModifiedDate = $policy.lastModifiedDateTime
                            isAssigned   = $assigned
                        }
                        State = ''
                    }

                    $results.Add($result)
                }

                $finding.AffectedObjects = $results
            }
            Else {
                $finding.AffectedObjects = "No Compliance Policies Found"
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

return Inspect-IntuneCompliancePolicies
