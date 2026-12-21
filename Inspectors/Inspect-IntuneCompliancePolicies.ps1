$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$path = @($global:deliverables_path)

Function Inspect-IntuneCompliancePolicies {
    Try {
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Intune Plan 1' -Catalog @(Get-TenantLicenseCatalogCached)

        $results = [System.Collections.Generic.List[Object]]::new()

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Intune Device Compliance Policies'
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
                            $errorMark = $Error.Count
                            Try {
                                $groupName = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/groups/$($assignment.target.groupId)" -ErrorAction Stop).displayName
                            }
                            Catch {
                                $groupName = "Group ID: $($assignment.target.groupId)"
                                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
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

                Return $null
            }
            Else {
                $finding.AffectedObjects = "No Compliance Policies Found"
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

return Inspect-IntuneCompliancePolicies
