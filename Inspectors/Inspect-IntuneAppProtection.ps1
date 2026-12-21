$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$path = @($global:deliverables_path)

Function Inspect-IntuneAppProtection {
    Try {
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Intune Plan 1' -Catalog @(Get-TenantLicenseCatalogCached)

        $results = [System.Collections.Generic.List[Object]]::new()

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Intune App Protection Policies'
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
            $iosPolicies = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/deviceAppManagement/iosManagedAppProtections").Value

            $androidPolicies = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/deviceAppManagement/androidManagedAppProtections").Value

            $windowsPolicies = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/deviceAppManagement/windowsManagedAppProtections").Value

            $defaultPolicies = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/deviceAppManagement/defaultManagedAppProtections").Value

            $policies = [System.Collections.Generic.List[Object]]::new()

            If ($iosPolicies) {
                $policies.AddRange($iosPolicies)
            }
            If ($androidPolicies) {
                $policies.AddRange($androidPolicies)
            }
            If ($windowsPolicies) {
                $policies.AddRange($windowsPolicies)
            }
            If ($defaultPolicies) {
                $policies.AddRange($defaultPolicies)
            }

            If (($policies | Measure-Object).count -ne 0) {
                $path = New-Item -ItemType Directory -Force -Path (Join-Path (Join-Path $path 'Intune') 'App-Protection-Policies')
                ForEach ($policy in $policies) {
                    $outputName = $policy.Name

                    $pattern = '[\\\[\]\{\}/():;\*\"#<>\$&+!`|=\?@\s'']'

                    $outputName = $outputName -replace $pattern, '-'

                    $policy | ConvertTo-Json -Depth 10 | Out-File -LiteralPath (Join-Path $path "$($outputName)_App-Protection-Policy.json")

                    $result = [PSCustomObject]@{
                        Name  = $policy.displayName
                        Prop  = [PSCustomObject]@{
                            CreationDate = $policy.createdDateTime
                            ModifiedDate = $policy.lastModifiedDateTime
                            isAssigned   = $policy.isAssigned
                        }
                        State = ''
                    }

                    $results.Add($result)
                }

                If ($results.Count -gt 0) {
                    Return $null
                }
            }
            Else {
                $finding.AffectedObjects = "No App Protection Policies Found"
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

Return Inspect-IntuneAppProtection
