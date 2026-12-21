$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-CloudPCs {
    Try {
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Intune Plan 1 and Windows 365' -Catalog @(Get-TenantLicenseCatalogCached)

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Intune Plan 1 and Windows 365'
                        'Recommendation'  = "Acquire $('Microsoft Intune Plan 1 and Windows 365') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Intune Plan 1 and Windows 365'
            Return $finding
        }

        If ($licensed) {
            $results = [System.Collections.Generic.List[Object]]::new()

            $cloudPCs = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/deviceManagement/virtualEndpoint/cloudPCs").value

            ForEach ($cloudPC in $cloudPCs) {
                $result = [PSCustomObject]@{
                    Name  = $cloudPC.displayName
                    Prop  = [PSCustomObject]@{
                        ManagedDeviceName  = $cloudPC.managedDeviceName
                        User               = $cloudPC.userPrincipalName
                        ProvisioningPolicy = $cloudPC.provisioningPolicyName
                        Status             = $cloudPC.status
                        ProvisioningType   = $cloudPC.provisioningType
                    }
                    State = ''
                }

                $results.Add($result)
            }
        }

        $finding.AffectedObjects = $results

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

return Inspect-CloudPCs
