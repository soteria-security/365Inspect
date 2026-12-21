$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$path = @($global:deliverables_path)

Function Inspect-IntuneEnrollmentConfigs {
    Try {
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Intune Plan 1' -Catalog @(Get-TenantLicenseCatalogCached)

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Intune Device Enrollment Policies'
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
            $path = New-Item -ItemType Directory -Force -Path (Join-Path $path 'Intune')

            $policies = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/deviceManagement/deviceEnrollmentConfigurations").Value

            $policies | ForEach-Object {

                $invalidChars = [System.IO.Path]::GetInvalidFileNameChars()

                # Replace each invalid character with underscore
                $safeName = $_.displayName
                foreach ($char in $invalidChars) {
                    $safeName = $safeName -replace [regex]::Escape($char), '_'
                }

                $_ | ConvertTo-Json -Depth 10 | Out-File -LiteralPath (Join-Path $path "$($safeName)_Device-Enrollment-Policy.json")
            }

            $results = [System.Collections.Generic.List[Object]]::new()

            $platforms = @("windowsMobile", "ios", "android", "windows", "macOS", "mac", "windowsHomeSku", "androidForWork")

            Foreach ($platform in $platforms) {
                $restriction = "$($platform)Restriction"

                $settings = $policies | Where-Object { $_.'@odata.type' -eq "#microsoft.graph.deviceEnrollmentPlatformRestrictionsConfiguration" } | Select-Object $restriction

                ForEach ($setting in $settings) {
                    $result = [PSCustomObject]@{
                        Name  = $setting.PSObject.Properties.Name
                        Prop  = [PSCustomObject]@{

                        }
                        State = ''
                    }

                    $details = $setting.$restriction.GetEnumerator() | Where-Object { -NOT [string]::IsNullOrEmpty($_.Value) }

                    foreach ($detail in $details) {
                        $result.Prop | Add-Member -MemberType NoteProperty -Name $detail.Key -Value ($detail.Value -join ',')
                    }

                    $results.Add($result)
                }
            }

            $finding.AffectedObjects = $results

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

Return Inspect-IntuneEnrollmentConfigs
