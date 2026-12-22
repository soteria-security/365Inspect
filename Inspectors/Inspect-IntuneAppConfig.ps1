$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$path = @($global:deliverables_path)

Function Inspect-IntuneAppConfig {
    Try {
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Intune Plan 1' -Catalog @(Get-TenantLicenseCatalogCached)

        $results = [System.Collections.ArrayList]::new()

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Intune App Configuration Policies'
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
            $policies = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/deviceAppManagement/targetedManagedAppConfigurations").Value

            If ($policies.count -ne 0) {
                $path = New-Item -ItemType Directory -Force -Path (Join-Path (Join-Path $global:deliverables_path 'Intune') 'App-Config-Policies')
                ForEach ($policy in $policies) {
                    $result = [PSCustomObject]@{
                        Name  = $policy.DisplayName
                        Prop  = [PSCustomObject]@{
                            CreationDate = $policy.createdDateTime
                            ModifiedDate = $policy.lastModifiedDateTime
                            isAssigned   = $policy.isAssigned
                        }
                        State = ''
                    }

                    $export = [PSCustomObject]@{
                        Name  = $policy.DisplayName
                        Prop  = [PSCustomObject]@{
                            CreationDate = $policy.createdDateTime
                            ModifiedDate = $policy.lastModifiedDateTime
                            isAssigned   = $policy.isAssigned
                        }
                        State = ''
                    }

                    $apps = [System.Collections.ArrayList]::new()

                    $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/deviceAppManagement/targetedManagedAppConfigurations/$($policy.id)/apps")

                    $apps.AddRange($query.Value) | Out-Null

                    if ($query.'@odata.nextlink') {
                        $errorMark = $Error.Count
                        Try {
                            $request = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')" )
                        }
                        Catch {
                            If ($_.Exception.Message -match "(429)") {
                                Start-Sleep -Seconds 5
                                $request = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')" )
                                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                            }
                            Else { Throw }
                        }
                        $apps.AddRange($request.Value) | Out-Null
                        while ($null -ne $request.'@odata.nextlink') {
                            $errorMark2 = $Error.Count
                            Try {
                                $request = (Invoke-GraphRequest -Method GET -Uri "$($request.'@odata.nextlink')" )
                            }
                            Catch {
                                If ($_.Exception.Message -match "(429)") {
                                    Start-Sleep -Seconds 5
                                    $request = (Invoke-GraphRequest -Method GET -Uri "$($request.'@odata.nextlink')" )
                                    While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
                                }
                                Else { Throw }
                            }
                            $apps.AddRange($request.Value) | Out-Null
                        }
                    }

                    $i = 0
                    foreach ($app in $apps) {
                        $i ++
                        $export.Prop | Add-Member -MemberType NoteProperty -name ID$i -value $app.id -ErrorAction SilentlyContinue
                        $export.Prop | Add-Member -MemberType NoteProperty -name BundleID$i -value $app.mobileAppIdentifier.bundleId -ErrorAction SilentlyContinue
                    }

                    $x = 0
                    If ($policy.customSettings) {
                        $settings = $policy.customSettings

                        foreach ($setting in $settings) {
                            $x ++
                            $export.Prop | Add-Member -MemberType NoteProperty -name CustomSetting$x -value $setting.Name -ErrorAction SilentlyContinue
                            $export.Prop | Add-Member -MemberType NoteProperty -name SettingValue$x -value $setting.value -ErrorAction SilentlyContinue
                        }
                    }

                    $outputName = $export.Name

                    $pattern = '[\\\[\]\{\}/():;\*\"#<>\$&+!`|=\?@\s'']'

                    $outputName = $outputName -replace $pattern, '-'

                    $export | ConvertTo-Json | Out-File -LiteralPath (Join-Path $path "$($outputName)_App-Configuration-Policy.json")

                    $results.Add($result) | Out-Null
                }
            }
        }

        If ($results) {
            $finding.AffectedObjects.Add($results) | Out-Null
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

Return Inspect-IntuneAppConfig
