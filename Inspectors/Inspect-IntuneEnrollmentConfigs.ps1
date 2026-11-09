$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-IntuneEnrollmentConfigs {
    Try {
        $Licenses = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans

        $licensed = $Licenses.servicePlanName | Where-Object { $_ -match 'Intune' }

        If ((($licensed | Measure-Object).Count -gt 1) -and (($licensed -match "intune") -and ($licensed -ne "INTUNE_O365"))) {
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

            If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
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

Return Inspect-IntuneEnrollmentConfigs
