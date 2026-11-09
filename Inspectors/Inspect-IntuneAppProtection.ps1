$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)


Function Inspect-IntuneAppProtection {
    Try {
        $Licenses = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans

        $licensed = $Licenses.servicePlanName | Where-Object { $_ -match 'Intune' }

        $results = [System.Collections.Generic.List[Object]]::new()

        If ((($licensed | Measure-Object).Count -gt 1) -and (($licensed -match "intune") -and ($licensed -ne "INTUNE_O365"))) {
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
                    $finding.AffectedObjects = $results
                }
            }
            Else {
                $finding.AffectedObjects = "No App Protection Policies Found"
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

Return Inspect-IntuneAppProtection
