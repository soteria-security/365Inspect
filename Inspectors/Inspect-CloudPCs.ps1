$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-CloudPCs {
    Try {
        $tenantLicense = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans

        $licensed = $false

        If ($tenantLicense.servicePlanName -like "CPC_*" -and $tenantLicense.servicePlanName -match 'Intune') {
            $licensed = $true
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

return Inspect-CloudPCs
