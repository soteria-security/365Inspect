$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-ExternalDeviceTrust {
    Try {
        <#
            Finish inspector for trusting external tenant's MFA configuration to satisfy MFA claims in current tenant.
        #>
        $complaintDeviceTrusted = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/crossTenantAccessPolicy/default").inboundTrust.isCompliantDeviceAccepted
        $hybridDeviceTrusted = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/crossTenantAccessPolicy/default").inboundTrust.isHybridAzureADJoinedDeviceAccepted

        $results = [System.Collections.Generic.List[Object]]::new()

        If ($complaintDeviceTrusted) {
            $results.Add("Devices Marked Compliant by External Sources are Trusted by the Tenant")
        }
        If ($hybridDeviceTrusted) {
            $results.Add("External Hybrid-Domain Joined Devices are Trusted by the Tenant")
        }

        If ($results) {
            $finding.AffectedObjects = $results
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

Return Inspect-ExternalDeviceTrust
