$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-AutomaticInvitationAcceptance {
    Try {
        $results = [System.Collections.Generic.List[Object]]::new()

        $partners = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/crossTenantAccessPolicy/partners").value

        ForEach ($partner in $partners) {
            $inboundAuto = $partner.automaticUserConsentSettings.inboundAllowed -eq $true
            $outboundAuto = $partner.automaticUserConsentSettings.outboundAllowed -eq $true

            If (-NOT ($inboundAuto -or $outboundAuto)) {
                Continue
            }

            $tenantId = $partner.tenantId

            $externalTenant = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/tenantRelationships/findTenantInformationByTenantId(tenantId='$tenantId')"

            $result = [PSCustomObject]@{
                Name                 = $externalTenant.displayName
                Domain               = $externalTenant.defaultDomainName
                TenantID             = $tenantId
                AutoAcceptInvitation = [PSCustomObject]@{
                    Inbound  = $partner.automaticUserConsentSettings.inboundAllowed
                    Outbound = $partner.automaticUserConsentSettings.outboundAllowed
                }
            }

            $results.Add($result)
        }

        $finding.AffectedObjects = $results

        If ($results.Count -gt 0) {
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

Return Inspect-AutomaticInvitationAcceptance