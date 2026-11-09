$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-OneDriveExternalSharing {
    Try {    
        $sharing_capability = (Get-PnPTenantSite -Identity "https://$(@(($global:tenantDomain -split '.onmicrosoft.com')[0]))-my.sharepoint.com").SharingCapability
        $restrictedSharing = (Get-PnPTenantSite -Identity "https://$(@(($global:tenantDomain -split '.onmicrosoft.com')[0]))-my.sharepoint.com").SharingAllowedDomainList

        If ($sharing_capability -ne "Disabled") {
            If ($sharing_capability -eq "ExternalUserAndGuestSharing") {
                $sharing_capability = "ExternalUserAndGuestSharing (Anyone)"
            }
            elseif ($sharing_capability -eq "ExternalUserSharingOnly") {
                $sharing_capability = "ExternalUserSharingOnly (New and Existing Guests)"
            }
            elseif ($sharing_capability -eq "ExistingExternalUserSharingOnly") {
                $sharing_capability = "ExistingExternalUserSharingOnly (Existing Guests)"
            }

            If ($restrictedSharing) {
                $result = [PSCustomObject]@{
                    Name  = $(@(($global:tenantDomain -split '.onmicrosoft.com')[0]))
                    Prop  = [PSCustomObject]@{
                        SharingCapability         = $sharing_capability
                        ExternalSharingRestricted = $true
                        AllowedExternalDomains    = $($restrictedSharing -join ",")
                    }
                    State = ''
                }
            }
            Else {
                $result = [PSCustomObject]@{
                    Name  = $(@(($global:tenantDomain -split '.onmicrosoft.com')[0]))
                    Prop  = [PSCustomObject]@{
                        SharingCapability         = $sharing_capability
                        ExternalSharingRestricted = $false
                    }
                    State = ''
                }
            }

            $finding.AffectedObjects = @($result)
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

return Inspect-OneDriveExternalSharing
