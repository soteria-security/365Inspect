$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-SharepointExternalSharing {
    Try {
        $tenant = Get-PnPTenant
        $restrictedSharing = $tenant.SharingAllowedDomainList
        $tenantLabel = $(@(($global:tenantDomain -split '.onmicrosoft.com')[0]))

        Function Get-CapabilityLabel {
            Param([string]$Capability)
            Switch ($Capability) {
                'ExternalUserAndGuestSharing'     { Return 'ExternalUserAndGuestSharing (Anyone)' }
                'ExternalUserSharingOnly'         { Return 'ExternalUserSharingOnly (New and Existing Guests)' }
                'ExistingExternalUserSharingOnly' { Return 'ExistingExternalUserSharingOnly (Existing Guests)' }
                Default                            { Return $Capability }
            }
        }

        $scopes = @(
            @{ Name = 'Tenant-wide'; Capability = [string]$tenant.SharingCapability }
            @{ Name = 'SharePoint sites'; Capability = [string]$tenant.CoreSharingCapability }
            @{ Name = 'OneDrive'; Capability = [string]$tenant.OneDriveSharingCapability }
        )

        $rows = [System.Collections.Generic.List[Object]]::new()

        $active = @($scopes | Where-Object { (-not [string]::IsNullOrWhiteSpace($_.Capability)) -and ($_.Capability -ne 'Disabled') })

        ForEach ($group in ($active | Group-Object { $_.Capability })) {
            $prop = [ordered]@{
                Scope             = ($group.Group.Name) -join ', '
                SharingCapability = Get-CapabilityLabel -Capability $group.Name
            }
            If ($restrictedSharing) { $prop['AllowedDomains'] = $($restrictedSharing -join ",") }

            $rows.Add([PSCustomObject]@{
                    Name  = $tenantLabel
                    Prop  = [PSCustomObject]$prop
                    State = ''
                })
        }

        If ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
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
        Return $null
    }
}

return Inspect-SharepointExternalSharing
