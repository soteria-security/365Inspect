$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-SPOContainerLabelOversharing {
    Try {
        [string]$clientID   = (Get-MgContext).ClientId
        [string]$thumbprint = (Get-MgContext).CertificateThumbprint
        [string]$org        = "$(@($global:tenantDomain))"
        $org_name           = ($org -split '\.onmicrosoft\.com')[0]

        Connect-PnPOnline -Url "https://$org_name-admin.sharepoint.com" `
            -ClientId $clientID -Thumbprint $thumbprint -Tenant $org | Out-Null

        # Build a display-name map for sensitivity label GUIDs.
        $labelMap = @{}
        Try {
            $labelsResponse = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/informationProtection/policy/labels"
            Foreach ($label in $labelsResponse.value) {
                $labelMap[$label.id] = $label.name
            }
        }
        Catch {
            Write-Warning "Inspect-SPOContainerLabelOversharing: Sensitivity label lookup failed — $($_.Exception.Message). GUIDs will be reported instead of display names."
        }

        $emptyGuid = '00000000-0000-0000-0000-000000000000'

        $WarningPreference = 'SilentlyContinue'
        $sites = Get-PnPTenantSite -IncludeOneDriveSites:$false -Detailed
        $WarningPreference = 'Continue'

        Foreach ($site in $sites) {
            $labelGuid = $site.SensitivityLabel
            If ([string]::IsNullOrEmpty($labelGuid) -or $labelGuid.ToString() -eq $emptyGuid) { continue }
            If ($site.SharingCapability -eq 'Disabled') { continue }

            $labelName = $labelMap[$labelGuid.ToString()]
            If (-not $labelName) { $labelName = $labelGuid.ToString() }

            $finding.AffectedObjects.Add(
                [PSCustomObject]@{
                    Name  = $site.Title
                    Prop  = [PSCustomObject]@{
                        'Site URL'          = $site.Url
                        'Container Label'   = $labelName
                        'SharingCapability' = [string]$site.SharingCapability
                    }
                    State = ''
                }
            ) | Out-Null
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

Return Inspect-SPOContainerLabelOversharing
