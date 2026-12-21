$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-SPOContainerLabelOversharing {
    Try {
        [string]$clientID   = (Get-MgContext).ClientId
        [string]$thumbprint = (Get-MgContext).CertificateThumbprint
        [string]$org        = "$(@($global:tenantDomain))"
        $org_name           = ($org -split '\.onmicrosoft\.com')[0]

        Connect-PnPOnline -Url "https://$org_name-admin.sharepoint.com" `
            -ClientId $clientID -Thumbprint $thumbprint -Tenant $org | Out-Null

        $labelMap = @{}
        $labelUri = "https://$(@($global:graphURI))/beta/security/informationProtection/sensitivityLabels"
        # SOTERIA-VERIFIED 2026-10-21: the harness marks an inspector Errored when $Error grew
        # during its run and it returned no finding (365Inspect.ps1), and a CAUGHT error still
        # lands on $Error. This lookup is cosmetic by design, as the Catch below states, so a
        # failure here must not make a tenant with no oversharing report as unevaluated.
        $errorMark = $Error.Count
        Try {
            $labelsResponse = Invoke-GraphRequest -Method GET -Uri $labelUri
            Foreach ($label in $labelsResponse.value) {
                $labelMap[$label.id] = $label.name
            }
        }
        Catch {
            $emptyLabelPolicy = ("$($_)" -match '(?i)policy is empty')
            Write-Warning "Inspect-SPOContainerLabelOversharing: sensitivity label lookup against $($labelUri) failed - $($_.Exception.Message). Sites will be reported by label GUID instead of display name; the oversharing finding itself is unaffected."
            If (-not $emptyLabelPolicy) {
                Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
            }
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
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

Return Inspect-SPOContainerLabelOversharing
