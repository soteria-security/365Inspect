$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-AntiSpoofingPolicy {
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Defender for Office 365 Plan 1' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Defender for Office 365 Plan 1'
                        'Recommendation'  = "Acquire $('Microsoft Defender for Office 365 Plan 1') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Defender for Office 365 Plan 1'
            Return $finding
        }
        $policies = Get-AntiPhishPolicy | Where-object { $_.enabled -eq $true -and $_.Name -notmatch "Preset" }

        $presetDisabled = $false

        $errorMark = $Error.Count
        Try {
            $standardEOP = Get-EOPProtectionPolicyRule -Identity "Standard Preset Security Policy" -ErrorAction Stop
        }
        Catch {
            If ($_.Exception.Message -like "The operation couldn't be performed because object * couldn't be found") {
                $standardEOP = [PSCustomObject]@{
                    State = 'Disabled'
                }
            }
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        $errorMark2 = $Error.Count
        Try {
            $standardATP = Get-ATPProtectionPolicyRule -Identity "Standard Preset Security Policy" -ErrorAction Stop
        }
        Catch {
            If ($_.Exception.Message -like "The operation couldn't be performed because object * couldn't be found") {
                $standardATP = [PSCustomObject]@{
                    State = 'Disabled'
                }
            }
            While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
        }

        $errorMark3 = $Error.Count
        Try {
            $strictEOP = Get-EOPProtectionPolicyRule -Identity "Strict Preset Security Policy" -ErrorAction Stop
        }
        Catch {
            If ($_.Exception.Message -like "The operation couldn't be performed because object * couldn't be found") {
                $strictEOP = [PSCustomObject]@{
                    State = 'Disabled'
                }
            }
            While ($Error.Count -gt $errorMark3) { $Error.RemoveAt(0) }
        }

        $errorMark4 = $Error.Count
        Try {
            $strictATP = Get-ATPProtectionPolicyRule -Identity "Strict Preset Security Policy" -ErrorAction Stop
        }
        Catch {
            If ($_.Exception.Message -like "The operation couldn't be performed because object * couldn't be found") {
                $strictATP = [PSCustomObject]@{
                    State = 'Disabled'
                }
            }
            While ($Error.Count -gt $errorMark4) { $Error.RemoveAt(0) }
        }

        $incomplete = [System.Collections.Generic.List[Object]]::new()

        $results = [System.Collections.Generic.List[Object]]::new()

        If ($policies.Count -ne 0) {
            ForEach ($policy in $policies) {
                if (($policy.EnableSpoofIntelligence -eq $true) -and (($policy.EnableOrganizationDomainsProtection -eq $true) -or ($policy.EnableTargetedDomainsProtection -eq $true) -or ($policy.EnableTargetedUserProtection -eq $true))) {
                    $flag = $True
                }
                Else {
                    $incomplete.Add($policy)
                }
            }
        }

        If ($incomplete) {
            foreach ($policy in $incomplete) {
                $spoof = $policy.EnableSpoofIntelligence
                $allDomains = $policy.EnableOrganizationDomainsProtection
                $domain = $policy.EnableTargetedDomainsProtection
                $target = $policy.EnableTargetedUserProtection

                $message = [PSCustomObject]@{
                    Name  = $policy.Identity
                    Prop  = [PSCustomObject]@{
                        "Spoof Intelligence Enabled"              = $spoof
                        "Organization Domains Protection Enabled" = $allDomains
                        "Targeted Domains Protection Enabled"     = $domain
                        "Targeted User Protection Enabled"        = $target
                    }
                    State = ''
                }

                $results.Add($message)
            }
        }

        If ($strictATP.State -eq 'Disabled' -and $strictEOP.State -eq 'Disabled' -and $standardATP.State -EQ 'Disabled' -and $standardEOP.State -eq 'Disabled') {
            $presetDisabled = $true
        }

        $discriminator = 'IncompletePresetsActive'

        If ($incomplete -and $presetDisabled) {
            $discriminator = 'IncompleteAndPresetsDisabled'
        }

        If ($null -ne $results) {
            $finding.AffectedObjects = $results
        }

        If (@($finding.AffectedObjects).Count -gt 0) {
            If ($discriminator -in @('IncompletePresetsActive')) { Return $null }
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

Return Inspect-AntiSpoofingPolicy
