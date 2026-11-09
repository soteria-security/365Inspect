$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-AntiSpoofingPolicy {
    Try {
        $policies = Get-AntiPhishPolicy | Where-object { $_.enabled -eq $true -and $_.Name -notmatch "Preset" }

        Try {
            $standardEOP = Get-EOPProtectionPolicyRule -Identity "Standard Preset Security Policy" -ErrorAction Stop
        }
        Catch {
            If ($_.Exception.Message -like "The operation couldn't be performed because object * couldn't be found") {
                $standardEOP = [PSCustomObject]@{
                    State = 'Disabled'
                }
            }
        }

        Try {
            $standardATP = Get-ATPProtectionPolicyRule -Identity "Standard Preset Security Policy" -ErrorAction Stop
        }
        Catch {
            If ($_.Exception.Message -like "The operation couldn't be performed because object * couldn't be found") {
                $standardATP = [PSCustomObject]@{
                    State = 'Disabled'
                }
            }
        }

        Try {
            $strictEOP = Get-EOPProtectionPolicyRule -Identity "Strict Preset Security Policy" -ErrorAction Stop
        }
        Catch {
            If ($_.Exception.Message -like "The operation couldn't be performed because object * couldn't be found") {
                $strictEOP = [PSCustomObject]@{
                    State = 'Disabled'
                }
            }
        }

        Try {
            $strictATP = Get-ATPProtectionPolicyRule -Identity "Strict Preset Security Policy" -ErrorAction Stop
        }
        Catch {
            If ($_.Exception.Message -like "The operation couldn't be performed because object * couldn't be found") {
                $strictATP = [PSCustomObject]@{
                    State = 'Disabled'
                }
            }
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

        If ($null -ne $results) {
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

Return Inspect-AntiSpoofingPolicy
