$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-CAPolicies_AdminPortalsProtection {
    Try {
        # Skip if Security Defaults is enforced - that case is covered by Inspect-SecureDefaultsEnabled / Inspect-DangerousDefaults.
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Recommendation'  = "Acquire $('Microsoft Entra ID P1') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
            Return $finding
        }
        $errorMark = $Error.Count
        Try {
            $secureDefaults = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/policies/identitySecurityDefaultsEnforcementPolicy"
            if ($secureDefaults.isEnabled -eq $true) {
                Return $null
            }
        }
        Catch {
            # Fall through - proceed with CA evaluation if we can't read this.
            Write-Warning "Inspect-CAPolicies_AdminPortalsProtection: Invoke-GraphRequest failed - $($_.Exception.Message)"
            Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        $policies = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/policies/conditionalAccessPolicies").Value

        $enabledTargeting = @($policies | Where-Object {
                $_.state -eq 'enabled' -and
                ($_.conditions.applications.includeApplications -contains 'MicrosoftAdminPortals')
            })

        # If no enabled policy targets MicrosoftAdminPortals at all, defer to Inspect-DangerousDefaults.
        if ($enabledTargeting.Count -eq 0) {
            Return $null
        }

        $weakRows = [System.Collections.Generic.List[Object]]::new()

        foreach ($p in $enabledTargeting) {
            $builtIn = @($p.grantControls.builtInControls)
            $hasMfa          = $builtIn -contains 'mfa'
            $hasCompliant    = $builtIn -contains 'compliantDevice'
            $hasDomainJoined = $builtIn -contains 'domainJoinedDevice'
            $hasAuthStrength = -not [string]::IsNullOrEmpty($p.grantControls.authenticationStrength.id)

            if ($hasMfa -or $hasCompliant -or $hasDomainJoined -or $hasAuthStrength) {
                continue
            }

            $weakRows.Add([PSCustomObject]@{
                    Name  = $p.displayName
                    Prop  = [PSCustomObject]@{
                        'PolicyId'         = $p.id
                        'State'            = $p.state
                        'IncludeApps'      = (@($p.conditions.applications.includeApplications) -join ', ')
                        'IncludedUsers'    = (@($p.conditions.users.includeUsers) -join ', ')
                        'IncludedRoles'    = (@($p.conditions.users.includeRoles) -join ', ')
                        'IncludedGroups'   = (@($p.conditions.users.includeGroups) -join ', ')
                        'BuiltInControls'  = if ($builtIn.Count -eq 0) { 'None' } else { ($builtIn -join ', ') }
                        'AuthStrengthId'   = if ($hasAuthStrength) { $p.grantControls.authenticationStrength.id } else { 'None' }
                        'GrantOperator'    = if ([string]::IsNullOrEmpty($p.grantControls.operator)) { 'None' } else { $p.grantControls.operator }
                        'Recommendation'   = 'Add MFA, compliant device, domain-joined device, or an authentication strength to this policy''s grant controls.'
                    }
                    State = ''
                })
        }

        if ($weakRows.Count -gt 0) {
            $finding.AffectedObjects = $weakRows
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

Return Inspect-CAPolicies_AdminPortalsProtection
