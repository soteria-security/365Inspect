$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$licenseError = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseError.ps1')

. $licenseError

# Shared reader for the Intune Windows configuration surface (settings catalog plus custom OMA-URI).
$intuneHelper = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Intune-Helpers.ps1')

. $intuneHelper

Function Inspect-AADLAPS {
    <#
        Windows LAPS is only in effect when three things are true at once, and this inspector
        reports on all three:

          1. The Entra tenant permits escrow
             policies/deviceRegistrationPolicy -> localAdminPassword.isEnabled
          2. An assigned Intune policy actually instructs devices to escrow
             CSP ./Device/Vendor/MSFT/LAPS/Policies/BackupDirectory
             0 = Disabled (the CSP default), 1 = Microsoft Entra ID only, 2 = Active Directory only
          3. Devices have escrowed something
             directory/deviceLocalCredentials

        Reading only (1), as this inspector did before, scores a tenant as compliant when the flag
        is on and no LAPS policy exists anywhere, which is the state in which no local administrator
        password is managed at all.

        Coverage boundary: Intune-delivered LAPS policy and the Entra tenant flag. LAPS delivered by
        Group Policy on hybrid-joined devices is not visible through Graph, and Microsoft documents
        Entra-backed and Active-Directory-backed LAPS as mutually exclusive, so on-premises LAPS is
        permanently outside this inspector's reach.
    #>
    Try {
        $intuneLicensed = Test-LicenseRequirement -Requirement 'Microsoft Intune Plan 1' -Catalog @(Get-TenantLicenseCatalogCached)

        $lapsEnabled = [bool]((Invoke-MgGraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/policies/deviceRegistrationPolicy" -ErrorAction Stop).localAdminPassword.isEnabled)

        If (-not $intuneLicensed) {
            If (-not $lapsEnabled) {
                $finding.AffectedObjects.Add([PSCustomObject]@{
                        Name  = 'Microsoft Entra LAPS'
                        Prop  = [PSCustomObject]@{
                            'Tenant setting'   = 'Local Administrator Password Solution is disabled'
                            'Remediation tier' = 'Microsoft Entra ID Free or higher; no Microsoft Intune licence is required to enable it'
                            'Coverage'         = 'The Intune policy surface was not read because the tenant is not licensed for Microsoft Intune Plan 1. The tenant-level setting above was read successfully.'
                        }
                        State = ''
                    }) | Out-Null
                Return $finding
            }
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Windows LAPS policy'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Intune Plan 1'
                        'Recommendation'  = 'Microsoft Entra LAPS is enabled on the tenant. Acquire Microsoft Intune Plan 1 or higher to read the client-side LAPS policy, or verify the backup directory through Group Policy, then re-run this inspector.'
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Intune Plan 1'
            Return $finding
        }

        $surface = Get-IntuneWindowsSurfaceSnapshot
        $rows = @(Get-IntuneLapsBackupRows -Snapshot $surface)

        # A value Intune masks cannot be resolved to a backup mode, so it is excluded from the
        # effective-value computation and reported as a coverage caveat instead. Including it would
        # let an unreadable policy resolve to 'not backing up' and raise a finding on a tenant that
        # may well be configured correctly.
        $unreadable = @($rows | Where-Object { "$($_.Mode)" -eq 'NotReadable' })
        $readable = @($rows | Where-Object { "$($_.Mode)" -ne 'NotReadable' })
        $state = Resolve-IntuneNodeState -Rows $readable -NodeLabel 'LAPS BackupDirectory' -ValueProperty 'Mode'

        # The escrow read is deferred until it can change the verdict. It needs
        # DeviceLocalCredential.ReadBasic.All, which is new to the application registration, so a
        # client that has not re-consented gets a 403. Narrowing the call to the one branch that
        # depends on it keeps that blast radius as small as the question allows.
        $escrowCount = $null
        $staleCount = $null
        $escrowBlocked = $null
        If ($lapsEnabled -and $state.EffectiveValue -eq 'EntraId') {
            # Credentials are never requested. $select carries metadata only.
            $errorMark = $Error.Count
            Try {
                $escrow = @((Invoke-IntunePagedGraph -Uri "https://$(@($global:graphURI))/v1.0/directory/deviceLocalCredentials?`$select=id,deviceName,lastBackupDateTime,refreshDateTime").Items)
                $escrowCount = $escrow.Count
                $now = (Get-Date).ToUniversalTime()
                $staleCount = @($escrow | Where-Object {
                        $refresh = Get-IntuneField -InputObject $_ -Name 'refreshDateTime'
                        $parsed = $refresh -as [datetime]
                        ($null -ne $parsed) -and ($parsed.ToUniversalTime() -lt $now)
                    }).Count
            }
            Catch {
                If ((Get-IntuneHttpStatus -ErrorRecord $_) -ne 403) { Throw }
                $escrowBlocked = "$($_.Exception.Message)"
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }
        }

        # One entry per policy or profile that writes the node, on either surface.
        ForEach ($row in ($rows | Sort-Object -Property @{ Expression = { -not $_.IsAssigned } }, PolicyName)) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "$($row.PolicyName)"
                    Prop  = [PSCustomObject]@{
                        'Surface'        = $row.Surface
                        'BackupDirectory' = $row.Mode
                        'RawValue'       = $row.RawValue
                        'Assigned'       = $row.IsAssigned
                        'TemplateId'     = $row.TemplateId
                        'MatchMethod'    = $row.MatchMethod
                    }
                    State = ''
                }) | Out-Null
        }

        $coverage = [ordered]@{
            'EntraTenantLapsEnabled'  = $lapsEnabled
            'PoliciesWritingNode'     = $rows.Count
            'AssignedPolicies'        = @($state.AssignedRows).Count
            'UnassignedPolicies'      = @($state.UnassignedRows).Count
            'EffectiveBackupDirectory' = $state.EffectiveValue
        }
        If ($null -ne $escrowCount) {
            $coverage['DevicesEscrowedToEntra'] = $escrowCount
            $coverage['OverdueRotations'] = $staleCount
        }
        If ($null -ne $escrowBlocked) {
            $coverage['EscrowReadBlocked'] = "The escrowed-credential read returned HTTP 403, so the number of devices that have actually escrowed a password could not be established. This is a permission gap on the application registration, not a tenant misconfiguration: the call requires DeviceLocalCredential.ReadBasic.All. Detail: $escrowBlocked"
        }
        If ($unreadable.Count -gt 0) {
            $coverage['UnreadablePolicies'] = "$($unreadable.Count) policy or policies write the backup directory through an encrypted custom OMA-URI value that Intune masks, so their configured value could not be read and is excluded from the verdict."
        }
        If ($surface.Truncated) {
            $coverage['CoverageWarning'] = "Partial read. $(@($surface.Notes) -join ' ')"
        }
        $finding.AffectedObjects.Add([PSCustomObject]@{
                Name  = 'Assessment coverage'
                Prop  = [PSCustomObject]$coverage
                State = ''
            }) | Out-Null

        If ($state.IsConflicted) {
            Return $finding
        }

        If (-not $lapsEnabled) {
            Return $finding
        }

        Switch ($state.EffectiveValue) {
            'EntraId' {
                If ($null -ne $escrowBlocked) {
                    Return $null
                }
                If ($escrowCount -eq 0) {
                    Return $finding
                }
                # Tenant flag on, an assigned policy escrows to Microsoft Entra ID, and devices have
                # escrowed. The objective is met, so no report row.
                Return $null
            }
            'ActiveDirectory' {
                Return $null
            }
            Default {
                # NotConfigured, Disabled, or a value the CSP does not define. In every case no
                # assigned policy instructs a device to escrow to Microsoft Entra ID.
                Return $finding
            }
        }
    }
    Catch {
        # A tenant that cannot hold the capability is an entitlement fact, not a tool failure. This
        # deliberately does not match an authorization 403, which is an app-registration defect and
        # has to surface as an error.
        If (Test-LicenseBlockedError -ErrorRecord $_) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Windows LAPS policy'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Intune Plan 1'
                        'Detail'          = "$($_.Exception.Message)"
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Intune Plan 1'
            Return $finding
        }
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

Return Inspect-AADLAPS
