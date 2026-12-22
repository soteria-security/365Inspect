$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$licenseError = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseError.ps1')

. $licenseError

Function Inspect-DeviceTpmPosture {
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Intune Plan 1' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Microsoft Intune Plan 1 is not licensed in this tenant'
                    Prop  = [PSCustomObject]@{
                        'Required' = 'Microsoft Intune Plan 1'
                        'Effect'   = 'Device hardware inventory is read from Intune, so no device posture was assessed.'
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Intune Plan 1'
            Return $finding
        }

        $maxDevices = 500
        $graph = "$(@($global:graphURI))"

        Function Invoke-TpmGraph {
            Param([string]$Uri)
            Try {
                Return (Invoke-GraphRequest -Method GET -Uri $Uri)
            }
            Catch {
                If ("$($_.Exception.Message)" -match '(429)') {
                    Start-Sleep -Seconds 5
                    Return (Invoke-GraphRequest -Method GET -Uri $Uri)
                }
                Throw
            }
        }

        $devices = [System.Collections.Generic.List[Object]]::new()
        $query = Invoke-TpmGraph -Uri "https://$graph/beta/deviceManagement/managedDevices?`$select=id,deviceName,operatingSystem,osVersion,skuFamily,model,managedDeviceOwnerType&`$top=200"
        If ($null -ne $query.Value) { $devices.AddRange($query.Value) }
        While (($null -ne $query.'@odata.nextlink') -and ($devices.Count -lt $maxDevices)) {
            $query = Invoke-TpmGraph -Uri "$($query.'@odata.nextlink')"
            If ($null -ne $query.Value) { $devices.AddRange($query.Value) }
        }

        $windows = @($devices | Where-Object {
                ("$($_.operatingSystem)" -match '(?i)windows') -and
                ("$($_.skuFamily)" -notmatch '(?i)server') -and
                ("$($_.model)" -notmatch '(?i)server')
            })

        If ($windows.Count -eq 0) { Return $null }

        $ceilingReached = ($devices.Count -ge $maxDevices)
        $sample = @($windows | Select-Object -First $maxDevices)

        $tpmRows = [System.Collections.Generic.List[Object]]::new()
        $unreadable = 0
        foreach ($device in $sample) {
            $hardware = $null
            $errorMark = $Error.Count
            Try {
                $detail = Invoke-TpmGraph -Uri "https://$graph/beta/deviceManagement/managedDevices/$($device.id)?`$select=id,hardwareInformation"
                $hardware = $detail.hardwareInformation
            }
            Catch {
                $unreadable++
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                continue
            }

            $spec = "$($hardware.tpmSpecificationVersion)".Trim()
            $classification = if ([string]::IsNullOrWhiteSpace($spec)) { 'Unknown' }
            elseif ($spec -match '^\s*2(\.|\s|,|$)') { 'TwoPointZero' }
            else { 'BelowTwoPointZero' }

            $tpmRows.Add([PSCustomObject]@{
                    DeviceName     = "$($device.deviceName)"
                    OsVersion      = "$($device.osVersion)"
                    Spec           = $spec
                    Classification = $classification
                    Manufacturer   = "$($hardware.tpmManufacturer)"
                }) | Out-Null
        }

        $assessed = $tpmRows.Count
        $belowRows = @($tpmRows | Where-Object { $_.Classification -eq 'BelowTwoPointZero' })
        $unknownRows = @($tpmRows | Where-Object { $_.Classification -eq 'Unknown' })
        $compliantRows = @($tpmRows | Where-Object { $_.Classification -eq 'TwoPointZero' })

        Function Get-TpmPercent {
            Param([int]$Part, [int]$Whole)
            If ($Whole -le 0) { Return '0%' }
            Return "$([math]::Round(($Part / $Whole) * 100, 1))%"
        }

        $rows = [System.Collections.Generic.List[Object]]::new()

        $rows.Add([PSCustomObject]@{
                Name  = 'TPM 2.0 coverage across Intune-enrolled Windows devices'
                Prop  = [PSCustomObject]@{
                    'Devices Assessed'          = "$assessed"
                    'TPM 2.0'                   = "$($compliantRows.Count) ($(Get-TpmPercent -Part $compliantRows.Count -Whole $assessed))"
                    'Below TPM 2.0'             = "$($belowRows.Count) ($(Get-TpmPercent -Part $belowRows.Count -Whole $assessed))"
                    'Unknown'                   = "$($unknownRows.Count) ($(Get-TpmPercent -Part $unknownRows.Count -Whole $assessed))"
                    'Hardware Read Failures'    = "$unreadable"
                    'Collection Source'         = 'beta deviceManagement/managedDevices/{id} hardwareInformation.tpmSpecificationVersion, one GET per device. This is a best-effort string comparison: Microsoft publishes no structured TPM version field, and the value is a free-text specification string such as "2.0, 0, 1.59".'
                    'Devices With No Value'     = 'Reported as Unknown, never as non-compliant. An absent value means the device has not reported hardware inventory, not that it lacks a TPM.'
                    'Scope'                     = 'Intune-enrolled Windows client devices only. Windows Server is not an Intune supported platform and server SKUs are excluded. Devices managed outside Intune are not visible here.'
                    'Ceiling'                   = if ($ceilingReached) { "Device enumeration stopped at $maxDevices devices. Coverage is partial and the percentages describe the sample, not the estate." } else { 'Full device population enumerated.' }
                }
                State = ''
            }) | Out-Null

        foreach ($row in ($belowRows + $unknownRows | Select-Object -First 50)) {
            $rows.Add([PSCustomObject]@{
                    Name  = "$($row.DeviceName)"
                    Prop  = [PSCustomObject]@{
                        'TPM Specification' = if ([string]::IsNullOrWhiteSpace($row.Spec)) { 'No value reported' } else { $row.Spec }
                        'Classification'    = $row.Classification
                        'OS Version'        = $row.OsVersion
                        'Manufacturer'      = if ([string]::IsNullOrWhiteSpace($row.Manufacturer)) { 'Not reported' } else { $row.Manufacturer }
                    }
                    State = ''
                }) | Out-Null
        }

        $secureScoreRows = @()
        $errorMark2 = $Error.Count
        Try {
            $profiles = [System.Collections.Generic.List[Object]]::new()
            $scoreQuery = Invoke-TpmGraph -Uri "https://$graph/beta/security/secureScoreControlProfiles?`$top=200"
            If ($null -ne $scoreQuery.Value) { $profiles.AddRange($scoreQuery.Value) }
            While ($null -ne $scoreQuery.'@odata.nextlink') {
                $scoreQuery = Invoke-TpmGraph -Uri "$($scoreQuery.'@odata.nextlink')"
                If ($null -ne $scoreQuery.Value) { $profiles.AddRange($scoreQuery.Value) }
            }

            $secureScoreRows = @($profiles | Where-Object {
                    "$($_.title)" -match '(?i)\bTPM\b|virtualization|memory integrity|HVCI|LAPS|local admin|secure boot|credential guard|attestation'
                })
        }
        Catch {
            $rows.Add([PSCustomObject]@{
                    Name  = 'Coverage gap: Secure Score control profiles could not be read'
                    Prop  = [PSCustomObject]@{
                        'Detail' = "$($_.Exception.Message)"
                        'Effect' = 'The Secure Score cross-reference was not evaluated. Absence of a Secure Score row is not evidence that no relevant control exists.'
                    }
                    State = ''
                }) | Out-Null
            While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
        }

        foreach ($control in $secureScoreRows) {
            $rows.Add([PSCustomObject]@{
                    Name  = "Secure Score control: $($control.title)"
                    Prop  = [PSCustomObject]@{
                        'Control Category' = "$($control.controlCategory)"
                        'Service'          = "$($control.service)"
                        'Anchor'           = 'Matched on control title. Microsoft documents a Device control category, but no profile in this tenant carries it, so a category filter would match nothing.'
                    }
                    State = ''
                }) | Out-Null
        }

        $key = if ($belowRows.Count -gt 0) { 'TpmBelowTwoPointZero' }
        elseif ($unknownRows.Count -gt 0 -or $unreadable -gt 0) { 'TpmVersionUnknown' }
        else { $null }

        If ($null -eq $key) { Return $null }

        $finding.AffectedObjects = $rows

        Return $finding
    }
    Catch {
        If (Test-LicenseBlockedError -ErrorRecord $_) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Device hardware inventory is not available to this tenant'
                    Prop  = [PSCustomObject]@{ 'Detail' = "$($_.Exception.Message)" }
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

Return Inspect-DeviceTpmPosture
