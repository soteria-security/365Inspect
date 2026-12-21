$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-AdministrativeUnits {
    Try {
        # SOTERIA-VERIFIED 2026-10-20: enumerating administrative units needs no premium licence.
        # "Creating administrative units is available with a Microsoft Entra ID Free license", and
        # the P1 requirement applies to "each administrative unit administrator who is assigned
        # directory roles over the scope of the administrative unit".
        #   https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/administrative-units
        # The gate used to return before the read, so a tenant without P1 was told its AUs "could
        # not be evaluated" when the enumeration would have succeeded. The licence is resolved first
        # and at no cost, because the catalog is read once per run, but it now shapes the delegation
        # caveat rather than deciding whether to look.
        $delegationLicensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached)

        If ($true) {
            $administrativeUnits = [System.Collections.Generic.List[Object]]::new()

            $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directory/administrativeUnits")
            if ($null -ne $query.Value) { $administrativeUnits.AddRange($query.Value) }

            while ($null -ne $query.'@odata.nextlink') {
                $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
                if ($null -ne $query.Value) { $administrativeUnits.AddRange($query.Value) }
            }

            If (($administrativeUnits | Measure-Object).Count -gt 0) {
                $results = [System.Collections.Generic.List[Object]]::new()
                $stats = [System.Collections.Generic.List[Object]]::new()

                $stats.Add("Total Administrative Units: $(($administrativeUnits | Measure-Object).Count )")
                $stats.Add("Management Restricted Administrative Units: $((($administrativeUnits | Where-Object {$_.isMemberManagementRestricted -eq $true}) | Measure-Object).Count)")
                $stats.Add("Dynamic Membership Administrative Units: $((($administrativeUnits | Where-Object {$_.membershipType -eq 'Dynamic'}) | Measure-Object).Count)")
                $stats.Add("Hidden Membership Administrative Units: $((($administrativeUnits | Where-Object {$_.visibility -eq 'HiddenMembership'}) | Measure-Object).Count)")

                Foreach ($result in $administrativeUnits) {
                    $adminUnit = [PSCustomObject]@{
                        Name  = $result.displayName
                        Prop  = [PSCustomObject]@{
                            ID                   = $result.id
                            Description          = if ([string]::IsNullOrWhiteSpace($result.description)) { 'None' } else { $result.description }
                            ManagementRestricted = $($result.isMemberManagementRestricted)
                            MembershipType       = if ([string]::IsNullOrWhiteSpace($result.membershipType)) { 'Assigned' } else { $result.membershipType }
                            MembershipRule       = if ([string]::IsNullOrWhiteSpace($result.membershipRule)) { 'None' } else { $result.membershipRule }
                            Visibility           = if ([string]::IsNullOrWhiteSpace($result.visibility)) { 'Public (default)' } else { $result.visibility }
                        }
                        State = ''
                    }

                    $results.Add($adminUnit)
                }

                $metrics = [PSCustomObject]@{
                    Name  = 'Administrative Units Metrics'
                    Stats = $stats
                }
                $affectedObjects = [System.Collections.Generic.List[Object]]::new()
                $affectedObjects.Add($metrics)
                $affectedObjects.AddRange($results)
                If (-not $delegationLicensed) {
                    $affectedObjects.Add([PSCustomObject]@{
                            Name  = 'Licensing - administrative unit delegation'
                            Prop  = [PSCustomObject]@{
                                'Status'          = 'Delegation requires Microsoft Entra ID P1'
                                'RequiredLicense' = 'Microsoft Entra ID P1'
                                'Note'            = 'The administrative units listed here were enumerated successfully, and creating them requires only Microsoft Entra ID Free. Assigning a directory role scoped to an administrative unit requires Microsoft Entra ID P1 for each such administrator.'
                            }
                            State = ''
                        }) | Out-Null
                }
                $finding.AffectedObjects = $affectedObjects

            }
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

Return Inspect-AdministrativeUnits
