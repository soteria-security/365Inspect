$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-AdministrativeUnits {
    Try {
        # License Requirement AAD P1 or higher
        $tenantLicense = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans

        If ($tenantLicense.ServicePlanName -match "AAD_PREMIUM*") {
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
                            Description          = $($result.description)
                            ManagementRestricted = $($result.isMemberManagementRestricted)
                            MembershipType       = $($result.membershipType)
                            MembershipRule       = $($result.membershipRule)
                            Visibility           = $($result.visibility)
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
                $finding.AffectedObjects = $affectedObjects

            }
            # No Administrative Units found: no AffectedObjects are populated, so the end-of-function
            # gate returns $null (a pass). No outcome is applied.
        }
        # Tenant not licensed for Administrative Units: no AffectedObjects are populated, so the
        # end-of-function gate returns $null (a pass). No outcome is applied.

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

Return Inspect-AdministrativeUnits
