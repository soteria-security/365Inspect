$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-DualLicenseAssignment {
    Try {
        #$mgUsers = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users?`$filter=assignedLicenses/`$count ne 0&`$count=true&`$select=Id,userPrincipalName").Value
        $mgUsers = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users").Value | Where-Object { $null -ne $_.assignedLicenses }

        $results = [System.Collections.Generic.List[Object]]::new()

        $subscribedSkus = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value

        Foreach ($mgUser in $mgUsers) {
            Try {
                $assignments = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users/$($mguser.Id)?`$select=licenseAssignmentStates").LicenseAssignmentStates | Group-Object skuId

                ForEach ($license in $assignments) {
                    Foreach ($sku in $subscribedSkus) {
                        If ($license.Name -eq $sku.skuId) {
                            $licenseName = $sku.skuPartNumber
                        }
                    }

                    If (($license.Group.skuid -eq $license.Name) -and (($license.Group.skuid).count -gt 1)) {
                        If ($null -ne $license.Group.assignedByGroup) {
                            $grp = [string]$license.Group.assignedByGroup
                            $group = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/groups?`$filter=id eq '$($grp.trim())'").value

                            $result = [PSCustomObject]@{
                                Name  = $mgUser.displayName
                                Prop  = [PSCustomObject]@{
                                    LicenseName     = $licenseName
                                    AssignmentState = "Direct and Group-based License Assignment"
                                    GroupName       = $group.displayName
                                }
                                State = ''
                            }

                            $results.Add($result)
                        }
                    }
                }
            }
            Catch {
                $exception = $_.Exception
                If ($exception -like "*Cannot index into a null array*") {
                }
            }
        }

        $finding.AffectedObjects = $results

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
            Return $finding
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

return Inspect-DualLicenseAssignment
