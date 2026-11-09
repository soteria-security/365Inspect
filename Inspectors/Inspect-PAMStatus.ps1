$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-PAMStatus {
    Try {
        $PAMLicensed = $false
        $OrgLicensed = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value.ServicePlans | Where-Object { $_.ServicePlanName -eq "PAM_ENTERPRISE" }
        if ($null -ne $OrgLicensed) { 
            $PAMLicensed = $true
        }
        If ($PAMLicensed -eq $true) {
            $orgs_with_PAM = [System.Collections.Generic.List[Object]]::new()
            Get-OrganizationConfig |
            ForEach-Object -Process {
                if ($null -eq $_.ElevatedAccessControl) {
                    $result = [PSCustomObject]@{
                        Name  = $_.name
                        Prop  = [PSCustomObject]@{
                            Enabled    = $false
                            Configured = $false
                        }
                        State = ''
                    }

                    $orgs_with_PAM.Add($result)
                }
                elseif ((($_.ElevatedAccessControl -split ";")[0]) -match "Enabled:False") {
                    $PAM = ($_).ElevatedAccessControl -split '; '

                    $result = [PSCustomObject]@{
                        Name  = $_.Name
                        Prop  = [PSCustomObject]@{
                            Enabled       = $false
                            Configured    = $true
                            Configuration = [PSCustomObject]@{
                                Enabled             = ($pam[0] -split ':')[1]
                                Mode                = ($pam[1] -split ':')[1]
                                AdminGroup          = ($pam[2] -split ':')[1]
                                ApprovalPolicyCount = ($pam[3] -split ':')[1]
                                SystemAccounts      = ($pam[4] -split ':')[1]
                                NotificationMailbox = ($pam[5] -split ':')[1]
                            }
                        }
                        State = ''
                    }

                    $orgs_with_PAM.Add($result)
                }
            }

            If ($orgs_with_PAM.Count -NE 0) {
                $finding.AffectedObjects = $orgs_with_PAM
            }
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

return Inspect-PAMStatus
