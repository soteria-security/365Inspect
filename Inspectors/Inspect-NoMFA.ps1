$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-NoMFA {
    Try {
        # Query Security defaults to see if it's enabled. If it is, skip this check.
        $unenforced_users = @()
        $results = @()

        $secureDefault = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/identitySecurityDefaultsEnforcementPolicy")
        $tenantLicense = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans

        If ($tenantLicense.ServicePlanName -match "AAD_PREMIUM*") {
            $MFAviaCA = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies").Value | Where-Object { ($_.state -eq "Enabled") -and ($_.conditions.users.includeusers -eq "All") -and ($_.grantcontrols.builtincontrols -eq "Mfa") }
            
            If (($secureDefault.IsEnabled -eq $false) -and (-NOT $MFAviaCA)) {
                $unenforced_users = [System.Collections.ArrayList]::new()

                $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/reports/credentialUserRegistrationDetails")

                ($query.Value | Where-Object { $_.isMfaRegistered -eq $false }) | ForEach-Object {
                    $null = $unenforced_users.Add($_) | Out-Null
                }

                if ($query.'@odata.nextLink') {
                    $request = (Invoke-GraphRequest -Method Get -Uri $query.'@odata.nextLink')
                    ($request.Value | Where-Object { $_.isMfaRegistered -eq $false }) | ForEach-Object {
                        $null = $unenforced_users.Add($_) | Out-Null
                    }

                    while ($null -ne $request.'@odata.nextLink') {
                        $request = (Invoke-GraphRequest -Method Get -Uri $request.'@odata.nextLink')
                        ($request.Value | Where-Object { $_.isMfaRegistered -eq $false }) | ForEach-Object {
                            $null = $unenforced_users.Add($_) | Out-Null
                        }
                    }
                }

                $unenforced_users | Select-Object @{Name = 'UserPrincipalName'; Expression = { $_.userPrincipalName } }, @{Name = 'DisplayName'; Expression = { $_.userDisplayName } }, @{Name = 'IsMfaRegistered'; Expression = { $_.isMfaRegistered } }, @{Name = 'IsEnabled'; Expression = { $_.isEnabled } }, @{Name = 'IsCapable'; Expression = { $_.isCapable } }, @{Name = 'AuthMethods'; Expression = { $_.authMethods -join ', ' } }, @{Name = 'Id'; Expression = { $_.id } } | Export-Excel -Path (Join-Path $out_path 'Users_No_MFA.xlsx') -AutoSize -TableStyle Medium16 -WorksheetName 'Unenforced_Users' -TableName 'Unenforced_Users'
            }
            
            If (($unenforced_users | Measure-Object).Count -NE 0 -and ($unenforced_users | Measure-Object).Count -lt 35) {
                $results = $unenforced_users.UserPrincipalName
                $finding.AffectedObjects = $results
            }
            ElseIf (($unenforced_users | Measure-Object).Count -NE 0 -and ($unenforced_users | Measure-Object).Count -ge 35) {
                $finding.AffectedObjects = "$($unenforced_users.Count) user accounts returned. See supplemental document <i>Users_No_MFA.xlsx</i> for complete details."
            }
        }
        ElseIf (($secureDefault.IsEnabled -eq $false) -and ($tenantLicense.ServicePlanName -notmatch "AAD_PREMIUM")) {
            $finding.AffectedObjects = "Secure Defaults is not enabled, and the tenant is not licensed to query this information."
        }

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
            Return $finding
        }
    }
    Catch {
        Write-Warning "Error message: $_"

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
    }
}

return Inspect-NoMFA
