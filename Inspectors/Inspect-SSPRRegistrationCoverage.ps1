$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

# Import error log function
$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-SSPRRegistrationCoverage {
    Try {
        # The user registration details report requires Entra ID P1/P2 (Usage and insights). Gate on
        # premium licensing so the report call is only made where it is available, matching the pattern
        # used by Inspect-DefaultSMSMFAMethods.
        $tenantLicense = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans

        If (-not ($tenantLicense.ServicePlanName -match "AAD_PREMIUM")) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Users Missing Registered SSPR Authentication Methods'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Recommendation'  = 'Acquire Microsoft Entra ID P1 or higher to enable this capability.'
                    }
                    State = ''
                })
            Return $finding
        }

        If ($tenantLicense.ServicePlanName -match "AAD_PREMIUM*") {
            # Page through userRegistrationDetails. The at-risk population for MC1325414 is users who are
            # enabled for SSPR by policy (isSsprEnabled) but have not registered the required methods
            # (isSsprRegistered is false) -- these lose the directory-attribute fallback at enforcement.
            $details = [System.Collections.Generic.List[Object]]::new()
            $uri = "https://$(@($global:graphURI))/beta/reports/authenticationMethods/userRegistrationDetails"

            Do {
                $response = Invoke-GraphRequest -Method GET -Uri $uri
                If ($response.Value) { $details.AddRange([array]$response.Value) }
                $uri = $response.'@odata.nextLink'
            } While ($uri)

            $atRisk = $details | Where-Object { ($_.isSsprEnabled -eq $true) -and ($_.isSsprRegistered -eq $false) }

            $results = [System.Collections.Generic.List[Object]]::new()
            $adminAtRisk = $false

            Foreach ($user in $atRisk) {
                If ($user.isAdmin -eq $true) { $adminAtRisk = $true }

                $results.Add([PSCustomObject]@{
                        Name  = $user.userPrincipalName
                        Prop  = [PSCustomObject]@{
                            'IsAdmin'           = [string]$user.isAdmin
                            'MethodsRegistered' = If ($user.methodsRegistered) { ($user.methodsRegistered -join ', ') } Else { 'none' }
                        }
                        State = ''
                    })
            }

            If ($results.Count -gt 0) {
                $finding.AffectedObjects = $results
                $key = If ($adminAtRisk) { 'AdminsAtRisk' } Else { 'UsersAtRisk' }
            }

            If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
                Return $finding
            }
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

Return Inspect-SSPRRegistrationCoverage
