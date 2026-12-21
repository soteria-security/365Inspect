$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

# Import error log function
$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-SSPRRegistrationCoverage {
    Try {
        # The user registration details report requires Entra ID P1/P2 (Usage and insights). Gate on
        # premium licensing so the report call is only made where it is available, matching the pattern
        # used by Inspect-DefaultSMSMFAMethods.
        # SOTERIA-VERIFIED 2026-10-20: gates on the requirement this inspector's own finding
        # definitions declare, resolved through the shared rule table rather than a token
        # comparison kept here. One vocabulary, one place to correct a rule, and the catalog is
        # read once per run instead of once per inspector.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached)
        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Users Missing Registered SSPR Authentication Methods'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Recommendation'  = 'Acquire Microsoft Entra ID P1 or higher to enable this capability.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
            Return $finding
        }

        If ($licensed) {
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
            }

            If (@($finding.AffectedObjects).Count -gt 0) {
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
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Write-Verbose "Errors written to log"
        Throw
    }
}

Return Inspect-SSPRRegistrationCoverage
