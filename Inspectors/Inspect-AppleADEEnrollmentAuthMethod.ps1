$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-AppleADEEnrollmentAuthMethod {
    Try {
        # Apple ADE requires Intune. Emit the Unlicensed outcome when the tenant is not Intune-licensed
        # (same license gate as Inspect-IntuneEnrollmentConfigs).
        $Licenses = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans
        $licensed = $Licenses.servicePlanName | Where-Object { $_ -match 'Intune' }

        If (-not ((($licensed | Measure-Object).Count -gt 1) -and (($licensed -match "intune") -and ($licensed -ne "INTUNE_O365")))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Apple ADE Enrollment Profiles'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Intune Plan 1'
                        'Recommendation'  = 'Acquire Microsoft Intune Plan 1 (standalone or via Microsoft 365 E3/E5 or EMS) to manage Apple device enrollment.'
                    }
                    State = ''
                })
            Return $finding
        }

        # Apple ADE enrollment profiles are reachable only under each DEP/ABM/ASM onboarding setting.
        # Microsoft Graph does not expose the enrollment authentication method as a discrete field; only
        # the requiresUserAuthentication / enableAuthenticationViaCompanyPortal /
        # requireCompanyPortalOnSetupAssistantEnrolledDevices Booleans are available. Verified against the
        # Graph beta docs (intune-enrollment-deponboardingsetting-list, intune-enrollment-depenrollmentprofile).
        $settings = [System.Collections.Generic.List[Object]]::new()
        $uri = "https://$(@($global:graphURI))/beta/deviceManagement/depOnboardingSettings"
        Do {
            $r = Invoke-GraphRequest -Method GET -Uri $uri
            If ($r.value) { $r.value | ForEach-Object { $settings.Add($_) } }
            $uri = $r.'@odata.nextLink'
        } While ($uri)

        If ($settings.Count -eq 0) { Return $null }  # No Apple ADE (ABM/ASM) tokens configured.

        $rows = [System.Collections.Generic.List[Object]]::new()

        Foreach ($setting in $settings) {
            $puri = "https://$(@($global:graphURI))/beta/deviceManagement/depOnboardingSettings/$($setting.id)/enrollmentProfiles"
            Do {
                $pr = Invoke-GraphRequest -Method GET -Uri $puri
                Foreach ($adeProfile in $pr.value) {
                    $odataType = "$($adeProfile.'@odata.type')"
                    $platform = Switch -Wildcard ($odataType) {
                        '*depIOSEnrollmentProfile' { 'iOS/iPadOS'; break }
                        '*depMacOSEnrollmentProfile' { 'macOS'; break }
                        '*depTvOSEnrollmentProfile' { 'tvOS'; break }
                        '*depVisionOSEnrollmentProfile' { 'visionOS'; break }
                        '*depEnrollmentProfile' { 'iOS/iPadOS (generic)'; break }
                        default { 'Apple' }
                    }

                    $reqUserAuth = $adeProfile.requiresUserAuthentication
                    $indicated = If ($reqUserAuth -eq $false) {
                        'Possible Setup Assistant (legacy) OR enrollment without user affinity - CONFIRM in Intune admin center'
                    }
                    ElseIf ($reqUserAuth -eq $true) {
                        'User authentication required (Company Portal or Setup Assistant with modern authentication) - confirm not legacy in Intune admin center'
                    }
                    Else {
                        'Authentication setting not reported - CONFIRM in Intune admin center'
                    }

                    $rows.Add([PSCustomObject]@{
                            Name  = "$($adeProfile.displayName)"
                            Prop  = [PSCustomObject]@{
                                'Platform'                                            = $platform
                                'ProfileType'                                         = $odataType
                                'requiresUserAuthentication'                          = "$($reqUserAuth)"
                                'enableAuthenticationViaCompanyPortal'                = "$($adeProfile.enableAuthenticationViaCompanyPortal)"
                                'requireCompanyPortalOnSetupAssistantEnrolledDevices' = "$($adeProfile.requireCompanyPortalOnSetupAssistantEnrolledDevices)"
                                'IndicatedMethod'                                     = $indicated
                                'Action'                                              = 'Confirm authentication method in Intune admin center and migrate off Setup Assistant (legacy) before the October 2026 retirement'
                            }
                            State = ''
                        })
                }
                $puri = $pr.'@odata.nextLink'
            } While ($puri)
        }

        If ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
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

Return Inspect-AppleADEEnrollmentAuthMethod
