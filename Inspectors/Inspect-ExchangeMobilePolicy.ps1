$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$path = @($global:deliverables_path)

Function APPolicies {
    Try {
        $Licenses = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans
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
        Return $null
    }

    $licensed = $Licenses.servicePlanName | Where-Object { $_ -match 'Intune' }

    If ((($licensed | Measure-Object).Count -gt 1) -and (($licensed -match "intune") -and ($licensed -ne "INTUNE_O365"))) {
        
        $errorMark = $Error.Count
        Try {
            $iosPolicies = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/deviceAppManagement/iosManagedAppProtections").Value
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
            Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
            Write-Verbose "Errors written to log"
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }    
        
        $errorMark2 = $Error.Count
        Try {
            $androidPolicies = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/deviceAppManagement/androidManagedAppProtections").Value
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
            Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
            Write-Verbose "Errors written to log"
            While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
        }
        
        $policies = @($iosPolicies, $androidPolicies)

        If ($policies.count -ne 0) {
            Return $true
        }
        Else {
            Return $false
        }
    }
    Else {
        Return 'Unlicensed'
    }
}

Function CompPolicies {
    Try {
        $Licenses = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans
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
        Return $null
    }

    $licensed = $Licenses.servicePlanName | Where-Object { $_ -match 'Intune' }

    If ((($licensed | Measure-Object).Count -gt 1) -and (($licensed -match "intune") -and ($licensed -ne "INTUNE_O365"))) {
        $errorMark3 = $Error.Count
        Try {
            $compliancePolicies = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/deviceManagement/deviceCompliancePolicies").Value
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
            Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
            Write-Verbose "Errors written to log"
            While ($Error.Count -gt $errorMark3) { $Error.RemoveAt(0) }
        }
        
        $iosPolicies = $compliancePolicies | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.iosCompliancePolicy' }
        
        $androidPolicies = $compliancePolicies | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.aospDeviceOwnerCompliancePolicy' }

        $policies = @($iosPolicies, $androidPolicies)

        If ($policies.count -ne 0) {
            Return $true
        }
        Else {
            Return $false
        }
    }
    Else {
        Return 'Unlicensed'
    }
}

Function Inspect-ExchangeMobilePolicy {

    $compStatus = CompPolicies
    $appStatus = APPolicies

    Try {
        # SOTERIA-VERIFIED 2026-10-21: the Intune service rejects a deviceManagement read on a
        # tenant with no Intune entitlement, and the refusal arrives as a Graph 401 wrapping an
        # Intune "Forbidden" body carrying no licence wording, so Test-LicenseBlockedError cannot
        # classify it and the inspector surfaced as Errored and dropped out of the score. The
        # catalogue answers the licensing question before the call, which a 401 cannot: widening
        # the classifier instead would mask a genuine missing permission.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Intune Plan 1' -Catalog @(Get-TenantLicenseCatalogCached)

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Intune Plan 1'
                        'Recommendation'  = "Acquire $('Microsoft Intune Plan 1') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Intune Plan 1'
            Return $finding
        }

        if ((Test-path (Join-Path $path 'Exchange')) -eq $true) {
            $path = (Join-Path $path 'Exchange')
        }
        Else {
            $path = New-Item -ItemType Directory -Force -Path (Join-Path $path 'Exchange')
        }
        
        $mobilePolicy = Get-MobileDeviceMailboxPolicy

        $results = [System.Collections.Generic.List[Object]]::new()

        If ($mobilePolicy | Where-Object { $_.AllowNonProvisionableDevices }) {
            $discriminator = 'NonProvisionableAllowed'
        }
        Else {
            $discriminator = 'PoliciesForReview'
        }

        Foreach ($policy in $mobilePolicy) {
            $result = [PSCustomObject]@{
                Name  = $policy.Name
                Prop  = [PSCustomObject]@{
                    'Is Default'                        = $policy.IsDefault
                    'Require Password'                  = $policy.PasswordEnabled
                    'Non-provisionable Devices Allowed' = If ($policy.AllowNonProvisionableDevices) {
                        "$($policy.AllowNonProvisionableDevices) - See " + ('{"Url": "https://learn.microsoft.com/en-us/powershell/module/exchange/new-mobiledevicemailboxpolicy?view=exchange-ps#-allownonprovisionabledevices","Text": "potential risk"}' | ConvertFrom-JSON) + '.'
                    }
                    Else {
                        $($policy.AllowNonProvisionableDevices)
                    }
                    'POP/IMAP Allowed'                  = $policy.AllowPOPIMAPEmail
                    'Consumer Email Accounts Allowed'   = $policy.AllowConsumerEmail
                    'Full Policy Details'               = "See the complete policy details at $path\Exchange\$($policy.name)_MobileDeviceMailboxPolicy.json"
                }
                State = ''
            }

            $results.Add($result)
            $policy | ConvertTo-Json -Depth 10 | Out-File -LiteralPath (Join-Path $path "$($policy.name)_MobileDeviceMailboxPolicy.json")
        }

        if ($null -ne $results -and $results.Count -gt 0) { $finding.AffectedObjects = $results }

        If (@($finding.AffectedObjects).Count -gt 0) {
            If ($discriminator -in @('PoliciesForReview')) { Return $null }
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

Return Inspect-ExchangeMobilePolicy
