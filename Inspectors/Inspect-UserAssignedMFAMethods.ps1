$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-MFAMethods {
    Try {
        $licensedUsers = [System.Collections.Generic.List[Object]]::new()

        $results = [System.Collections.Generic.List[Object]]::new()

        $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users?`$filter=assignedLicenses/`$count+ne+0&`$count=true" -Headers @{ConsistencyLevel = 'eventual' })
        $filtered = @($query.Value | Select-Object @{n = 'Id'; e = { $_.id } }, @{n = 'UserPrincipalName'; e = { $_.userPrincipalName } })
        if ($filtered.Count -gt 0) { $licensedUsers.AddRange($filtered) }

        while ($null -ne $query.'@odata.nextlink') {
            $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
            $filtered = @($query.Value | Select-Object @{n = 'Id'; e = { $_.id } }, @{n = 'UserPrincipalName'; e = { $_.userPrincipalName } })
            if ($filtered.Count -gt 0) { $licensedUsers.AddRange($filtered) }
        }

        $methods = 0

        #Check for Service Prinicpals
        foreach ($user in $licensedUsers) {
            $method = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users/$($user.Id)/authentication/methods")
            $preference = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users/$($user.id)/authentication/signinpreferences")

            foreach ($x in $method) {
                switch ($x.Value["@odata.type"]) {
                    '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod' {
                        $MethodAuthType = 'AuthenticatorApp'
                        $AdditionalProperties = $x.Value["displayName"]
                    }

                    '#microsoft.graph.phoneAuthenticationMethod' {
                        $MethodAuthType = 'PhoneAuthentication'
                        $AdditionalProperties = $x.Value["phoneType", "phoneNumber"] -join ' '
                    }

                    '#microsoft.graph.passwordAuthenticationMethod' {
                        $MethodAuthType = 'PasswordAuthentication'
                        $AdditionalProperties = $x.Value["displayName"]
                    }

                    '#microsoft.graph.fido2AuthenticationMethod' {
                        $MethodAuthType = 'Fido2'
                        $AdditionalProperties = $x.Value["model"]
                    }

                    '#microsoft.graph.windowsHelloForBusinessAuthenticationMethod' {
                        $MethodAuthType = 'WindowsHelloForBusiness'
                        $AdditionalProperties = $x.Value["displayName"]
                    }

                    '#microsoft.graph.emailAuthenticationMethod' {
                        $MethodAuthType = 'EmailAuthentication'
                        $AdditionalProperties = $x.Value["emailAddress"]
                    }

                    '#microsoft.graph.temporaryAccessPassAuthenticationMethod' {
                        $MethodAuthType = 'TemporaryAccessPass'
                        $AdditionalProperties = 'TapLifetime:' + $x.Value["lifetimeInMinutes"] + 'm - Status:' + $x.Value["methodUsabilityReason"]
                    }

                    '#microsoft.graph.passwordlessMicrosoftAuthenticatorAuthenticationMethod' {
                        $MethodAuthType = 'Passwordless'
                        $AdditionalProperties = $x.Value["displayName"]
                    }

                    '#microsoft.graph.softwareOathAuthenticationMethod' {
                        $MethodAuthType = 'SoftwareOath'
                        $AdditionalProperties = $x.Value["displayName"]
                    }
                }
                If ($null -ne $MethodAuthType) {
                    $result = [PSCustomObject]@{
                        User  = $user.UserPrincipalName
                        Prop  = [PSCustomObject]@{
                            Method        = $MethodAuthType
                            MethodDetails = $AdditionalProperties
                            DefaultMethod = $preference.userPreferredMethodForSecondaryAuthentication
                        }
                        State = ''
                    }

                    $methods += 1

                    $results.Add($result)
                }
            }
        }

        $results | ConvertTo-Json -Depth 5 | Out-File -path (Join-Path $out_path 'UserAssignedMFAMethods.json')

        $finding.AffectedObjects = $results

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

Return Inspect-MFAMethods
