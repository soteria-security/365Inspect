$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-FederatedIdentityCredentials {
    Try {
        $excessiveCredentialThreshold = 5

        # Known well-formed issuer prefixes. Custom issuers are not inherently
        # malicious - they're flagged for human review.
        $knownIssuerPatterns = @(
            '^https://token\.actions\.githubusercontent\.com',
            '^https://kubernetes\.default\.svc',
            '^https://oidc\.prod-aks\.azure\.com/',
            '^https://eastus\.oic\.prod-aks\.azure\.com/',
            '^https://westus\.oic\.prod-aks\.azure\.com/',
            '^https://gitlab\.com',
            '^https://oidc\.circleci\.com/',
            '^https://login\.microsoftonline\.com/[a-f0-9-]+/v2\.0$',
            '^https://sts\.windows\.net/'
        )

        # Subject patterns considered overly permissive.
        $loosePatterns = @(
            '\*',
            '^repo:[^/]+/\*',
            '^system:serviceaccount:\*',
            '^system:serviceaccount:[^:]+:\*'
        )

        # Page through application registrations.
        $applications = [System.Collections.Generic.List[Object]]::new()
        Try {
            $query = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/applications?`$select=id,appId,displayName,publisherDomain")
        }
        Catch {
            If ($_.Exception.Message -match "(429)") {
                Start-Sleep -Seconds 5
                $query = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/applications?`$select=id,appId,displayName,publisherDomain")
            }
            Else {
                Throw
            }
        }
        if ($null -ne $query.Value) { $applications.AddRange($query.Value) }
        while ($null -ne $query.'@odata.nextlink') {
            Try {
                $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
            }
            Catch {
                If ($_.Exception.Message -match "(429)") {
                    Start-Sleep -Seconds 5
                    $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
                }
                Else {
                    Throw
                }
            }
            if ($null -ne $query.Value) { $applications.AddRange($query.Value) }
        }

        $rows = [System.Collections.Generic.List[Object]]::new()

        foreach ($app in $applications) {
            $credentials = $null
            Try {
                $credResponse = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/applications/$($app.id)/federatedIdentityCredentials"
                $credentials = @($credResponse.Value)
            }
            Catch {
                # 404/empty means no creds; other errors fall through to outer catch.
                If ($_.Exception.Message -match "(404|NotFound)") {
                    Continue
                }
                If ($_.Exception.Message -match "(429)") {
                    Start-Sleep -Seconds 5
                    $errorMark = $Error.Count
                    Try {
                        $credResponse = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/applications/$($app.id)/federatedIdentityCredentials"
                        $credentials = @($credResponse.Value)
                    }
                    Catch {
                        While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                        Continue
                    }
                }
                Else {
                    Continue
                }
            }

            if ($null -eq $credentials -or $credentials.Count -eq 0) { continue }

            $appHasExcessive = $credentials.Count -gt $excessiveCredentialThreshold

            foreach ($cred in $credentials) {
                $issues = [System.Collections.Generic.List[String]]::new()

                # Issuer check
                $issuer = $cred.issuer
                $issuerKnown = $false
                foreach ($pattern in $knownIssuerPatterns) {
                    if ($issuer -match $pattern) { $issuerKnown = $true; break }
                }
                if (-not $issuerKnown) { $issues.Add('UnknownIssuer') }

                # Subject permissiveness check
                $subject = $cred.subject
                foreach ($pattern in $loosePatterns) {
                    if ($subject -match $pattern) {
                        $issues.Add('OverlyPermissiveSubject')
                        break
                    }
                }

                # Audience check
                $audiences = @($cred.audiences)
                if ($audiences -notcontains 'api://AzureADTokenExchange') {
                    $issues.Add('AudienceMismatch')
                }

                if ($appHasExcessive) { $issues.Add('HighCredentialCount') }

                if ($issues.Count -eq 0) { continue }

                $rows.Add([PSCustomObject]@{
                        Name  = $app.displayName
                        Prop  = [PSCustomObject]@{
                            'AppId'           = $app.appId
                            'CredentialName'  = $cred.name
                            'Issuer'          = $issuer
                            'Subject'         = $subject
                            'Audiences'       = ($audiences -join ', ')
                            'AppCredentialCount' = $credentials.Count
                            'Findings'        = ($issues -join ', ')
                        }
                        State = ''
                    })
            }
        }

        if ($rows.Count -gt 0) {
            $hasHighRisk = $rows | Where-Object { $_.Prop.Findings -match 'OverlyPermissiveSubject' -or $_.Prop.Findings -match 'UnknownIssuer' }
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

Return Inspect-FederatedIdentityCredentials
