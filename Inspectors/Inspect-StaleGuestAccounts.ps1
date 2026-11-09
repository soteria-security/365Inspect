$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-StaleGuestAccounts {
    Try {
        $tenantLicense = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans

        If ($tenantLicense.ServicePlanName -like "AAD_PREMIUM*") {
            $staleGuests = [System.Collections.Generic.List[Object]]::new()

            $date = ((Get-Date).AddDays(-30) | Get-Date -Format yyyy-MM-dd) + "T00:00:00Z"

            $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users?`$filter=signinActivity/lastSignInDateTime le $date and userType eq 'Guest'&`$select=displayName,mail,userType,signinActivity" -ErrorAction Stop)

            if ($null -ne $query.Value) { $staleGuests.AddRange($query.Value) }

            while ($null -ne $query.'@odata.nextlink') {
                $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
                if ($null -ne $query.Value) { $staleGuests.AddRange($query.Value) }
            }

            $totalGuestsQuery = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users?`$filter=userType eq 'Guest'&`$select=id" -ErrorAction Stop)
            $totalGuests = [System.Collections.Generic.List[Object]]::new()
            if ($null -ne $totalGuestsQuery.Value) { $totalGuests.AddRange($totalGuestsQuery.Value) }

            while ($null -ne $totalGuestsQuery.'@odata.nextlink') {
                $totalGuestsQuery = (Invoke-GraphRequest -Method GET -Uri "$($totalGuestsQuery.'@odata.nextlink')")
                if ($null -ne $totalGuestsQuery.Value) { $totalGuests.AddRange($totalGuestsQuery.Value) }
            }

            $results = [System.Collections.Generic.List[Object]]::new()

            foreach ($guest in $staleGuests) {
                $interactive = (($guest.SignInActivity.lastSignInDateTime -split 'T')[0] -split ' ')[0]
                $nonInteractive = (($guest.SignInActivity.lastNonInteractiveSignInDateTime -split 'T')[0] -split ' ')[0]
                $result = [PSCustomObject]@{
                    Name  = $guest.displayName
                    Prop  = [PSCustomObject]@{
                        Email                    = $guest.mail
                        LastInteractiveSignIn    = $interactive
                        LastNonInteractiveSignIn = $nonInteractive
                    }
                    State = ''
                }

                $results.Add($result)
            }

            $finding.AffectedObjects = $results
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

Return Inspect-StaleGuestAccounts
