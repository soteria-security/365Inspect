$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-StaleGuestAccounts {
    Try {
        # SOTERIA-VERIFIED 2026-10-20: gates on the requirement this inspector's own finding
        # definitions declare, resolved through the shared rule table rather than a token
        # comparison kept here. One vocabulary, one place to correct a rule, and the catalog is
        # read once per run instead of once per inspector.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached)
        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Stale Guest Accounts Found'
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
            $staleGuests = [System.Collections.Generic.List[Object]]::new()

            $date = ((Get-Date).AddDays(-30) | Get-Date -Format yyyy-MM-dd) + "T00:00:00Z"

            $guests = [System.Collections.Generic.List[Object]]::new()
            $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users?`$filter=userType eq 'Guest'&`$select=displayName,mail,userType,signInActivity" -ErrorAction Stop)

            if ($null -ne $query.Value) { $guests.AddRange([Object[]]@($query.Value)) }

            while ($null -ne $query.'@odata.nextlink') {
                $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
                if ($null -ne $query.Value) { $guests.AddRange([Object[]]@($query.Value)) }
            }

            $cutoff = [datetime]::Parse($date).ToUniversalTime()
            foreach ($guest in $guests) {
                $lastInteractive = $guest.signInActivity.lastSignInDateTime
                $lastNonInteractive = $guest.signInActivity.lastNonInteractiveSignInDateTime

                $mostRecent = $null
                foreach ($stamp in @($lastInteractive, $lastNonInteractive)) {
                    if ([string]::IsNullOrWhiteSpace("$stamp")) { continue }
                    $parsed = [datetime]::MinValue
                    if ([datetime]::TryParse("$stamp", [ref]$parsed)) {
                        $utc = $parsed.ToUniversalTime()
                        if ($null -eq $mostRecent -or $utc -gt $mostRecent) { $mostRecent = $utc }
                    }
                }

                if ($null -eq $mostRecent -or $mostRecent -le $cutoff) { $staleGuests.Add($guest) }
            }

            $totalGuestsQuery = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users?`$filter=userType eq 'Guest'&`$select=id" -ErrorAction Stop)
            $totalGuests = [System.Collections.Generic.List[Object]]::new()
            if ($null -ne $totalGuestsQuery.Value) { $totalGuests.AddRange([Object[]]@($totalGuestsQuery.Value)) }

            while ($null -ne $totalGuestsQuery.'@odata.nextlink') {
                $totalGuestsQuery = (Invoke-GraphRequest -Method GET -Uri "$($totalGuestsQuery.'@odata.nextlink')")
                if ($null -ne $totalGuestsQuery.Value) { $totalGuests.AddRange([Object[]]@($totalGuestsQuery.Value)) }
            }

            $results = [System.Collections.Generic.List[Object]]::new()

            foreach ($guest in $staleGuests) {
                $interactive = If ([string]::IsNullOrWhiteSpace("$($guest.signInActivity.lastSignInDateTime)")) { 'Never (or before April 2020)' }
                Else { (("$($guest.signInActivity.lastSignInDateTime)" -split 'T')[0] -split ' ')[0] }
                $nonInteractive = If ([string]::IsNullOrWhiteSpace("$($guest.signInActivity.lastNonInteractiveSignInDateTime)")) { 'Never (or before April 2020)' }
                Else { (("$($guest.signInActivity.lastNonInteractiveSignInDateTime)" -split 'T')[0] -split ' ')[0] }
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

            $staleCount = ($staleGuests | Measure-Object).Count
            $totalGuestCount = ($totalGuests | Measure-Object).Count

            $discriminator = 'StaleGuestsReview'

            If ($totalGuestCount -gt 0) {
                $stalePercentage = ($staleCount / $totalGuestCount) * 100

                if ($stalePercentage -le 5) {
                    $discriminator = 'Low'
                }
                elseif ($stalePercentage -gt 5 -and $stalePercentage -le 10) {
                    $discriminator = 'Medium'
                }
                elseif ($stalePercentage -gt 10 -and $stalePercentage -le 20) {
                    $discriminator = 'High'
                }
                elseif ($stalePercentage -gt 20) {
                    $discriminator = 'Critical'
                }

                if ($staleCount -lt 15 -and $discriminator -in @('High', 'Critical')) {
                    $discriminator = 'Medium'
                }
            }
        }

        If (@($finding.AffectedObjects).Count -gt 0) {
            If ($discriminator -in @('StaleGuestsReview')) { Return $null }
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

Return Inspect-StaleGuestAccounts
