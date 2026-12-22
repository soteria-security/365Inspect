$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$rdapHelper = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Rdap-Helpers.ps1')

. $rdapHelper

Function Inspect-UpcomingDomainExpiration {
    Try {
        $domains = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/domains").Value | Where-Object { $_.Id -notlike "*.*microsoft*.com" }

        $domainCount = ($domains.Id | Measure-Object).Count

        If ($domainCount -eq 0) {
            Return $null
        }

        $expiringResults = [System.Collections.Generic.List[Object]]::new()
        $coverageResults = [System.Collections.Generic.List[Object]]::new()
        $verifiedCount = 0

        ForEach ($domain in $domains.Id) {
            $errorMark = $Error.Count

            Try {
                $registration = Get-DomainRegistrationInfo -Name $domain
            }
            Catch {
                Write-Warning "RDAP lookup failed for $($domain): $($_.Exception.Message)"
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }

                $registration = [PSCustomObject]@{
                    QueriedName      = $domain
                    RegisteredDomain = $null
                    ExpirationDate   = $null
                    DaysRemaining    = $null
                    Status           = 'LookupFailed'
                    Detail           = "$($_.Exception.Message)"
                }
            }

            If ($registration.Status -eq 'Found') {
                $verifiedCount += 1

                If ($registration.DaysRemaining -le 90) {
                    $status = If ($registration.DaysRemaining -le 0) { 'Registration Expired' } Else { 'Expires Within 90 Days' }

                    $expiringResults.Add([PSCustomObject]@{
                            Name  = [string]$domain
                            Prop  = [PSCustomObject]@{
                                'Status'            = $status
                                'Registered Domain' = $registration.RegisteredDomain
                                'Expiration Date'   = $registration.ExpirationDate.ToString('yyyy-MM-dd')
                                'Days Remaining'    = $registration.DaysRemaining
                                'Registration Data' = $registration.Source
                            }
                            State = ''
                        })
                }

                Continue
            }

            $coverageResults.Add([PSCustomObject]@{
                    Name  = [string]$domain
                    Prop  = [PSCustomObject]@{
                        'Status' = 'Registration expiration not verified'
                        'Reason' = $registration.Detail
                        'Action' = 'Verify the registration expiration date for this domain directly with the registrar of record.'
                    }
                    State = ''
                })
        }

        If (($verifiedCount -eq 0) -and (@($coverageResults).Count -gt 0)) {
            $finding.AffectedObjects = $coverageResults

            If (@($finding.AffectedObjects).Count -gt 0) {
                Return $finding
            }

            Return $null
        }

        If ((@($expiringResults).Count -gt 0) -or (@($coverageResults).Count -gt 0)) {
            ForEach ($row in $coverageResults) { $expiringResults.Add($row) }

            $finding.AffectedObjects = $expiringResults

            If (@($finding.AffectedObjects).Count -gt 0) {
                Return $finding
            }
        }

        Return $null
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

Return Inspect-UpcomingDomainExpiration
