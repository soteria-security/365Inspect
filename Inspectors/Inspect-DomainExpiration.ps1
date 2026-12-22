$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$rdapHelper = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Rdap-Helpers.ps1')

. $rdapHelper

Function Inspect-DomainExpiration {
    Try {
        $domains = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/domains").Value | Where-Object { $_.Id -notlike "*.*microsoft*.com" }

        $domainCount = ($domains.Id | Measure-Object).Count

        If ($domainCount -eq 0) {
            Return $null
        }

        $expiredResults = [System.Collections.Generic.List[Object]]::new()
        $coverageResults = [System.Collections.Generic.List[Object]]::new()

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
                If ($registration.DaysRemaining -le 0) {
                    $expiredResults.Add([PSCustomObject]@{
                            Name  = [string]$domain
                            Prop  = [PSCustomObject]@{
                                'Status'             = 'Registration Expired'
                                'Registered Domain'  = $registration.RegisteredDomain
                                'Expiration Date'    = $registration.ExpirationDate.ToString('yyyy-MM-dd')
                                'Days Since Expiry'  = [Math]::Abs($registration.DaysRemaining)
                                'Registration Data'  = $registration.Source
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

        If (@($expiredResults).Count -gt 0) {
            ForEach ($row in $coverageResults) { $expiredResults.Add($row) }

            $finding.AffectedObjects = $expiredResults

            If (@($finding.AffectedObjects).Count -gt 0) {
                Return $finding
            }

            Return $null
        }

        If (@($coverageResults).Count -gt 0) {
            $finding.AffectedObjects = $coverageResults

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

Return Inspect-DomainExpiration
