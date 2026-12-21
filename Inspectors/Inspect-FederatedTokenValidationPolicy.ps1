$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

# Import error log function
$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-FederatedTokenValidationPolicy {
    Try {
        # federatedTokenValidationPolicy is a beta singleton under /policies. The Get response may
        # wrap the object in a 'value' property (per the documented example) or return it at the root,
        # so handle both. validatingDomains is an abstract type (allDomains / enumeratedDomains) whose
        # rootDomains enum selects the enforcement level:
        #   all                              -> block cross-domain logins for every domain (secure)
        #   none                             -> allow sign-in without any domain match (least secure)
        #   allFederated / allManaged /
        #   enumerated / allManagedAndEnumeratedFederated -> partial enforcement (topology dependent)
        # Microsoft does not document what an unconfigured tenant returns, so a failed read is surfaced
        # for manual review rather than assumed secure or insecure.
        $rootDomains = $null
        $odataType   = $null
        $domainNames = $null
        $readOk      = $false

        $errorMark = $Error.Count
        Try {
            $response = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/federatedTokenValidationPolicy"
            $readOk   = $true

            $policy = If ($null -ne $response.value) { $response.value } Else { $response }
            $validatingDomains = $policy.validatingDomains

            If ($null -ne $validatingDomains) {
                $rootDomains = $validatingDomains.rootDomains
                $odataType   = $validatingDomains.'@odata.type'
                $domainNames = $validatingDomains.domainNames
            }
        }
        Catch {
            $readOk = $false
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        $results = [System.Collections.Generic.List[Object]]::new()

        If (-NOT $readOk) {
            $results.Add([PSCustomObject]@{
                    Name  = "federatedTokenValidationPolicy could not be retrieved"
                    Prop  = [PSCustomObject]@{
                        'Detail' = 'The beta policies/federatedTokenValidationPolicy resource returned no readable policy. It may not be configured in this tenant, or the beta endpoint was unavailable. Verify the cross-domain block rule manually.'
                    }
                    State = ''
                })

            Return $null
        }
        ElseIf ($rootDomains -eq 'all') {
            # Cross-domain block enforced for all domains; compliant, no finding.
            Return $null
        }
        ElseIf ([string]::IsNullOrEmpty([string]$rootDomains) -or $rootDomains -eq 'none') {
            $results.Add([PSCustomObject]@{
                    Name  = "Cross-domain federated sign-in block is not enforced"
                    Prop  = [PSCustomObject]@{
                        'rootDomains'           = If ([string]::IsNullOrEmpty([string]$rootDomains)) { 'not configured' } Else { [string]$rootDomains }
                        'validatingDomainsType' = If ($odataType) { [string]$odataType } Else { 'none' }
                    }
                    State = ''
                })

            $finding.AffectedObjects = $results
        }
        Else {
            # allFederated / allManaged / enumerated / allManagedAndEnumeratedFederated -> partial.
            $prop = [PSCustomObject]@{
                'rootDomains'           = [string]$rootDomains
                'validatingDomainsType' = If ($odataType) { [string]$odataType } Else { '' }
            }

            If ($domainNames) {
                $prop | Add-Member -NotePropertyName 'domainNames' -NotePropertyValue ($domainNames -join ', ')
            }

            $results.Add([PSCustomObject]@{
                    Name  = "Cross-domain federated sign-in block is only partially enforced"
                    Prop  = $prop
                    State = ''
                })

            $finding.AffectedObjects = $results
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

Return Inspect-FederatedTokenValidationPolicy
