$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-MailDKIMEnabled {
    Try {
        Function Resolve-ExoValue($value) {
            If ($null -eq $value) { Return '' }
            If ($value -is [string]) { Return $value }

            ForEach ($candidate in @('Address', 'Domain', 'DomainName', 'Name', 'Value')) {
                If ($value.PSObject.Properties.Name -contains $candidate) {
                    $inner = $value.$candidate
                    If (($inner -is [string]) -and -not [string]::IsNullOrWhiteSpace($inner)) { Return $inner }
                }
            }

            Return "$value"
        }

        $dkimConfigs = @(Get-DkimSigningConfig)
        $acceptedDomains = @(Get-AcceptedDomain -ResultSize Unlimited)

        $configByDomain = @{}

        ForEach ($config in $dkimConfigs) {
            $configDomain = Resolve-ExoValue $config.Domain

            If ([string]::IsNullOrWhiteSpace($configDomain)) { Continue }

            $configByDomain[$configDomain.ToLowerInvariant()] = $config
        }

        $initialDomain = ''

        ForEach ($domainObject in $acceptedDomains) {
            $candidate = Resolve-ExoValue $domainObject.DomainName

            If ($candidate -like '*.onmicrosoft.com' -and $candidate -notlike '*.mail.onmicrosoft.com') {
                $initialDomain = $candidate
                Break
            }
        }

        $signedAs = If ([string]::IsNullOrWhiteSpace($initialDomain)) { 'Tenant *.onmicrosoft.com domain' } Else { $initialDomain }

        $brokenStatuses = @('CnameMissing', 'NoDKIMKeys')

        $noConfigDomains = [System.Collections.Generic.List[Object]]::new()
        $notEnabledDomains = [System.Collections.Generic.List[Object]]::new()
        $enabledNotValidDomains = [System.Collections.Generic.List[Object]]::new()

        ForEach ($domainObject in $acceptedDomains) {
            $domain = Resolve-ExoValue $domainObject.DomainName

            If ([string]::IsNullOrWhiteSpace($domain)) { Continue }
            If ($domain -like '*.onmicrosoft.com') { Continue }

            $domainType = Resolve-ExoValue $domainObject.DomainType

            $config = $configByDomain[$domain.ToLowerInvariant()]

            If ($null -eq $config) {
                $noConfigDomains.Add([PSCustomObject]@{
                        Name  = $domain
                        Prop  = [PSCustomObject]@{
                            DkimState        = 'No signing configuration exists'
                            DomainType       = $domainType
                            Enabled          = 'False'
                            Status           = 'Not configured'
                            Selector1CNAME   = 'Not issued'
                            Selector2CNAME   = 'Not issued'
                            OutboundSignedAs = $signedAs
                        }
                        State = ''
                    })

                Continue
            }

            $status = Resolve-ExoValue $config.Status
            $selector1 = Resolve-ExoValue $config.Selector1CNAME
            $selector2 = Resolve-ExoValue $config.Selector2CNAME

            If (-not $config.Enabled) {
                $notEnabledDomains.Add([PSCustomObject]@{
                        Name  = $domain
                        Prop  = [PSCustomObject]@{
                            DkimState        = 'Configured but not enabled'
                            DomainType       = $domainType
                            Enabled          = 'False'
                            Status           = $status
                            Selector1CNAME   = $selector1
                            Selector2CNAME   = $selector2
                            OutboundSignedAs = $signedAs
                        }
                        State = ''
                    })

                Continue
            }

            If ($status -in $brokenStatuses) {
                $enabledNotValidDomains.Add([PSCustomObject]@{
                        Name  = $domain
                        Prop  = [PSCustomObject]@{
                            DkimState        = 'Enabled but not signing'
                            DomainType       = $domainType
                            Enabled          = 'True'
                            Status           = $status
                            Selector1CNAME   = $selector1
                            Selector2CNAME   = $selector2
                            OutboundSignedAs = $signedAs
                        }
                        State = ''
                    })
            }
        }

        $results = [System.Collections.Generic.List[Object]]::new()

        If ($noConfigDomains.Count -gt 0) { $results.AddRange($noConfigDomains) }
        If ($notEnabledDomains.Count -gt 0) { $results.AddRange($notEnabledDomains) }
        If ($enabledNotValidDomains.Count -gt 0) { $results.AddRange($enabledNotValidDomains) }

        If ($results.Count -gt 0) {
            $finding.AffectedObjects = $results

            $discriminator = If ($noConfigDomains.Count -gt 0) { 'NoDkimConfig' }
            ElseIf ($notEnabledDomains.Count -gt 0) { 'DomainsWithoutDkim' }
            Else { 'DkimEnabledNotValid' }

            If ($discriminator -in @('DomainsWithoutDkim', 'NoDkimConfig')) { Return $null }
        }

        # Deliberately NOT the [string]::IsNullOrEmpty($finding.AffectedObjects) idiom used
        # elsewhere in the corpus. Converting a collection to string uses each element's base
        # ToString(), and System.Management.Automation.PSCustomObject.ToString() returns an empty
        # string, so a collection holding exactly ONE Name/Prop/State object stringifies to ''
        # and IsNullOrEmpty reports true. That silently drops the finding for any tenant with a
        # single affected domain, which is the common case here.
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

return Inspect-MailDKIMEnabled
