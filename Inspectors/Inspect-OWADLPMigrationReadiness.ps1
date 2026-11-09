$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-OWADLPMigrationReadiness {
    Try {
        $unsupportedPredicates = @(
            'HasSenderOverride','ExceptIfHasSenderOverride',
            'FromAddressContainsWords','ExceptIfFromAddressContainsWords',
            'FromAddressMatchesPatterns','ExceptIfFromAddressMatchesPatterns',
            'SenderDomainIs','ExceptIfSenderDomainIs',
            'SenderIPRanges','ExceptIfSenderIPRanges',
            'RecipientAddressContainsWords','ExceptIfRecipientAddressContainsWords',
            'RecipientAddressMatchesPatterns','ExceptIfRecipientAddressMatchesPatterns',
            'RecipientDomainIs','ExceptIfRecipientDomainIs',
            'ContentCharacterSetContainsWords','ExceptIfContentCharacterSetContainsWords',
            'DocumentIsPasswordProtected','ExceptIfDocumentIsPasswordProtected',
            'DocumentIsUnsupported','ExceptIfDocumentIsUnsupported',
            'ProcessingLimitExceeded','ExceptIfProcessingLimitExceeded',
            'AnyOfToHeaderMemberOf','ExceptIfAnyOfToHeaderMemberOf',
            'FromMemberOf','ExceptIfFromMemberOf'
        )

        $orgConfig = $null
        Try { $orgConfig = Get-OrganizationConfig -ErrorAction Stop } Catch { Return $null }
        $dlpViaDcsEnabled = $orgConfig.DlpViaDcsEnabled

        $policies = $null
        Try {
            $policies = @(Get-DlpCompliancePolicy -ErrorAction Stop | Where-Object {
                $_.Mode -eq 'Enable' -and ($_.ExchangeLocation -or $_.Workload -match 'Exchange')
            })
        } Catch { Return $null }

        if ($policies.Count -eq 0) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()
        foreach ($policy in $policies) {
            Try {
                $rules = Get-DlpComplianceRule -Policy $policy.Name -ErrorAction Stop
                foreach ($rule in $rules) {
                    if ($rule.Disabled -eq $true) { continue }
                    $incompatible = [System.Collections.Generic.List[string]]::new()
                    foreach ($pred in $unsupportedPredicates) {
                        $propVal = $rule.PSObject.Properties[$pred]
                        if ($null -ne $propVal -and -not [string]::IsNullOrEmpty($propVal.Value)) {
                            $incompatible.Add($pred)
                        }
                    }
                    if ($incompatible.Count -gt 0) {
                        $rows.Add([PSCustomObject]@{
                            Name  = "$($policy.Name) / $($rule.Name)"
                            Prop  = [PSCustomObject]@{
                                'PolicyName'             = $policy.Name
                                'RuleName'               = $rule.Name
                                'DlpViaDcsEnabled'       = [string]$dlpViaDcsEnabled
                                'IncompatiblePredicates' = ($incompatible -join ', ')
                                'CurrentRisk'            = if ($dlpViaDcsEnabled) { 'ACTIVE GAP: these predicates are not evaluating in OWA now' } else { 'PENDING GAP: these predicates will stop evaluating when DlpViaDcsEnabled is set to True' }
                            }
                            State = ''
                        })
                    }
                }
            } Catch { Continue }
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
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

Return Inspect-OWADLPMigrationReadiness
