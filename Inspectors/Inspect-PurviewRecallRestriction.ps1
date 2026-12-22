$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseError = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseError.ps1')

. $licenseError

Function Inspect-PurviewRecallRestriction {
    Try {
        $dlpAvailable = $true
        $policies = $null
        $errorMark = $Error.Count
        Try {
            $policies = @(Get-DlpCompliancePolicy -ErrorAction Stop)
        }
        Catch {
            $dlpAvailable = $false
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        If (-not $dlpAvailable) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Microsoft Purview Data Loss Prevention is not available in this tenant'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Purview Data Loss Prevention'
                        'Effect'          = 'The Windows Recall endpoint restriction is a data loss prevention rule action, so no assessment is possible without Purview data loss prevention.'
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Purview Endpoint DLP'
            Return $finding
        }

        Function Get-RestrictionField {
            Param($Entry, [string]$Name)
            If ($null -eq $Entry) { Return '' }
            If ($Entry -is [System.Collections.IDictionary]) {
                If ($Entry.Contains($Name)) { Return "$($Entry[$Name])" }
                Return ''
            }
            Return "$($Entry.$Name)"
        }

        $endpointPolicies = @($policies | Where-Object {
                $locations = @($_.EndpointDlpLocation | Where-Object { $null -ne $_ })
                ($locations.Count -gt 0) -or ("$($_.Workload)" -match '(?i)endpoint|device')
            })

        $restrictionRows = [System.Collections.Generic.List[Object]]::new()
        $ruleReadFailures = [System.Collections.Generic.List[string]]::new()

        foreach ($policy in $policies) {
            $policyRules = @()
            $errorMark2 = $Error.Count
            Try {
                $policyRules = @(Get-DlpComplianceRule -Policy $policy.Name -ErrorAction Stop)
            }
            Catch {
                $ruleReadFailures.Add("$($policy.Name): $($_.Exception.Message)") | Out-Null
                While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
                continue
            }

            foreach ($rule in $policyRules) {
                foreach ($entry in @($rule.EndpointDlpRestrictions)) {
                    If ($null -eq $entry) { continue }
                    $setting = (Get-RestrictionField -Entry $entry -Name 'Setting').Trim()
                    If ([string]::IsNullOrWhiteSpace($setting)) { continue }
                    $value = (Get-RestrictionField -Entry $entry -Name 'Value').Trim()
                    $restrictionRows.Add([PSCustomObject]@{
                            PolicyName      = "$($policy.Name)"
                            PolicyMode      = "$($policy.Mode)"
                            PolicyEnforcing = ("$($policy.Mode)" -eq 'Enable')
                            RuleName        = "$($rule.Name)"
                            RuleEnabled     = ("$($rule.Disabled)" -ne 'True')
                            Setting         = $setting
                            Value           = $value
                            IsBlock         = ($value -match '(?i)^block$')
                        }) | Out-Null
                }
            }
        }

        $vocabulary = @($restrictionRows | ForEach-Object { $_.Setting } | Sort-Object -Unique)
        $recallRows = @($restrictionRows | Where-Object { $_.Setting -match '(?i)recall' })

        $rows = [System.Collections.Generic.List[Object]]::new()

        $matchDisclosure = 'Microsoft does not publish the serialized Setting name for the Recall restriction. The Set-DlpComplianceRule parameter reference enumerates the EndpointDlpRestrictions vocabulary as Print, CopyPaste, ScreenCapture, RemovableMedia, NetworkShare, and UnallowedApps, and omits Recall; the endpoint settings reference does not mention Recall at all; and the Recall data loss prevention article documents only the portal label. This inspector therefore matches the Setting name against the pattern "recall" at runtime rather than against a literal, and reports the full observed vocabulary so a tenant that carries the restriction under an unexpected name is still visible in the deliverable.'
        $scopeDisclosure = 'The restriction is read from the Purview rule store. Whether any device can act on it depends on the Intune side, which is assessed separately by Inspect-WindowsRecallGovernance: the SetDataLossPreventionProvider CSP node must name a provider, and Microsoft Purview is currently the only supported provider. A Block-mode restriction with no provider configured on the device enforces nothing.'

        $summary = [ordered]@{
            'DLP Policies Read'            = "$(@($policies).Count)"
            'Device-Scoped Policies'       = "$($endpointPolicies.Count)"
            'Endpoint Restrictions Found'  = "$($restrictionRows.Count)"
            'Recall Restrictions Found'    = "$($recallRows.Count)"
            'Observed Setting Vocabulary'  = $(If ($vocabulary.Count -gt 0) { ($vocabulary -join ', ') } Else { 'None. No rule in this tenant carries any EndpointDlpRestrictions entry.' })
            'Setting Name Resolution'      = $matchDisclosure
            'Device-Side Dependency'       = $scopeDisclosure
        }
        If ($ruleReadFailures.Count -gt 0) {
            $summary['Coverage Gap'] = "Rules could not be read for $($ruleReadFailures.Count) policy or policies, so their restrictions are not represented here. Detail: $(@($ruleReadFailures) -join ' | ')"
        }

        $rows.Add([PSCustomObject]@{
                Name  = 'Windows Recall endpoint restriction collection summary'
                Prop  = [PSCustomObject]$summary
                State = ''
            }) | Out-Null

        foreach ($row in $recallRows) {
            $enforcementNote = If (-not $row.IsBlock) { "The restriction is set to '$($row.Value)'. Only Block excludes sensitive content from a snapshot. Audit only logs the event and blocks nothing, and the user sees no notification." }
            ElseIf (-not $row.RuleEnabled) { 'The restriction is set to Block but the rule is disabled, so it evaluates nothing.' }
            ElseIf (-not $row.PolicyEnforcing) { "The restriction is set to Block but the parent policy is in '$($row.PolicyMode)' rather than Enable, so it evaluates without restricting." }
            Else { 'Block, in an enabled rule, in an enforcing policy.' }

            $rows.Add([PSCustomObject]@{
                    Name  = "$($row.PolicyName) / $($row.RuleName)"
                    Prop  = [PSCustomObject]@{
                        'Setting'            = $row.Setting
                        'Restriction Value'  = $row.Value
                        'Rule Enabled'       = "$($row.RuleEnabled)"
                        'Policy Mode'        = $row.PolicyMode
                        'Enforcement'        = $enforcementNote
                        'Match Method'       = 'SettingNamePattern'
                        'Device Dependency'  = $scopeDisclosure
                    }
                    State = ''
                }) | Out-Null
        }

        If ($recallRows.Count -eq 0) {
            foreach ($policy in $endpointPolicies) {
                $policySettings = @($restrictionRows | Where-Object { $_.PolicyName -eq "$($policy.Name)" } | ForEach-Object { "$($_.Setting)=$($_.Value)" } | Sort-Object -Unique)
                $rows.Add([PSCustomObject]@{
                        Name  = "$($policy.Name)"
                        Prop  = [PSCustomObject]@{
                            'Policy Mode'          = "$($policy.Mode)"
                            'Endpoint Restrictions' = $(If ($policySettings.Count -gt 0) { ($policySettings -join ', ') } Else { 'None' })
                            'Recall Restriction'   = 'Not present'
                            'Setting Name Resolution' = $matchDisclosure
                        }
                        State = ''
                    }) | Out-Null
            }
        }

        $enforcing = @($recallRows | Where-Object { $_.IsBlock -and $_.RuleEnabled -and $_.PolicyEnforcing })
        $blockNotLive = @($recallRows | Where-Object { $_.IsBlock -and (-not ($_.RuleEnabled -and $_.PolicyEnforcing)) })

        $key = If ($enforcing.Count -gt 0) { $null }
        ElseIf ($blockNotLive.Count -gt 0) { 'RecallRestrictionNotEnforced' }
        ElseIf ($recallRows.Count -gt 0) { 'RecallRestrictionAuditOnly' }
        ElseIf ($endpointPolicies.Count -gt 0) { 'NoRecallRestriction' }
        Else { 'NoEndpointDlpPolicies' }

        If ($null -eq $key) { Return $null }

        $finding.AffectedObjects = $rows

        Return $finding
    }
    Catch {
        If (Test-LicenseBlockedError -ErrorRecord $_) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Microsoft Purview Data Loss Prevention is not available in this tenant'
                    Prop  = [PSCustomObject]@{ 'Detail' = "$($_.Exception.Message)" }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Purview Endpoint DLP'
            Return $finding
        }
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

Return Inspect-PurviewRecallRestriction
