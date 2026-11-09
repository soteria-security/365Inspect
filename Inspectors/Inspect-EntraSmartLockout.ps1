$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-EntraSmartLockout {
    Try {
        $graph = "$(@($global:graphURI))"

        $cisThreshold = 10
        $cisDuration = 60
        $stigThreshold = 3
        $stigDuration = 900
        $defaultThreshold = 10
        $defaultDuration = 60

        $settings = @((Invoke-GraphRequest -Method GET -Uri "https://$graph/beta/settings").value | Where-Object { $_.displayName -eq 'Password Rule Settings' })

        If ($settings.Count -eq 0) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Password Rule Settings - Microsoft defaults in force'
                    Prop  = [PSCustomObject]@{
                        'Lockout Threshold'          = "$defaultThreshold (Microsoft default, not explicitly set)"
                        'Lockout Duration'           = "$defaultDuration seconds (Microsoft default, not explicitly set)"
                        'CIS Microsoft 365 v7.0.0'   = "Met. 5.2.3.8 asks for a threshold of $cisThreshold or less and 5.2.3.9 for a duration of at least $cisDuration seconds."
                        'DISA Entra ID STIG V1R1'    = "Not met. ENTR-ID-000140 requires a threshold of $stigThreshold and a duration of $stigDuration seconds or more."
                        'Effect'                     = 'No tenant-specific password protection object exists, so smart lockout runs on the Microsoft defaults. The defaults satisfy the CIS benchmark but not the DOD baseline, and no deliberate decision is recorded either way.'
                        'Remediation Path'           = 'Microsoft Entra admin center > Protection > Authentication methods > Password protection.'
                    }
                    State = ''
                }) | Out-Null
            Return $finding
        }

        $settingValues = If ($settings[0] -is [System.Collections.IDictionary]) { @($settings[0]['values']) } Else { @($settings[0].values) }

        $values = @{}
        foreach ($entry in $settingValues) {
            If ($entry.name) { $values[[string]$entry.name] = "$($entry.value)" }
        }

        $threshold = If ("$($values['LockoutThreshold'])" -match '^\d+$') { [int]$values['LockoutThreshold'] } Else { $null }
        $duration = If ("$($values['LockoutDurationInSeconds'])" -match '^\d+$') { [int]$values['LockoutDurationInSeconds'] } Else { $null }

        If ($null -eq $threshold -and $null -eq $duration) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Password Rule Settings - lockout values could not be read'
                    Prop  = [PSCustomObject]@{
                        'Assessment Coverage' = 'Not assessed. A Password Rule Settings object exists but returned neither LockoutThreshold nor LockoutDurationInSeconds.'
                        'Values Returned'     = If ($values.Keys.Count -gt 0) { (($values.Keys | Sort-Object) -join ', ') } Else { 'None' }
                        'Effect'              = 'The lockout configuration is reported as a coverage gap rather than as a clean result.'
                    }
                    State = ''
                }) | Out-Null
            Return $finding
        }

        $effectiveThreshold = If ($null -ne $threshold) { $threshold } Else { $defaultThreshold }
        $effectiveDuration = If ($null -ne $duration) { $duration } Else { $defaultDuration }

        $cisMet = ($effectiveThreshold -le $cisThreshold) -and ($effectiveDuration -ge $cisDuration)
        $stigMet = ($effectiveThreshold -le $stigThreshold) -and ($effectiveDuration -ge $stigDuration)

        $rows = [System.Collections.Generic.List[Object]]::new()
        $rows.Add([PSCustomObject]@{
                Name  = 'Password Rule Settings - smart lockout'
                Prop  = [PSCustomObject]@{
                    'Lockout Threshold'        = If ($null -ne $threshold) { "$threshold" } Else { "$defaultThreshold (Microsoft default, value not returned)" }
                    'Lockout Duration'         = If ($null -ne $duration) { "$duration seconds" } Else { "$defaultDuration seconds (Microsoft default, value not returned)" }
                    'CIS Microsoft 365 v7.0.0' = If ($cisMet) { "Met. 5.2.3.8 asks for a threshold of $cisThreshold or less and 5.2.3.9 for a duration of at least $cisDuration seconds." } Else { "Not met. 5.2.3.8 asks for a threshold of $cisThreshold or less and 5.2.3.9 for a duration of at least $cisDuration seconds." }
                    'DISA Entra ID STIG V1R1'  = If ($stigMet) { "Met. ENTR-ID-000140 requires a threshold of $stigThreshold and a duration of $stigDuration seconds or more." } Else { "Not met. ENTR-ID-000140 requires a threshold of $stigThreshold and a duration of $stigDuration seconds or more. This baseline applies to DOD tenants." }
                    'Remediation Path'         = 'Microsoft Entra admin center > Protection > Authentication methods > Password protection.'
                }
                State = ''
            }) | Out-Null

        # Meeting both baselines is a pass, so it returns no finding rather than being reported
        # at this finding's severity. A tenant meeting CIS but not the DOD bar is still reported,
        # which is why this finding's name names both baselines.
        If ($cisMet -and $stigMet) { Return $null }

        $finding.AffectedObjects = $rows

        Return $finding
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

Return Inspect-EntraSmartLockout
