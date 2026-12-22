$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-EntraSmartLockout {
    Try {
        $graph = "$(@($global:graphURI))"

        $cisThreshold = 10
        $cisDuration = 60
        $defaultThreshold = 10
        $defaultDuration = 60

        $settings = @((Invoke-GraphRequest -Method GET -Uri "https://$graph/beta/settings").value | Where-Object { $_.displayName -eq 'Password Rule Settings' })

        If ($settings.Count -eq 0) {
            Return $null
        }

        $settingValues = If ($settings[0] -is [System.Collections.IDictionary]) { @($settings[0]['values']) } Else { @($settings[0].values) }

        $values = @{}
        foreach ($entry in $settingValues) {
            If ($entry.name) { $values[[string]$entry.name] = "$($entry.value)" }
        }

        $threshold = If ("$($values['LockoutThreshold'])" -match '^\d+$') { [int]$values['LockoutThreshold'] } Else { $null }
        $duration = If ("$($values['LockoutDurationInSeconds'])" -match '^\d+$') { [int]$values['LockoutDurationInSeconds'] } Else { $null }

        If ($null -eq $threshold -and $null -eq $duration) {
            Return $null
        }

        $effectiveThreshold = If ($null -ne $threshold) { $threshold } Else { $defaultThreshold }
        $effectiveDuration = If ($null -ne $duration) { $duration } Else { $defaultDuration }

        $cisMet = ($effectiveThreshold -le $cisThreshold) -and ($effectiveDuration -ge $cisDuration)

        $rows = [System.Collections.Generic.List[Object]]::new()
        $rows.Add([PSCustomObject]@{
                Name  = 'Password Rule Settings - smart lockout'
                Prop  = [PSCustomObject]@{
                    'Lockout Threshold'        = If ($null -ne $threshold) { "$threshold" } Else { "$defaultThreshold (Microsoft default, value not returned)" }
                    'Lockout Duration'         = If ($null -ne $duration) { "$duration seconds" } Else { "$defaultDuration seconds (Microsoft default, value not returned)" }
                    'CIS Microsoft 365 v7.0.0' = If ($cisMet) { "Met. 5.2.3.8 asks for a threshold of $cisThreshold or less and 5.2.3.9 for a duration of at least $cisDuration seconds." } Else { "Not met. 5.2.3.8 asks for a threshold of $cisThreshold or less and 5.2.3.9 for a duration of at least $cisDuration seconds." }
                    'Remediation Path'         = 'Microsoft Entra admin center > Protection > Authentication methods > Password protection.'
                }
                State = ''
            }) | Out-Null

        $key = If (-not $cisMet) { 'LockoutBelowBaseline' }
        Else { 'LockoutAtBaseline' }

        $finding.AffectedObjects = $rows
        If ($key -in @('LockoutAtBaseline')) { Return $null }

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
