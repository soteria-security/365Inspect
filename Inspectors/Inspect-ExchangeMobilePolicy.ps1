$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-ExchangeMobilePolicy {

    Try {
        if ((Test-path (Join-Path $path 'Exchange')) -eq $true) {
            $path = (Join-Path $path 'Exchange')
        }
        Else {
            $path = New-Item -ItemType Directory -Force -Path (Join-Path $path 'Exchange')
        }
        
        $mobilePolicy = Get-MobileDeviceMailboxPolicy

        $results = [System.Collections.Generic.List[Object]]::new()

        Foreach ($policy in $mobilePolicy) {
            $result = [PSCustomObject]@{
                Name  = $policy.Name
                Prop  = [PSCustomObject]@{
                    'Is Default'                        = $policy.IsDefault
                    'Require Password'                  = $policy.PasswordEnabled
                    'Non-provisionable Devices Allowed' = If ($policy.AllowNonProvisionableDevices) {
                        "$($policy.AllowNonProvisionableDevices) - See " + ('{"Url": "https://learn.microsoft.com/en-us/powershell/module/exchange/new-mobiledevicemailboxpolicy?view=exchange-ps#-allownonprovisionabledevices","Text": "potential risk"}' | ConvertFrom-JSON) + '.'
                    }
                    Else {
                        $($policy.AllowNonProvisionableDevices)
                    }
                    'POP/IMAP Allowed'                  = $policy.AllowPOPIMAPEmail
                    'Consumer Email Accounts Allowed'   = $policy.AllowConsumerEmail
                    'Full Policy Details'               = "See the complete policy details at $(Join-Path (Join-Path $path 'Exchange') "$($policy.name)_MobileDeviceMailboxPolicy.json")"
                }
                State = ''
            }

            $results.Add($result)
            $policy | ConvertTo-Json -Depth 10 | Out-File -LiteralPath (Join-Path $path "$($policy.name)_MobileDeviceMailboxPolicy.json")
        }

        if ($null -ne $results -and $results.Count -gt 0) { $finding.AffectedObjects = $results }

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

Return Inspect-ExchangeMobilePolicy
