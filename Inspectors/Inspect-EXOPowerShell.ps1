$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)


Function Inspect-EXOPowerShell {
    Try {

        if ((Test-path (Join-Path $path 'Exchange')) -eq $true) {
            $path = (Join-Path $path 'Exchange')
        }
        Else {
            $path = New-Item -ItemType Directory -Force -Path (Join-Path $path 'Exchange')
        }

        Try {
            $clientAccessRules = Get-ClientAccessRule | Where-Object { ($_.AnyOfProtocols -like "*PowerShell*" -and $_.Action -eq 'DenyAccess') -or ($_.ExceptAnyOfProtocols -like "*PowerShell*" -and $_.Action -eq 'AllowAccess') } -ErrorAction Stop
        }
        Catch {
            If ($_.Exception.Message -like "*The term 'Get-ClientAccessRule' is not recognized as a name of a cmdlet, function, script file, or executable program.*") {
                $clientAccessRules = $null
            }
        }

        if (($clientAccessRules | Measure-Object).count -eq 0) {
            $Users = Get-User -ResultSize Unlimited -Filter { RemotePowerShellEnabled -eq $true }

            If (($Users | Measure-Object).count -gt 0) {
                $Users | Export-Csv -Path (Join-Path $path 'ExchangePowerShellEnabledUsers.csv') -NoTypeInformation
                $results = [System.Collections.Generic.List[Object]]::new()

                ForEach ($user in $users) {
                    $result = [PSCustomObject]@{
                        Name  = $user.DisplayName
                        Prop  = [PSCustomObject]@{
                            Name    = $user.Name
                            Enabled = $user.AccountDisabled
                        }
                        State = ''
                    }

                    $results.Add($result)
                }

                $finding.AffectedObjects = $results
            }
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

Return Inspect-EXOPowerShell
