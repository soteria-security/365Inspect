$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-SimPhish {
    Try {
        $rules = Get-TransportRule | Where-Object { ($_.State -eq "Enabled") -and (($_.Identity -like "*phish*") -or ($null -ne $_.HeaderContainsMessageHeader) -or ($_.HeaderContainsMessageHeader -like "X-MS-Exchange-Organization-SkipSafe*Processing") -or (($_.SetSCL -eq "-1") -and ($null -ne $_.SenderIpRanges))) } 

        $bypasses = [System.Collections.Generic.List[Object]]::new()

        If (($rules | measure-object).count -gt 0) {
            $path = New-Item -ItemType Directory -Force -Path (Join-Path (Join-Path (Join-Path $path 'Exchange') 'Mail-Flow-Rules') 'Simulated-Phishing')

            ForEach ($rule in $rules) {
                $name = $rule.Name

                $pattern = '[\\\[\]\{\}/():;\*\"#<>\$&+!`|=\?@\s'']'

                $name = $name -replace $pattern, '-'

                $rule | ConvertTo-Json -Depth 10 | Out-File -LiteralPath (Join-Path $path "$($name)_Simulated-Phish-Spam-Bypass-Rule.json")

                If ($rule.SetHeaderName -eq "X-MS-Exchange-Organization-SkipSafeLinksProcessing") {
                    $bypasses.Add("$($rule.Name) : Safe Links Bypass")
                }
                If ($rule.SetHeaderName -eq "X-MS-Exchange-Organization-SkipSafeAttachmentProcessing") {
                    $bypasses.Add("$($rule.Name) : Safe Attachments Bypass")
                }
                If ($rule.SetHeaderName -eq "X-Forefront-Antispam-Report") {
                    $bypasses.Add("$($rule.Name) : Spam Bypass")
                }
                If ($rule.SetHeaderName -eq "X-MS-Exchange-Organization-BypassClutter") {
                    $bypasses.Add("$($rule.Name) : Junk Folder Bypass")
                }
                If (($rule.HeaderContainsMessageHeader -eq "X-PHISHTEST") -or ($rule.HeaderContainsMessageHeader -eq "X-PhishingTackle") -or ($rule.HeaderContainsMessageHeader -eq "X-EPHISHIENCY")) {
                    $bypasses.Add("$($rule.Name) : Use of default simulated phishing platform header")
                }
            }
        }

        If ($bypasses) {
            $allBypasses = $bypasses | Sort-Object

            $finding.AffectedObjects = $allBypasses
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

return Inspect-SimPhish
