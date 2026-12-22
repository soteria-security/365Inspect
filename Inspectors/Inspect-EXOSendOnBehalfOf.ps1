$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$path = @($global:deliverables_path)

Function Inspect-EXOSendOnBehalfOf {
    Try {
        if ((Test-path (Join-Path $path 'Exchange')) -eq $true) {
            $path = (Join-Path $path 'Exchange')
        }
        Else {
            $path = New-Item -ItemType Directory -Force -Path (Join-Path $path 'Exchange')
        }

        $results = [System.Collections.Generic.List[Object]]::new()
        $GrantSendOnBehalfTo = Get-Mailbox -ResultSize Unlimited | Where-Object { $_.GrantSendOnBehalfTo -like "*" }

        $domain = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/domains").value | Where-Object { $_.isDefault -eq $true }).id

        if ($GrantSendOnBehalfTo.Count -gt 0) {

            $guidPattern = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'

            Foreach ($mailbox in $GrantSendOnBehalfTo) {
                $errorMark = $Error.Count
                Try {
                    $result = [PSCustomObject]@{
                        Name  = $mailbox.Identity
                        Prop  = [PSCustomObject]@{

                        }
                        State = ''
                    }

                    $counter = 1

                    $mailbox.GrantSendOnBehalfTo | ForEach-Object {
                        If ($_ -match $guidPattern) {

                            $result.Prop | Add-Member -MemberType NoteProperty -Name ('Permissions Holder Name' + $counter) -Value (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users/$_").displayName
                            $result.Prop | Add-Member -MemberType NoteProperty -Name ('Permissions Holder UPN' + $counter) -Value (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users/$_").userPrincipalName
                            $counter++
                        }
                        Else {
                            $result.Prop | Add-Member -MemberType NoteProperty -Name ('Permissions Holder Name' + $counter) -Value (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users?`$filter=mail eq '$_@$domain'").Value.displayName
                            $result.Prop | Add-Member -MemberType NoteProperty -Name ('Permissions Holder UPN' + $counter) -Value (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users?`$filter=mail eq '$_@$domain'").Value.userPrincipalName
                            $counter++
                        }
                    }

                    $results.Add($result)
                }
                Catch {
                    Write-Output "Error processing mailbox $($mailbox.Identity): $($_.Exception.Message)"
                    While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                    Continue
                }
            }
        }

        $finding.AffectedObjects = $results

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

Inspect-EXOSendOnBehalfOf
