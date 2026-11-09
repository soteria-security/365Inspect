$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-SharepointAnonLinks {
    Try {
        $startDate = (Get-Date).AddDays(-90)
        $endDate = (Get-Date)

        $results = Search-UnifiedAuditLog -StartDate $startDate -EndDate $endDate -RecordType 'SharePoint' -Operations "AnonymousLinkCreated", "AnonymousLinkUsed" -SessionId s -SessionCommand ReturnLargeSet -ResultSize 5000

        $sharingLinks = [System.Collections.Generic.List[Object]]::new()

        If ($results) {
            Foreach ($result in ($results.AuditData | ConvertFrom-Json)) {
                $item = [PSCustomObject]@{
                    File        = (($result).ObjectId -split 'sites/')[1]
                    LinkCreated = $result.CreationTime
                    SharedBy    = $result.UserId
                    Action      = $result.Operation
                    UserAgent   = $result.UserAgent
                    ClientIP    = $result.ClientIP
                }

                $item | Export-Csv -Path (Join-Path @($out_path) 'SharePoint-AnonymousLinksDetails.csv') -NoTypeInformation -Append

                If ($item.Action -eq 'AnonymousLinkCreated') {
                    $result = [PSCustomObject]@{
                        Name  = $item.File
                        Prop  = [PSCustomObject]@{
                            Action      = $item.Action
                            SharedBy    = $item.SharedBy
                            LinkCreated = $item.LinkCreated
                        }
                        State = ''
                    }

                    $sharingLinks.Add($result)
                }
                Elseif ($item.Action -eq 'AnonymousLinkUsed') {
                    $result = [PSCustomObject]@{
                        Name = $item.File
                        Prop = [PSCustomObject]@{
                            Action             = $item.Action
                            AccessedOnDateTime = $item.LinkCreated
                            AccessedFromIP     = $item.ClientIP
                        }
                    }
                    $sharingLinks.Add($result)
                }
            }

            $finding.AffectedObjects = $sharingLinks
        }

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
            Return $finding
        }
    }
    Catch {
        Write-Warning "Error message: $_"

        $message = $_.ToString()
        $exception = $_.Exception
        $strace = $_.ScriptStackTrace
        $failingline = $_.InvocationInfo.Line
        $positionmsg = $_.InvocationInfo.PositionMessage
        $pscommandpath = $_.InvocationInfo.PSCommandPath
        $failinglinenumber = $_.InvocationInfo.ScriptLineNumber
        $scriptname = $_.InvocationInfo.ScriptName
        Write-Warning $message
        Write-Verbose "Write to log"
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $pscommandpath -stacktrace $strace
        Write-Verbose "Errors written to log"
        Return $null
    }
}

return Inspect-SharepointAnonLinks
