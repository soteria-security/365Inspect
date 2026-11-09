$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-SharepointSharingLinks {
    Try {
        $startDate = (Get-Date).AddDays(-90)
        $endDate = (Get-Date)

        $results = Search-UnifiedAuditLog -StartDate $startDate -EndDate $endDate -RecordType 'SharePointSharingOperation' -Operations 'companylinkcreated', 'anonymouslinkcreated', 'securelinkcreated', 'sharinginvitationcreated', 'sharingset', 'accessrequestupdated', 'anonymouslinkupdated', 'sharinginvitationupdated', 'companylinkused', 'anonymouslinkused', 'securelinkused', 'addedtosecurelink' -SessionId s -SessionCommand ReturnLargeSet -ResultSize 5000

        $sharingLinks = [System.Collections.Generic.List[Object]]::new()

        If ($results) {
            Foreach ($result in ($results.AuditData | ConvertFrom-Json -Depth 10)) {
                $item = [PSCustomObject]@{
                    File        = $result.SourceRelativeUrl
                    LinkCreated = $result.CreationTime
                    SharedBy    = $result.UserId
                    Action      = $result.Operation
                    UserAgent   = $result.UserAgent
                    ClientIP    = $result.ClientIP
                }

                $item | Export-Csv -Path (Join-Path @($out_path) 'SharePoint-SharingLinksDetails.csv') -NoTypeInformation -Append

                If ($item.Action -match 'LinkCreated') {
                    $result = [PSCustomObject]@{
                        Name  = $item.File
                        Prop  = [PSCustomObject]@{
                            Action      = $item.Action
                            SharedBy    = $item.SharedBy
                            LinkCreated = $item.LinkCreated
                            LinkType    = $(($item.Action -split 'LinkCreated')[0])
                        }
                        State = ''
                    }

                    $sharingLinks.Add($result)
                    #$sharingLinks += "$($item.File) shared by $($Item.SharedBy) on $($item.LinkCreated) with link type $(($item.Action -split 'LinkCreated')[0])."
                }
                ElseIf (($item.Action -match 'LinkUsed') -and ($item.Action -ne 'AnonymousLinkUsed')) {
                    $result = [PSCustomObject]@{
                        Name = $item.File
                        Prop = [PSCustomObject]@{
                            Action             = $item.Action
                            AccessedOnDateTime = $item.LinkCreated
                            SharedBy           = $item.SharedBy
                            AccessedFromIP     = $item.ClientIP
                            LinkType           = $(($item.Action -split 'LinkCreated')[0])
                        }
                    }

                    $sharingLinks.Add($result)
                    #$sharingLinks += "$($item.File) accessed on $($item.LinkCreated) by $($Item.SharedBy) from IP Address $($Item.ClientIP) using link type $(($item.Action -split 'LinkUsed')[0])."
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
                    #$sharingLinks += "$($item.File) accessed anonymously on $($item.LinkCreated) from IP Address $($Item.ClientIP)."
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
    }
}

return Inspect-SharepointSharingLinks
