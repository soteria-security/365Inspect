$ErrorActionPreference = "Stop"

# Import error log function

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-EXOMailboxeswithHiddenFolders {
    Try {
        $results = [System.Collections.ArrayList]::new()
        
        $defaultHiddenFolders = @(
            "Recoverable Items",
            "Calendar Logging",
            "Sync Issues",
            "Conversation History",
            "RSS Subscriptions",
            "Files",
            "Working Set",
            "Search Folders",
            "Configuration",
            "Freebusy Data",
            "News Feed",
            "DlpOutbox",
            "Mailbox Dumpster",
            "Substrate",
            "Social Activity Notifications",
            "Spooler Queue",
            "Schedule",
            "SyncRoot",
            "Yammer Root",
            "TeamChat",
            "PeopleCentricTriage",
            "Mailbox Associations",
            "Quick Step Settings",
            "Views",
            "Recipient Cache",
            "Location",
            "CalendarSync",
            "SkypeSpaces",
            "AuditLog",
            "Inference",
            "Clutter"
        )

        $wellKnownFolders = @("ArchiveDeletedItems", "ArchiveMsgFolderRoot", "ArchiveRecoverableItemsDeletions", "ArchiveRecoverableItemsPurges", "ArchiveRecoverableItemsRoot", "ArchiveRecoverableItemsVersions", "ArchiveRoot", "Calendar", "Conflicts", "Contacts", "ConversationHistory", "DeletedItems", "Drafts", "Inbox", "Journal", "JunkEmail", "LocalFailures", "MsgFolderRoot", "Notes", "Outbox", "PublicFoldersRoot", "QuickContacts", "RecipientCache", "RecoverableItemsDeletions", "RecoverableItemsPurges", "RecoverableItemsRoot", "RecoverableItemsVersions", "Root", "SearchFolders", "SentItems", "ServerFailures", "SyncIssues", "Tasks", "ToDoSearch", "VoiceMail")

        $users = [System.Collections.ArrayList]::new()

        $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/Users?`$filter=accountEnabled eq true")
        $users.AddRange(($query).Value) | Out-Null

        If ($query.'@odata.nextlink') {
            While ($query.'@odata.nextlink') {
                $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
                $Users.AddRange($query.Value) | Out-Null
            }
        }

        $users = @($users | Where-Object { (-NOT [string]::IsNullOrEmpty($_.assignedLicenses)) } | ForEach-Object {
                [PSCustomObject]@{ id = $_.id; displayName = $_.displayName; userPrincipalName = $_.userPrincipalName; assignedLicenses = $_.assignedLicenses }
            } | Sort-Object displayName)

        $notHosted = 0
        Try {
            $exoIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            ForEach ($mailbox in @(Get-EXOMailbox -ResultSize Unlimited -PropertySets Minimum -ErrorAction Stop)) {
                [void]$exoIds.Add("$($mailbox.ExternalDirectoryObjectId)")
            }
            $hosted = @($users | Where-Object { $exoIds.Contains("$($_.id)") })
            $notHosted = $users.Count - $hosted.Count
            $users = $hosted
        }
        Catch {
            Write-Host "Inspect-EXOMailboxeswithHiddenFolders: the Exchange Online mailbox inventory could not be read ($($_.Exception.Message)), so every licensed user is read through Graph." -ForegroundColor Yellow
        }

        $failed = [System.Collections.Generic.List[string]]::new()

        Foreach ($user in $users.userPrincipalName) {
            Try {
                $mailboxSettings = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users/$user/mailboxSettings" -ErrorAction Stop)

                if ($mailboxSettings) {
                    $hiddenMailboxFolders = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users/$user/mailFolders/?includeHiddenFolders=true&`$filter=isHidden eq true").Value

                    If ($hiddenMailboxFolders) {
                        $exports = [System.Collections.ArrayList]::new()

                        Foreach ($folder in $hiddenMailboxFolders) {
                            If ($folder.DisplayName -notin $defaultHiddenFolders) {

                                If ($folder.wellKnownName -in $wellKnownFolders) {
                                    $isWellKnown = $true
                                }
                                Else {
                                    $isWellKnown = $false
                                }

                                $export = [PSCustomObject]@{
                                    Name  = $user
                                    Prop  = [PSCustomObject]@{
                                        Hidden                        = $folder.isHidden
                                        FolderName                    = $folder.DisplayName
                                        FolderID                      = $folder.Id
                                        'Is WellKnown/Default Folder' = $isWellKnown
                                        wellKnownName                 = $folder.wellKnownName
                                        ItemCount                     = $folder.totalItemCount
                                        childFolderCount              = $folder.childFolderCount
                                    }
                                    State = ''
                                }

                                $exports.Add($export) | Out-Null
                            }

                            $result = $exports | Group-Object Name

                            ForEach ($mailbox in $result) {
                                $mailboxResult = [pscustomobject]@{
                                    Name  = $mailbox.Name
                                    Prop  = @($mailbox.Group.Prop)
                                    State = ''
                                }

                                $results.Add($mailboxResult) | Out-Null
                            }
                        }
                    }
                }
            }
            catch {
                If ("$_ $($_.Exception.Message)" -match 'MailboxNotEnabledForRESTAPI') {
                    $notHosted++
                }
                Else {
                    $failed.Add("$($user): $($_.Exception.Message)")
                }
            }
        }

        If ($notHosted -gt 0) {
            Write-Host "Inspect-EXOMailboxeswithHiddenFolders: $notHosted licensed user(s) have no Exchange Online mailbox (on-premises, or no mailbox) and were not assessed." -ForegroundColor Yellow
        }

        If (($failed.Count -gt 0) -and (-not $results)) {
            Throw "Inspect-EXOMailboxeswithHiddenFolders: $($failed.Count) of $($users.Count) Exchange Online mailbox(es) could not be read, so a clean result cannot be claimed. First failure: $($failed[0])"
        }

        If ($results) {
            $finding.AffectedObjects.Add($results) | Out-Null
        }

        If ((($failed.Count -gt 0) -or ($notHosted -gt 0)) -and $results) {
            $coverage = [PSCustomObject]@{
                'Licensed users without an Exchange Online mailbox (not assessed)' = $notHosted
            }
            If ($failed.Count -gt 0) {
                $coverage | Add-Member -NotePropertyName 'Mailboxes not read' -NotePropertyValue "$($failed.Count) of $($users.Count)"
                $coverage | Add-Member -NotePropertyName 'First failure' -NotePropertyValue $failed[0]
            }
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Coverage'
                    Prop  = $coverage
                    State = ''
                }) | Out-Null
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
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Write-Verbose "Errors written to log"
        Throw
    }
}

return Inspect-EXOMailboxeswithHiddenFolders
