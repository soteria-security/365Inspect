$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$path = @($global:deliverables_path)

Function Inspect-SPOSensitiveDocumentOversharing {
	Try {
		[string]$clientID   = (Get-MgContext).ClientId
		[string]$thumbprint = (Get-MgContext).CertificateThumbprint
		[string]$org        = "$(@($global:tenantDomain))"

		# $sensitiveSites maps siteUrl -> hashtable with keys LabelHits and DlpHits (both lists of strings)
		$sensitiveSites = @{}

		# -------------------------------------------------------------------------
		# -------------------------------------------------------------------------
		$labelCoverage       = 'Unknown'
		$labelRowsRead       = 0
		$labelReportedTotal  = 0
		$labelUnreadable     = 0
		$partitionsUnread    = 0
		$labelBudgetHit      = $false

		$labelBudgetSeconds = If ($global:LabelSearchBudgetSeconds -gt 0) { [int]$global:LabelSearchBudgetSeconds } Else { 900 }
		$labelDeadline      = (Get-Date).AddSeconds($labelBudgetSeconds)

		$errorMark3 = $Error.Count
		Try {
			$graphSearchUri = "https://$(@($global:graphURI))/beta/search/query"

			$searchRegion = 'NAM'
			$errorMark = $Error.Count
			Try {
				$rootSite = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/sites/root?`$select=siteCollection"
				If (-not [string]::IsNullOrWhiteSpace($rootSite.siteCollection.dataLocationCode)) {
					$searchRegion = "$($rootSite.siteCollection.dataLocationCode)"
				}
			}
			Catch {
				Write-Warning "Inspect-SPOSensitiveDocumentOversharing: could not read siteCollection.dataLocationCode; defaulting search region to NAM - $($_.Exception.Message)"
				While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
			}

			$labels = @(Get-Label -SkipValidations -ErrorAction Stop)
			$labelNameById = @{}
			Foreach ($lbl in $labels) {
				$guid = "$($lbl.ImmutableId)"
				If ([string]::IsNullOrWhiteSpace($guid)) { $guid = "$($lbl.Guid)" }
				If ([string]::IsNullOrWhiteSpace($guid)) { Continue }
				$labelNameById[$guid] = If (-not [string]::IsNullOrWhiteSpace($lbl.DisplayName)) { "$($lbl.DisplayName)" } Else { "$($lbl.Name)" }
			}

			If ($labelNameById.Count -eq 0) {
				Write-Warning 'Inspect-SPOSensitiveDocumentOversharing: no sensitivity labels resolved from Get-Label; skipping the labeled-file enumeration.'
			}
			Else {
				$pageSize     = 500
				$maxFrom      = 1000
				$queryReach   = $maxFrom + $pageSize
				$maxSplitDepth = 16
				$rangeFloor = [datetime]'1970-01-01'
				$seenHitIds    = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

				$queue = [System.Collections.Generic.Queue[object]]::new()
				Foreach ($guid in $labelNameById.Keys) {
					$queue.Enqueue([PSCustomObject]@{ Guid = $guid; From = $null; To = $null; Depth = 0 })
				}

				Function Get-LabelPartitionQuery {
					Param($Partition)
					$q = "InformationProtectionLabelId:$($Partition.Guid)"
					If ($null -ne $Partition.From -and $null -ne $Partition.To) {
						$q += " AND LastModifiedTime>=$($Partition.From.ToString('yyyy-MM-dd')) AND LastModifiedTime<$($Partition.To.ToString('yyyy-MM-dd'))"
					}
					Return $q
				}

				While ($queue.Count -gt 0) {
					If ((Get-Date) -ge $labelDeadline) {
						$labelBudgetHit   = $true
						$partitionsUnread = $queue.Count
						Break
					}

					$partition  = $queue.Dequeue()
					$queryString = Get-LabelPartitionQuery -Partition $partition
					$labelName   = If ($labelNameById.ContainsKey($partition.Guid)) { $labelNameById[$partition.Guid] } Else { 'Unknown Label' }

					$partitionTotal = $null
					$errorMark2 = $Error.Count
					Try {
						$probeBody = @{
							requests = @(
								@{
									entityTypes = @('driveItem')
									query       = @{ queryString = $queryString }
									fields      = @('name', 'webUrl')
									size        = 1
									from        = 0
									region      = $searchRegion
								}
							)
						}
						$probeResponse = Invoke-GraphRequest -Method POST -Uri $graphSearchUri `
							-Body ($probeBody | ConvertTo-Json -Depth 10) -ContentType 'application/json'
						$partitionTotal = [int]$probeResponse.value[0].hitsContainers[0].total
					}
					Catch {
						Write-Warning "Inspect-SPOSensitiveDocumentOversharing: size probe failed for partition [$($queryString)]; reading it unprobed - $($_.Exception.Message)"
						$partitionTotal = $null
						While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
					}

					If ($null -ne $partitionTotal) {
						$labelReportedTotal += $partitionTotal
						If ($partitionTotal -eq 0) { Continue }

						If ($partitionTotal -gt $queryReach -and $partition.Depth -lt $maxSplitDepth) {
							$from = If ($null -ne $partition.From) { $partition.From } Else { $rangeFloor }
							$to = If ($null -ne $partition.To) { $partition.To } Else { (Get-Date).Date.AddDays(1) }
							$span = $to - $from
							If ($span.TotalDays -gt 1) {
								$mid = $from.AddDays([math]::Floor($span.TotalDays / 2))
								$labelReportedTotal -= $partitionTotal
								$queue.Enqueue([PSCustomObject]@{ Guid = $partition.Guid; From = $from; To = $mid; Depth = $partition.Depth + 1 })
								$queue.Enqueue([PSCustomObject]@{ Guid = $partition.Guid; From = $mid; To = $to; Depth = $partition.Depth + 1 })
								Continue
							}
							$labelUnreadable += ($partitionTotal - $queryReach)
						}
						ElseIf ($partitionTotal -gt $queryReach) {
							$labelUnreadable += ($partitionTotal - $queryReach)
						}
					}

					$from = 0
					Do {
						If ((Get-Date) -ge $labelDeadline) {
							$labelBudgetHit   = $true
							$partitionsUnread = $queue.Count
							Break
						}

						$searchBody = @{
							requests = @(
								@{
									entityTypes = @('driveItem')
									query       = @{ queryString = $queryString }
									fields      = @('name', 'webUrl', 'parentReference', 'lastModifiedDateTime')
									size        = $pageSize
									from        = $from
									region      = $searchRegion
								}
							)
						}

						$searchResponse = Invoke-GraphRequest -Method POST -Uri $graphSearchUri `
							-Body ($searchBody | ConvertTo-Json -Depth 10) -ContentType 'application/json'

						$container = $searchResponse.value[0].hitsContainers[0]
						$hits = @($container.hits)
						If ($hits.Count -eq 0) { Break }

						Foreach ($hit in $hits) {
							$hitId = "$($hit.hitId)"
							If (-not [string]::IsNullOrWhiteSpace($hitId) -and -not $seenHitIds.Add($hitId)) { Continue }

							$resource = $hit.resource
							$fileUrl = $resource.webUrl
							If ([string]::IsNullOrEmpty($fileUrl)) { Continue }

							$siteUrl = $null
							If ($fileUrl -match '(https://[^/]+(?:/(?:sites|teams|groups)/[^/]+)?)') {
								$siteUrl = $Matches[1]
							}
							Else {
								$siteUrl = $fileUrl -replace '(https://[^/]+)/.*', '$1'
							}
							If ([string]::IsNullOrEmpty($siteUrl)) { Continue }

							$fileName = If (-not [string]::IsNullOrEmpty($resource.name)) { $resource.name } Else { $fileUrl }

							If (-not $sensitiveSites.ContainsKey($siteUrl)) {
								$sensitiveSites[$siteUrl] = @{
									LabelHits = [System.Collections.Generic.List[string]]::new()
									DlpHits   = [System.Collections.Generic.List[string]]::new()
								}
							}
							$sensitiveSites[$siteUrl].LabelHits.Add("$($labelName): $($fileName)")
							$labelRowsRead++
						}

						$moreAvailable = $container.moreResultsAvailable -eq $true
						$from += $pageSize
					} While ($moreAvailable -and $from -le $maxFrom)

					If ($labelBudgetHit) { Break }
				}

				If ($labelBudgetHit) {
					Write-Warning "Inspect-SPOSensitiveDocumentOversharing: labeled-file enumeration stopped after the $($labelBudgetSeconds)-second budget. Rows read: $($labelRowsRead). Partitions left unread: $($partitionsUnread). Raise -LabelSearchBudgetSeconds to complete it (about 3600 seconds for two million labeled files)."
					$labelCoverage = "Partial - $($labelRowsRead) labeled files read, $($partitionsUnread) partitions unread (budget $($labelBudgetSeconds)s exhausted; raise -LabelSearchBudgetSeconds)"
				}
				ElseIf ($labelUnreadable -gt 0) {
					Write-Warning "Inspect-SPOSensitiveDocumentOversharing: $($labelUnreadable) labeled files sit in partitions that could not be split below the per-query reach of $($queryReach) rows and were not read."
					$labelCoverage = "Partial - $($labelRowsRead) of approximately $($labelReportedTotal) labeled files read; $($labelUnreadable) unreachable"
				}
				Else {
					$labelCoverage = "Complete - $($labelRowsRead) labeled files read"
				}
			}
		}
		Catch {
			Write-Warning "Inspect-SPOSensitiveDocumentOversharing: Graph search for sensitivity labels failed - $($_.Exception.Message). Continuing with DLP data only."
			$labelCoverage = "Unknown - labeled-file enumeration failed: $($_.Exception.Message)"
			While ($Error.Count -gt $errorMark3) { $Error.RemoveAt(0) }
		}

		# -------------------------------------------------------------------------
		# -------------------------------------------------------------------------
		$errorMark4 = $Error.Count
		Try {
			# SOTERIA-VERIFIED 2026-10-21: Activity Explorer "reports on up to 30 days worth of data"
			# and the cmdlet's time base is UTC
			# (learn.microsoft.com/powershell/module/exchangepowershell/export-activityexplorerdata,
			# Description and Notes). Asking for exactly -30 days from local now put BOTH bounds on
			# an edge, and the service answered "Date range must be within the past 30 days and
			# cannot include future dates" without saying which one tripped. Both are now strictly
			# inside, in UTC: a long assessment can run for hours after these are computed, so the
			# end is backed off rather than pinned to now, and the start keeps a day of headroom.
			# Twenty-nine days of DLP signal is worth more than thirty days that error.
			$dlpEnd = (Get-Date).ToUniversalTime().AddMinutes(-5)
			$dlpStart = $dlpEnd.AddDays(-29)
			$waterMark = $null
			$dlpPage = 0
			$maxDlpPages = 200

			Do {
				$dlpPage++
				$exportParams = @{
					StartTime    = $dlpStart
					EndTime      = $dlpEnd
					OutputFormat = 'Json'
					PageSize     = 1000
					Filter1      = @('Workload', 'SharePoint')
					Filter2      = @('Activity', 'DLPRuleMatch', 'DLPRuleEnforce')
					ErrorAction  = 'Stop'
				}
				If ($null -ne $waterMark) { $exportParams['PageCookie'] = $waterMark }

				$dlpResponse = Export-ActivityExplorerData @exportParams
				$dlpRows = @($dlpResponse.ResultData)

				Foreach ($dlpEntry in $dlpRows) {
					$loc = If (-not [string]::IsNullOrEmpty($dlpEntry.FullUrl)) { $dlpEntry.FullUrl } Else { $dlpEntry.FilePath }
					If ([string]::IsNullOrEmpty($loc) -or $loc -notlike 'https://*.sharepoint.com*') { Continue }

					$siteUrl = $null
					If ($loc -match '(https://[^/]+(?:/(?:sites|teams|groups)/[^/]+)?)') {
						$siteUrl = $Matches[1]
					}
					Else {
						$siteUrl = $loc -replace '(https://[^/]+)/.*', '$1'
					}
					If ([string]::IsNullOrEmpty($siteUrl)) { Continue }

					If (-not $sensitiveSites.ContainsKey($siteUrl)) {
						$sensitiveSites[$siteUrl] = @{
							LabelHits = [System.Collections.Generic.List[string]]::new()
							DlpHits   = [System.Collections.Generic.List[string]]::new()
						}
					}

					$policyName = If (-not [string]::IsNullOrEmpty($dlpEntry.PolicyName)) { "$($dlpEntry.PolicyName)" } Else { 'Unknown Policy' }

					$sitNames = @()
					If ($null -ne $dlpEntry.SensitiveInfoTypeData) {
						$sitNames = @($dlpEntry.SensitiveInfoTypeData | ForEach-Object {
								If ($_ -is [string]) { $_ }
								ElseIf (-not [string]::IsNullOrWhiteSpace($_.SensitiveInfoTypeName)) { $_.SensitiveInfoTypeName }
								ElseIf (-not [string]::IsNullOrWhiteSpace($_.SensitiveInformationTypeName)) { $_.SensitiveInformationTypeName }
								ElseIf (-not [string]::IsNullOrWhiteSpace($_.Name)) { $_.Name }
							} | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
					}
					$sensitiveIT = If ($sitNames.Count -gt 0) { $sitNames -join ', ' }
					ElseIf (-not [string]::IsNullOrWhiteSpace($dlpEntry.RuleName)) { "Rule: $($dlpEntry.RuleName)" }
					Else { 'Unattributed match' }

					$sensitiveSites[$siteUrl].DlpHits.Add("$($policyName): $($sensitiveIT)")
				}

				$waterMark = $dlpResponse.WaterMark
				$lastPage = ($dlpResponse.LastPage -eq $true) -or [string]::IsNullOrWhiteSpace("$waterMark")
			} While (-not $lastPage -and $dlpPage -lt $maxDlpPages)

			If ($dlpPage -ge $maxDlpPages -and -not $lastPage) {
				Write-Warning "Inspect-SPOSensitiveDocumentOversharing: Activity Explorer paging stopped at the $($maxDlpPages)-page backstop; DLP activity may be incomplete."
			}
		}
		Catch {
			Write-Warning "Inspect-SPOSensitiveDocumentOversharing: Export-ActivityExplorerData failed - $($_.Exception.Message). Continuing with label data only."
			While ($Error.Count -gt $errorMark4) { $Error.RemoveAt(0) }
		}

		If ($sensitiveSites.Count -eq 0) {
			# No sensitive content signals from either source; nothing to check

			Return $null
		}

		# -------------------------------------------------------------------------
		# Phase 2: Permission check for each site that produced a sensitive signal
		# Connect to the SPO admin center once, then check each site's sharing
		# capability via Get-PnPTenantSite. For sites with a sharing risk, also
		# connect directly to check for open principals (Everyone group).
		# -------------------------------------------------------------------------
		Connect-PnPOnline -Url "https://$(@(($global:tenantDomain -split '\.onmicrosoft\.com')[0]))-admin.sharepoint.com" `
			-ClientId $clientID -Thumbprint $thumbprint -Tenant $org | Out-Null

		$messages    = [System.Collections.Generic.List[Object]]::new()
		$exportRows  = [System.Collections.Generic.List[Object]]::new()

		$openPrincipalCheckFailed   = $false
		$openPrincipalCheckFailures = 0

		Foreach ($siteUrl in $sensitiveSites.Keys) {
			$errorMark5 = $Error.Count
			Try {
				$WarningPreference = 'SilentlyContinue'
				$siteDetail = Get-PnPTenantSite -Identity $siteUrl -ErrorAction SilentlyContinue
				$WarningPreference = 'Continue'

				If ($null -eq $siteDetail) { Continue }

				$overpermissiveReasons = [System.Collections.Generic.List[string]]::new()

				If ($siteDetail.SharingCapability -eq 'ExternalUserAndGuestSharing') {
					$overpermissiveReasons.Add("Anyone (anonymous) links enabled")
				}
				If ($siteDetail.SharingCapability -eq 'ExternalUserSharingOnly' -or
					$siteDetail.SharingCapability -eq 'ExistingExternalUserSharingOnly') {
					$overpermissiveReasons.Add("Guest/external user sharing enabled ($($siteDetail.SharingCapability))")
				}

				# Check for open principals; wrap in Try/Catch since per-site connect may fail
				$errorMark = $Error.Count
				Try {
					Connect-PnPOnline -Url $siteUrl -ClientId $clientID -Thumbprint $thumbprint -Tenant $org
					$usersWithRights = Get-PnPUser -WithRightsAssigned
					$everyoneGroups  = $usersWithRights | Where-Object {
						$_.LoginName -eq 'c:0(.s|true' -or
						$_.LoginName -like '*spo-grid-all-users*'
					}
					If ($everyoneGroups.Count -gt 0) {
						$groupNames = ($everyoneGroups | Select-Object -ExpandProperty Title) -join ", "
						$overpermissiveReasons.Add("Open principal has access: $($groupNames)")
					}
				}
				Catch {
					If (-not $openPrincipalCheckFailed) {
						$openPrincipalCheckFailed = $true
						Write-Warning "Inspect-SPOSensitiveDocumentOversharing: open-principal enumeration failed for $($siteUrl) and possibly other sites; sharing capability alone was used. First error: $($_.Exception.Message)"
						Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
					}
					$openPrincipalCheckFailures++
					While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
				}

				If ($overpermissiveReasons.Count -eq 0) { Continue }

				# Build the content type summary for display
				$contentTypeParts = [System.Collections.Generic.List[string]]::new()
				$siteData         = $sensitiveSites[$siteUrl]

				If ($siteData.LabelHits.Count -gt 0) {
					# Show up to 3 label hits inline; full list goes to the export
					$inlineLabels = $siteData.LabelHits | Select-Object -First 3
					$suffix       = If ($siteData.LabelHits.Count -gt 3) { " (+ $($siteData.LabelHits.Count - 3) more)" } Else { "" }
					$contentTypeParts.Add("Sensitivity Labels: $($inlineLabels -join '; ')$($suffix)")
				}
				If ($siteData.DlpHits.Count -gt 0) {
					$inlineDlp = ($siteData.DlpHits | Select-Object -Unique | Select-Object -First 3)
					$suffix    = If (($siteData.DlpHits | Select-Object -Unique).Count -gt 3) { " (+ more)" } Else { "" }
					$contentTypeParts.Add("DLP Violations: $($inlineDlp -join '; ')$($suffix)")
				}

				$message = [PSCustomObject]@{
					Name  = $siteDetail.Title
					Prop  = [PSCustomObject]@{
						Url                       = $siteUrl
						SensitiveContentType      = $contentTypeParts -join " | "
						OverpermissiveReasons     = $overpermissiveReasons -join "; "
						SharingCapability         = $siteDetail.SharingCapability
						LabelEnumerationCoverage  = $labelCoverage
					}
					State = ''
				}
				$messages.Add($message)

				# Build rows for the supplemental Excel export (one row per sensitive hit)
				Foreach ($labelHit in $siteData.LabelHits) {
					$exportRows.Add([PSCustomObject]@{
						SiteTitle            = $siteDetail.Title
						SiteUrl              = $siteUrl
						SignalType           = "Sensitivity Label"
						Detail               = $labelHit
						OverpermissiveReason = $overpermissiveReasons -join "; "
						SharingCapability    = $siteDetail.SharingCapability
						LabelEnumerationCoverage = $labelCoverage
					})
				}
				Foreach ($dlpHit in ($siteData.DlpHits | Select-Object -Unique)) {
					$exportRows.Add([PSCustomObject]@{
						SiteTitle            = $siteDetail.Title
						SiteUrl              = $siteUrl
						SignalType           = "DLP Violation"
						Detail               = $dlpHit
						OverpermissiveReason = $overpermissiveReasons -join "; "
						SharingCapability    = $siteDetail.SharingCapability
						LabelEnumerationCoverage = $labelCoverage
					})
				}
			}
			Catch {
				Write-Warning "Error evaluating site $($siteUrl): $($_.Exception.Message)"
				While ($Error.Count -gt $errorMark5) { $Error.RemoveAt(0) }
				Continue
			}
		}

		If ($openPrincipalCheckFailures -gt 1) {
			Write-Warning "Inspect-SPOSensitiveDocumentOversharing: open-principal enumeration failed on $($openPrincipalCheckFailures) sites in total; those sites were assessed on sharing capability alone."
		}

		If ($exportRows.Count -gt 0) {
			$errorMark6 = $Error.Count
			Try {
				$exportRows | Export-Excel -Path (Join-Path $path 'SharePoint-SensitiveDocDetails.xlsx') `
					-AutoSize -AutoFilter -WorksheetName "SensitiveDocOversharing" `
					-TableName "SensitiveDocOversharing" -TableStyle Medium16
			}
			Catch {
				$exportRows | Export-Csv -Path (Join-Path $path 'SharePoint-SensitiveDocDetails.csv') -NoTypeInformation
				While ($Error.Count -gt $errorMark6) { $Error.RemoveAt(0) }
			}
		}

		$finding.AffectedObjects = $messages

		If (@($finding.AffectedObjects).Count -gt 0) {
			Return $finding
		}
	}
	Catch {
		Write-Warning "Error message: $($_.Exception.Message)"
		$message           = $_.ToString()
		$exception         = $_.Exception
		$strace            = $_.ScriptStackTrace
		$failingline       = $_.InvocationInfo.Line
		$positionmsg       = $_.InvocationInfo.PositionMessage
		$pscommandpath     = $_.InvocationInfo.PSCommandPath
		$failinglinenumber = $_.InvocationInfo.ScriptLineNumber
		$scriptname        = $_.InvocationInfo.ScriptName
		Write-ErrorLog -message $message -exception $exception -scriptname $scriptname `
			-failinglinenumber $failinglinenumber -failingline $failingline `
			-pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
		Throw
	}
}

return Inspect-SPOSensitiveDocumentOversharing
