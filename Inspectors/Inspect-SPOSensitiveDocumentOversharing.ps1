$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-SPOSensitiveDocumentOversharing {
	Try {
		[string]$clientID   = (Get-MgContext).ClientId
		[string]$thumbprint = (Get-MgContext).CertificateThumbprint
		[string]$org        = "$(@($global:tenantDomain))"

		# $sensitiveSites maps siteUrl -> hashtable with keys LabelHits and DlpHits (both lists of strings)
		$sensitiveSites = @{}

		# -------------------------------------------------------------------------
		# Phase 1A: Graph Search for files bearing a sensitivity label
		# Searches for any file with an InformationProtectionLabel set.
		# Results are paged in blocks of 500 up to a ceiling of 5000 files to
		# avoid excessive run time on large tenants.
		# -------------------------------------------------------------------------
		Try {
			$searchBody = @{
				requests = @(
					@{
						entityTypes = @("driveItem")
						query       = @{ queryString = "InformationProtectionLabel:*" }
						fields      = @("name", "webUrl", "parentReference", "sensitivityLabel")
						size        = 500
						from        = 0
					}
				)
			}

			$graphSearchUri = "https://$(@($global:graphURI))/beta/search/query"
			$labelHitCount  = 0
			$maxLabelHits   = 5000

			Do {
				$searchResponse = Invoke-GraphRequest -Method POST -Uri $graphSearchUri `
					-Body ($searchBody | ConvertTo-Json -Depth 10) -ContentType "application/json"

				$container = $searchResponse.value[0].hitsContainers[0]
				$hits      = $container.hits

				If ($null -eq $hits -or $hits.Count -eq 0) { Break }

				Foreach ($hit in $hits) {
					$resource = $hit.resource
					$fileUrl  = $resource.webUrl
					If ([string]::IsNullOrEmpty($fileUrl)) { Continue }

					# Extract site URL from the file URL
					$siteUrl = $null
					If ($fileUrl -match '(https://[^/]+(?:/(?:sites|teams|groups)/[^/]+)?)') {
						$siteUrl = $Matches[1]
					}
					Else {
						$siteUrl = $fileUrl -replace '(https://[^/]+)/.*', '$1'
					}

					If ([string]::IsNullOrEmpty($siteUrl)) { Continue }

					# Resolve label display name if available in the response
					$labelName = "Unknown Label"
					If ($null -ne $resource.sensitivityLabel -and
						-not [string]::IsNullOrEmpty($resource.sensitivityLabel.displayName)) {
						$labelName = $resource.sensitivityLabel.displayName
					}

					$fileName = If (-not [string]::IsNullOrEmpty($resource.name)) { $resource.name } Else { $fileUrl }

					If (-not $sensitiveSites.ContainsKey($siteUrl)) {
						$sensitiveSites[$siteUrl] = @{
							LabelHits = [System.Collections.Generic.List[string]]::new()
							DlpHits   = [System.Collections.Generic.List[string]]::new()
						}
					}
					$sensitiveSites[$siteUrl].LabelHits.Add("$($labelName): $($fileName)")
					$labelHitCount++
				}

				$moreAvailable = $container.moreResultsAvailable -eq $true
				$searchBody.requests[0].from += 500
			} While ($moreAvailable -and $labelHitCount -lt $maxLabelHits)
		}
		Catch {
			Write-Warning "Inspect-SPOSensitiveDocumentOversharing: Graph Search for sensitivity labels failed - $($_.Exception.Message). Continuing with DLP data only."
		}

		# -------------------------------------------------------------------------
		# Phase 1B: DLP detail report for SharePoint violations (past 30 days)
		# Get-DlpDetailReport requires an active IPPS/Security & Compliance session,
		# which 365Inspect establishes via Connect-Services before running inspectors.
		# -------------------------------------------------------------------------
		Try {
			$dlpStart   = (Get-Date).AddDays(-30)
			$dlpEnd     = Get-Date
			$dlpResults = Get-DlpDetailReport -StartDate $dlpStart -EndDate $dlpEnd `
				-Source SharePoint -Action PolicyMatch -ResultSize 5000

			If ($null -ne $dlpResults) {
				Foreach ($dlpEntry in $dlpResults) {
					$loc = $dlpEntry.Location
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

					$policyName  = If (-not [string]::IsNullOrEmpty($dlpEntry.Policy)) { $dlpEntry.Policy } Else { "Unknown Policy" }
					$sensitiveIT = If (-not [string]::IsNullOrEmpty($dlpEntry.SensitiveInformationType)) { $dlpEntry.SensitiveInformationType } Else { "Unknown Type" }
					$sensitiveSites[$siteUrl].DlpHits.Add("$($policyName): $($sensitiveIT)")
				}
			}
		}
		Catch {
			Write-Warning "Inspect-SPOSensitiveDocumentOversharing: Get-DlpDetailReport failed - $($_.Exception.Message). Continuing with label data only."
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

		Foreach ($siteUrl in $sensitiveSites.Keys) {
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
					# Could not connect to enumerate users; sharing capability alone may still be flagged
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
						Url                   = $siteUrl
						SensitiveContentType  = $contentTypeParts -join " | "
						OverpermissiveReasons = $overpermissiveReasons -join "; "
						SharingCapability     = $siteDetail.SharingCapability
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
					})
				}
			}
			Catch {
				Write-Warning "Error evaluating site $($siteUrl): $($_.Exception.Message)"
				Continue
			}
		}

		If ($exportRows.Count -gt 0) {
			Try {
				$exportRows | Export-Excel -Path (Join-Path $path 'SharePoint-SensitiveDocDetails.xlsx') `
					-AutoSize -AutoFilter -WorksheetName "SensitiveDocOversharing" `
					-TableName "SensitiveDocOversharing" -TableStyle Medium16
			}
			Catch {
				$exportRows | Export-Csv -Path (Join-Path $path 'SharePoint-SensitiveDocDetails.csv') -NoTypeInformation
			}
		}

		$finding.AffectedObjects = $messages

		If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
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
			-pscommandpath $pscommandpath -positionmsg $pscommandpath -stacktrace $strace
		Return $null
	}
}

return Inspect-SPOSensitiveDocumentOversharing
