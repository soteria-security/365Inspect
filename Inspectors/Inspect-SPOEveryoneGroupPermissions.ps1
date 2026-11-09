$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-SPOEveryoneGroupPermissions {
	Try {
		[string]$clientID   = (Get-MgContext).ClientId
		[string]$thumbprint = (Get-MgContext).CertificateThumbprint
		[string]$org        = "$(@($global:tenantDomain))"

		Connect-PnPOnline -Url "https://$(@(($global:tenantDomain -split '\.onmicrosoft\.com')[0]))-admin.sharepoint.com" `
			-ClientId $clientID -Thumbprint $thumbprint -Tenant $org | Out-Null

		$excludedTemplates = @(
			'POINTPUBLISHINGHUB#0', 'APPCATALOG#0', 'REDIRECTSITE#0',
			'SRCHCEN#0', 'SPSMSITEHOST#0', 'EDISC#0', 'STS#-1'
		)

		$sites = Get-PnPTenantSite | Where-Object {
			$_.Url -notmatch 'sharepoint\.com(/)?$' -and
			$_.Url -notmatch '-my\.sharepoint\.com' -and
			$_.Template -notin $excludedTemplates
		}

		# System library titles that should not be evaluated for inheritance
		$systemListTitles = @('Style Library', 'Form Templates')

		$messages = [System.Collections.Generic.List[Object]]::new()

		Foreach ($site in $sites) {
			Try {
				$WarningPreference = 'SilentlyContinue'
				Connect-PnPOnline -Url $site.Url -ClientId $clientID -Thumbprint $thumbprint -Tenant $org
				$WarningPreference = 'Continue'

				# Check whether any open principal has rights on this site
				$usersWithRights = Get-PnPUser -WithRightsAssigned
				$everyoneGroups  = $usersWithRights | Where-Object {
					$_.LoginName -eq 'c:0(.s|true' -or
					$_.LoginName -like '*spo-grid-all-users*'
				}

				If ($everyoneGroups.Count -eq 0) { Continue }

				# Find document libraries that still inherit permissions from the site
				$lists = Get-PnPList -Includes HasUniqueRoleAssignments | Where-Object {
					$_.BaseType -eq 'DocumentLibrary' -and
					$_.Hidden   -eq $false -and
					$_.Title    -notin $systemListTitles
				}

				$inheritingLibs = @($lists | Where-Object { $_.HasUniqueRoleAssignments -eq $false })

				If ($inheritingLibs.Count -eq 0) { Continue }

				# Resolve the permission level(s) the open principal holds on the site web
				$permLevel = "Unknown"
				Try {
					$ctx = Get-PnPContext
					$web = Get-PnPWeb
					$ctx.Load($web.RoleAssignments)
					$ctx.ExecuteQuery()

					$permLevels = [System.Collections.Generic.List[string]]::new()
					Foreach ($ra in $web.RoleAssignments) {
						$ctx.Load($ra.Member)
						$ctx.Load($ra.RoleDefinitionBindings)
						$ctx.ExecuteQuery()

						If ($ra.Member.LoginName -eq 'c:0(.s|true' -or
							$ra.Member.LoginName -like '*spo-grid-all-users*') {
							Foreach ($rdb in $ra.RoleDefinitionBindings) {
								# Skip the implicit Limited Access role that SharePoint adds automatically
								If ($rdb.Name -ne 'Limited Access') {
									$permLevels.Add($rdb.Name)
								}
							}
						}
					}
					If ($permLevels.Count -gt 0) { $permLevel = $permLevels -join ", " }
				}
				Catch {
					# Permission level resolution failed; site is still reported
				}

				$libNames = ($inheritingLibs | Select-Object -ExpandProperty Title) -join "; "

				Foreach ($group in $everyoneGroups) {
					$message = [PSCustomObject]@{
						Name  = $site.Title
						Prop  = [PSCustomObject]@{
							Url                 = $site.Url
							EveryoneGroup       = $group.Title
							PermissionLevel     = $permLevel
							InheritingLibraries = $libNames
						}
						State = ''
					}
					$messages.Add($message)
				}
			}
			Catch {
				$ex = $_.Exception
				If ($ex.Message -like '*403*' -or $ex.Message -like '*Access Denied*' -or $ex.Message -like '*Unauthorized*') {
					Write-Warning "Access denied to $($site.Url) - skipping"
				}
				Else {
					Write-Warning "Error processing $($site.Url): $($ex.Message)"
				}
				Continue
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

return Inspect-SPOEveryoneGroupPermissions
