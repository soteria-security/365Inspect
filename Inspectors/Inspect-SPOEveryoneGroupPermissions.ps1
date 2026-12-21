$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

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

		$siteTotal = @($sites).Count
		$siteIndex = 0

		Foreach ($site in $sites) {
			$siteIndex++
			Write-Host "Inspect-SPOEveryoneGroupPermissions: [$siteIndex/$siteTotal] $($site.Url)"
			$errorMark = $Error.Count
			Try {
				$WarningPreference = 'SilentlyContinue'
				Connect-PnPOnline -Url $site.Url -ClientId $clientID -Thumbprint $thumbprint -Tenant $org
				$WarningPreference = 'Continue'

				# Check whether any open principal has rights on this site
				$openPrincipals = @(Get-PnPUser -WithRightsAssigned | Where-Object {
					$_.LoginName -eq 'c:0(.s|true' -or
					$_.LoginName -like '*spo-grid-all-users*'
				})

				If ($openPrincipals.Count -eq 0) { Continue }

				$everyoneGroups = [System.Collections.Generic.List[Object]]::new()
				Try {
					$ctx = Get-PnPContext
					$web = Get-PnPWeb
					$ctx.Load($web.RoleAssignments)
					$ctx.ExecuteQuery()

					Foreach ($ra in $web.RoleAssignments) {
						$ctx.Load($ra.Member)
						$ctx.Load($ra.RoleDefinitionBindings)
					}
					$ctx.ExecuteQuery()

					$grants = [System.Collections.Generic.List[Object]]::new()
					$groupUsers = @{}
					Foreach ($ra in $web.RoleAssignments) {
						$levels = @($ra.RoleDefinitionBindings | Where-Object { $_.Name -notin 'Limited Access', 'Web-Only Limited Access' } | ForEach-Object Name)
						If ($levels.Count -eq 0) { Continue }

						$grants.Add([PSCustomObject]@{ Member = $ra.Member; PermissionLevel = $levels -join ", " })

						If (($ra.Member.PrincipalType -eq 'SharePointGroup') -and -NOT $groupUsers.ContainsKey($ra.Member.Id)) {
							$users = $web.SiteGroups.GetById($ra.Member.Id).Users
							$ctx.Load($users)
							$groupUsers[$ra.Member.Id] = $users
						}
					}
					If ($groupUsers.Count -gt 0) { $ctx.ExecuteQuery() }

					Foreach ($grant in $grants) {
						If ($grant.Member.LoginName -eq 'c:0(.s|true' -or
							$grant.Member.LoginName -like '*spo-grid-all-users*') {
							$everyoneGroups.Add([PSCustomObject]@{ Title = $grant.Member.Title; GrantedThrough = 'Direct'; PermissionLevel = $grant.PermissionLevel })
						}
						ElseIf (($grant.Member.PrincipalType -eq 'SharePointGroup') -and $groupUsers.ContainsKey($grant.Member.Id)) {
							Foreach ($member in $groupUsers[$grant.Member.Id]) {
								If ($member.LoginName -eq 'c:0(.s|true' -or
									$member.LoginName -like '*spo-grid-all-users*') {
									$everyoneGroups.Add([PSCustomObject]@{ Title = $member.Title; GrantedThrough = $grant.Member.Title; PermissionLevel = $grant.PermissionLevel })
								}
							}
						}
					}
				}
				Catch {
					$everyoneGroups.Clear()
					Foreach ($principal in $openPrincipals) {
						$everyoneGroups.Add([PSCustomObject]@{ Title = $principal.Title; GrantedThrough = 'Unknown'; PermissionLevel = 'Unknown' })
					}
					While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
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

				$libNames = ($inheritingLibs | Select-Object -ExpandProperty Title) -join "; "

				Foreach ($group in $everyoneGroups) {
					$message = [PSCustomObject]@{
						Name  = $site.Title
						Prop  = [PSCustomObject]@{
							Url                 = $site.Url
							EveryoneGroup       = $group.Title
							GrantedThrough      = $group.GrantedThrough
							PermissionLevel     = $group.PermissionLevel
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
				While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
				Continue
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

return Inspect-SPOEveryoneGroupPermissions
