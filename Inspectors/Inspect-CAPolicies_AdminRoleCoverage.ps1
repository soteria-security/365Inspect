$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-CAPolicies_AdminRoleCoverage {
	Try {
		# License check — CA requires Azure AD Premium P1 or higher
		$tenantLicense = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans
		If ($tenantLicense.ServicePlanName -notmatch "AAD_PREMIUM*") {
			
			
			Return $null
		}

		# Secure Defaults check — when enabled, CA is not in use; admins are protected by Secure Defaults MFA
		$secureDefault = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/identitySecurityDefaultsEnforcementPolicy")
		# role definitions
		# Built-in roles: templateId is a stable global GUID used by CA includeRoles
		# Custom roles:   templateId may be null; CA uses the role id instead
		# -------------------------------------------------------------------------
		$allRoleDefs = [System.Collections.Generic.List[Object]]::new()
		$rdQuery     = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/roleManagement/directory/roleDefinitions"
		If ($null -ne $rdQuery.Value) { $allRoleDefs.AddRange($rdQuery.Value) }
		While ($null -ne $rdQuery.'@odata.nextLink') {
			$rdQuery = Invoke-GraphRequest -Method GET -Uri $rdQuery.'@odata.nextLink'
			If ($null -ne $rdQuery.Value) { $allRoleDefs.AddRange($rdQuery.Value) }
		}

		$adminRoleDefs = $allRoleDefs | Where-Object { $_.displayName -like '*admin*' }

		# The set of role definition IDs that are actually in use
		# Include both permanent assignments and PIM-eligible assignments so that
		# roles only populated via PIM are still evaluated.
		# -------------------------------------------------------------------------
		$assignedRoleIds        = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
		$assignmentCountByRoleId = @{}

		# Permanent assignments
		$raQuery = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/roleManagement/directory/roleAssignments"
		$permanentAssignments = [System.Collections.Generic.List[Object]]::new()
		If ($null -ne $raQuery.Value) { $permanentAssignments.AddRange($raQuery.Value) }
		While ($null -ne $raQuery.'@odata.nextLink') {
			$raQuery = Invoke-GraphRequest -Method GET -Uri $raQuery.'@odata.nextLink'
			If ($null -ne $raQuery.Value) { $permanentAssignments.AddRange($raQuery.Value) }
		}

		Foreach ($assignment in $permanentAssignments) {
			[void]$assignedRoleIds.Add($assignment.roleDefinitionId)
			If (-not $assignmentCountByRoleId.ContainsKey($assignment.roleDefinitionId)) {
				$assignmentCountByRoleId[$assignment.roleDefinitionId] = 0
			}
			$assignmentCountByRoleId[$assignment.roleDefinitionId]++
		}

		# PIM-eligible assignments (requires AAD Premium P2; wrap in Try/Catch)
		Try {
			$pimQuery        = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/roleManagement/directory/roleEligibilityScheduleInstances"
			$pimAssignments  = [System.Collections.Generic.List[Object]]::new()
			If ($null -ne $pimQuery.Value) { $pimAssignments.AddRange($pimQuery.Value) }
			While ($null -ne $pimQuery.'@odata.nextLink') {
				$pimQuery = Invoke-GraphRequest -Method GET -Uri $pimQuery.'@odata.nextLink'
				If ($null -ne $pimQuery.Value) { $pimAssignments.AddRange($pimQuery.Value) }
			}

			Foreach ($pimAssignment in $pimAssignments) {
				[void]$assignedRoleIds.Add($pimAssignment.roleDefinitionId)
				If (-not $assignmentCountByRoleId.ContainsKey($pimAssignment.roleDefinitionId)) {
					$assignmentCountByRoleId[$pimAssignment.roleDefinitionId] = 0
				}
				$assignmentCountByRoleId[$pimAssignment.roleDefinitionId]++
			}
		}
		Catch {
			Write-Warning "Inspect-CAPolicies_AdminRoleCoverage: PIM eligibility schedule query failed - $($_.Exception.Message). Proceeding with permanent assignments only."
		}

		# Narrow admin roles down to those with at least one assignment
		$assignedAdminRoles = @($adminRoleDefs | Where-Object { $assignedRoleIds.Contains($_.id) })

		# CA policies (no state filter) and build coverage buckets
		# keyed by the role templateId (or id for custom roles) found in includeRoles.
		# Three buckets: enabled, disabled, report-only.
		# -------------------------------------------------------------------------
		$caPolicies = [System.Collections.Generic.List[Object]]::new()
		$caQuery    = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies"
		If ($null -ne $caQuery.Value) { $caPolicies.AddRange($caQuery.Value) }
		While ($null -ne $caQuery.'@odata.nextLink') {
			$caQuery = Invoke-GraphRequest -Method GET -Uri $caQuery.'@odata.nextLink'
			If ($null -ne $caQuery.Value) { $caPolicies.AddRange($caQuery.Value) }
		}

		# enabledCoverage / disabledCoverage / reportOnlyCoverage:
		# key = role template/lookup ID, value = List<string> of policy display names
		$enabledCoverage    = @{}
		$disabledCoverage   = @{}
		$reportOnlyCoverage = @{}

		Foreach ($policy in $caPolicies) {
			$includeRoles = $policy.conditions.users.includeRoles
			If ($null -eq $includeRoles -or $includeRoles.Count -eq 0) { Continue }

			$bucket = Switch ($policy.state) {
				'enabled'                           { $enabledCoverage }
				'disabled'                          { $disabledCoverage }
				'enabledForReportingButNotEnforced' { $reportOnlyCoverage }
				Default                             { $null }
			}
			If ($null -eq $bucket) { Continue }

			Foreach ($roleId in $includeRoles) {
				If (-not $bucket.ContainsKey($roleId)) {
					$bucket[$roleId] = [System.Collections.Generic.List[string]]::new()
				}
				$bucket[$roleId].Add($policy.displayName)
			}
		}

		# -------------------------------------------------------------------------
		# Step 4: Evaluate each assigned admin role against the coverage buckets.
		# The lookup key for each role is its templateId when available (built-in
		# roles), falling back to its id (custom roles without a separate templateId).
		# -------------------------------------------------------------------------
		$messages = [System.Collections.Generic.List[Object]]::new()

		Foreach ($role in $assignedAdminRoles) {
			$lookupId = If (-not [string]::IsNullOrEmpty($role.templateId)) { $role.templateId } Else { $role.id }

			# Role is fully covered by an enabled policy — skip it
			If ($enabledCoverage.ContainsKey($lookupId)) { Continue }

			$inDisabled   = $disabledCoverage.ContainsKey($lookupId)
			$inReportOnly = $reportOnlyCoverage.ContainsKey($lookupId)

			$coverageStatus = Switch ($true) {
				($inDisabled -and $inReportOnly) { "Disabled and Report-Only" }
				$inDisabled                      { "Disabled Only" }
				$inReportOnly                    { "Report-Only Only" }
				Default                          { "No Coverage" }
			}

			$policyNameList = [System.Collections.Generic.List[string]]::new()
			If ($inDisabled)   { $policyNameList.AddRange($disabledCoverage[$lookupId]) }
			If ($inReportOnly) { $policyNameList.AddRange($reportOnlyCoverage[$lookupId]) }
			$coveredByPolicy = If ($policyNameList.Count -gt 0) { ($policyNameList | Select-Object -Unique) -join ", " } Else { "None" }

			$assignmentCount = If ($assignmentCountByRoleId.ContainsKey($role.id)) { $assignmentCountByRoleId[$role.id] } Else { 0 }

			$message = [PSCustomObject]@{
				Name  = $role.displayName
				Prop  = [PSCustomObject]@{
					RoleTemplateId  = $lookupId
					IsBuiltIn       = $role.isBuiltIn
					AssignmentCount = $assignmentCount
					CoverageStatus  = $coverageStatus
					CoveredByPolicy = $coveredByPolicy
				}
				State = ''
			}
			$messages.Add($message)
		}

		$finding.AffectedObjects = $messages

		If ($messages.Count -gt 0) {
		}

		If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) { Return $finding }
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

return Inspect-CAPolicies_AdminRoleCoverage
