$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-SelfServiceJoinableGroups {
    Try {
        $graphBase = if ($global:graphURI) { $global:graphURI } else { 'graph.microsoft.com' }

        function Get-GraphPaged {
            param([string]$Uri)
            $items = @()
            $resp = Invoke-MgGraphRequest -Method GET -Uri $Uri -ErrorAction Stop
            if ($resp.value) { $items += $resp.value }
            while ($resp.'@odata.nextLink') {
                $resp = Invoke-MgGraphRequest -Method GET -Uri $resp.'@odata.nextLink' -ErrorAction Stop
                if ($resp.value) { $items += $resp.value }
            }
            return $items
        }

        function Get-GroupPrivilege {
            param([string]$GroupId)
            $rolesActive = @(); $rolesEligible = @(); $appRoles = @(); $caInc = @(); $caExc = @()
            try {
                $ra = Get-GraphPaged -Uri "https://$graphBase/v1.0/roleManagement/directory/roleAssignments?`$filter=principalId eq '$GroupId'&`$expand=roleDefinition"
                $rolesActive = @($ra | ForEach-Object { $_.roleDefinition.displayName } | Where-Object { $_ })
            } catch {}
            try {
                $re = Get-GraphPaged -Uri "https://$graphBase/v1.0/roleManagement/directory/roleEligibilitySchedules?`$filter=principalId eq '$GroupId'&`$expand=roleDefinition"
                $rolesEligible = @($re | ForEach-Object { $_.roleDefinition.displayName } | Where-Object { $_ })
            } catch {}
            try {
                $ar = Get-GraphPaged -Uri "https://$graphBase/v1.0/groups/$GroupId/appRoleAssignments"
                $appRoles = @($ar | ForEach-Object { $_.resourceDisplayName } | Where-Object { $_ })
            } catch {}
            foreach ($pol in $caPolicies) {
                if ($pol.conditions.users.includeGroups -contains $GroupId) { $caInc += $pol.displayName }
                if ($pol.conditions.users.excludeGroups -contains $GroupId) { $caExc += $pol.displayName }
            }
            [PSCustomObject]@{ RolesActive = $rolesActive; RolesEligible = $rolesEligible; AppRoles = $appRoles; CAInclude = $caInc; CAExclude = $caExc }
        }

        $userMutable = @('department', 'jobTitle', 'city', 'state', 'country', 'otherMails', 'displayName', 'givenName', 'surname', 'mobilePhone', 'streetAddress', 'preferredLanguage', 'faxNumber') + (1..15 | ForEach-Object { "extensionAttribute$_" })

        $caPolicies = @()
        try { $caPolicies = Get-GraphPaged -Uri "https://$graphBase/v1.0/identity/conditionalAccess/policies?`$select=id,displayName,state,conditions" } catch {}

        $joinable = @{}

        $allGroups = Get-GraphPaged -Uri "https://$graphBase/v1.0/groups?`$select=id,displayName,visibility,mail,mailEnabled,securityEnabled,isAssignableToRole,groupTypes,membershipRule"
        foreach ($g in $allGroups) {
            $vectors = @()
            if (($g.groupTypes -contains 'Unified') -and ($g.visibility -eq 'Public')) {
                $vectors += 'Public M365 group (self-join, no approval)'
            }
            if (($g.groupTypes -contains 'DynamicMembership') -and $g.membershipRule) {
                $dynAttrs = @($userMutable | Where-Object { $g.membershipRule -match "user\.$([regex]::Escape($_))\b" })
                if ($dynAttrs.Count -gt 0) {
                    $guestExcluded = $g.membershipRule -match 'user\.userType\s*-ne\s*"Guest"'
                    $vectors += "Dynamic rule on user-mutable attr(s): $($dynAttrs -join ',')$(if ($guestExcluded) { ' [guest-excluded]' })"
                }
            }
            if ($vectors.Count -eq 0) { continue }
            $joinable[$g.id] = [PSCustomObject]@{
                DisplayName = $g.displayName; Id = $g.id; MailEnabled = [bool]$g.mailEnabled
                IsRoleAssignable = [bool]$g.isAssignableToRole; Vectors = $vectors
            }
        }

        try {
            $openDLs = Get-DistributionGroup -ResultSize Unlimited | Where-Object { [string]$_.MemberJoinRestriction -in 'Open', 'ApprovalRequired' }
            foreach ($dl in $openDLs) {
                $gid = $dl.ExternalDirectoryObjectId
                if (-not $gid) { $gid = "DL:$($dl.PrimarySmtpAddress)" }
                $vector = "Distribution/MESG (MemberJoinRestriction = $($dl.MemberJoinRestriction))"
                if ($joinable.ContainsKey($gid)) {
                    $joinable[$gid].Vectors += $vector
                } else {
                    $joinable[$gid] = [PSCustomObject]@{
                        DisplayName = $dl.DisplayName; Id = $gid; MailEnabled = $true
                        IsRoleAssignable = $false; Vectors = @($vector)
                    }
                }
            }
        } catch {}

        $rows = [System.Collections.Generic.List[Object]]::new()

        foreach ($key in $joinable.Keys) {
            $grp = $joinable[$key]
            $priv = $null
            if ($grp.Id -notlike 'DL:*') { $priv = Get-GroupPrivilege -GroupId $grp.Id }

            $rows.Add([PSCustomObject]@{
                Name  = $grp.DisplayName
                Prop  = [PSCustomObject]@{
                    'ObjectId'                 = $grp.Id
                    'JoinVector'               = ($grp.Vectors -join '; ')
                    'RoleAssignable'           = $grp.IsRoleAssignable
                    'ActiveRoles'              = if ($priv -and $priv.RolesActive.Count) { $priv.RolesActive -join ', ' } else { 'None' }
                    'EligibleRoles'            = if ($priv -and $priv.RolesEligible.Count) { $priv.RolesEligible -join ', ' } else { 'None' }
                    'ConditionalAccessExclude' = if ($priv -and $priv.CAExclude.Count) { $priv.CAExclude -join ', ' } else { 'None' }
                    'ConditionalAccessInclude' = if ($priv -and $priv.CAInclude.Count) { $priv.CAInclude -join ', ' } else { 'None' }
                    'AppRoleGrants'            = if ($priv -and $priv.AppRoles.Count) { $priv.AppRoles -join ', ' } else { 'None' }
                }
                State = ''
            })
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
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

Return Inspect-SelfServiceJoinableGroups
