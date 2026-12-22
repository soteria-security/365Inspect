$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-GuestPermissions {
    Try {
        $permissions = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/authorizationPolicy").Value

        $messages = [System.Collections.Generic.List[Object]]::new()

        If (($permissions).GuestUserRoleId -eq 'a0b1b346-4d3e-4e8b-98f8-753987be4970') {
            $messages.Add("Guests have the same access as members of the organization. (Least restrictive)")
        }
        If (($permissions).GuestUserRoleId -eq '10dae51f-b6af-4016-8d66-8c2a99b929b3') {
            $messages.Add("Guests have limited access to properties and memberships of directory objects within the tenant. (Moderately restrictive)")
        }
        If (($permissions).GuestUserRoleId -eq '2af84b1e-32c8-42b7-82bc-daa82404023b') {
            $messages.Add("Guests are restricted to properties and memberships of their own directory objects. (Most restrictive)")
        }

        If (($permissions).AllowInvitesFrom -eq 'none') {
            $messages.Add("Configuration prevents everyone, including admins, from inviting external users. Default setting for US Government tenants.")
        }
        If (($permissions).AllowInvitesFrom -eq 'adminsAndGuestInviters') {
            $messages.Add("Configuration allows members of Global Administrators, User Administrators, and Guest Inviter roles to invite external users.")
        }
        If (($permissions).AllowInvitesFrom -eq 'adminsGuestInvitersAndAllMembers') {
            $messages.Add("Configuration allows the above admin roles and all other User role members to invite external users.")
        }
        If (($permissions).AllowInvitesFrom -eq 'everyone') {
            $messages.Add("Configuration allows everyone in the organization, including guest users, to invite external users. This is the default setting for all cloud environments except US Government tenants.")
        }

        $finding.AffectedObjects = $messages

        $discriminator = If (($permissions).GuestUserRoleId -eq 'a0b1b346-4d3e-4e8b-98f8-753987be4970' -and ($permissions).AllowInvitesFrom -eq 'everyone') {
            'LeastRestrictive'
        }
        ElseIf (($permissions).GuestUserRoleId -eq '2af84b1e-32c8-42b7-82bc-daa82404023b' -and ($permissions).AllowInvitesFrom -ne 'everyone') {
            'MostRestrictive'
        }
        Else {
            'ReviewRequired'
        }

        If ($discriminator -in @('MostRestrictive', 'ReviewRequired')) { Return $null }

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

return Inspect-GuestPermissions
