$ErrorActionPreference = "Stop"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-PowerAppPlatformAdmins {
    Try {
        # Power Platform Administrator: 11648597-926c-4cf3-9c36-bcebb0ba8dcc
        # Dynamics 365 Administrator:   44367163-eba1-44c3-98af-f5787879f96a
        $targetTemplates = @{
            '11648597-926c-4cf3-9c36-bcebb0ba8dcc' = 'Power Platform Administrator'
            '44367163-eba1-44c3-98af-f5787879f96a' = 'Dynamics 365 Administrator'
        }

        $rolesResp = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/directoryRoles"
        $activatedRoles = @($rolesResp.value) | Where-Object { $targetTemplates.ContainsKey($_.roleTemplateId) }

        $guestCount = 0
        $servicePrincipalCount = 0
        $disabledMemberCount = 0
        $totalMembers = 0

        Foreach ($role in $activatedRoles) {
            $roleName = $targetTemplates[$role.roleTemplateId]
            $membersResp = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/directoryRoles/$($role.id)/members"
            Foreach ($member in @($membersResp.value)) {
                $totalMembers++
                $type = ($member.'@odata.type' -replace '#microsoft.graph.', '')
                $upn = $member.userPrincipalName
                $displayName = $member.displayName

                $userType = ''
                $enabled = $true
                If ($type -eq 'user') {
                    $userType = $member.userType
                    $enabled = if ($null -ne $member.accountEnabled) { [bool]$member.accountEnabled } else { $true }
                    If ($userType -eq 'Guest') { $guestCount++ }
                    If (-not $enabled) { $disabledMemberCount++ }
                }
                ElseIf ($type -eq 'servicePrincipal') {
                    $servicePrincipalCount++
                }

                $finding.AffectedObjects.Add(
                    [PSCustomObject]@{
                        Name  = $displayName
                        Prop  = [PSCustomObject]@{
                            'Role'              = $roleName
                            'Principal Type'    = $type
                            'UPN / AppId'       = if ($upn) { $upn } else { $member.appId }
                            'User Type'         = $userType
                            'Account Enabled'   = $enabled
                        }
                        State = ''
                    }
                ) | Out-Null
            }
        }

        If ($totalMembers -eq 0) {
            Return $null
        }

        Return $finding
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

Return Inspect-PowerAppPlatformAdmins
