$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$path = @($global:deliverables_path)

Function Inspect-AADRoles {
    Try {
        $path = New-Item -ItemType Directory -Force -Path (Join-Path $path 'AzureAD-Roles')
        $roleAssignments = [System.Collections.Generic.List[Object]]::new()

        $definitions = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/roleManagement/directory/roleDefinitions").Value

        $allAssignments = @((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/roleManagement/directory/roleAssignments").Value)
        $principalCache = @{}

        Foreach ($definition in $definitions) {
            $assignments = $allAssignments | Where-Object { $_.roleDefinitionId -eq $definition.id }

            foreach ($assignment in $assignments) {
                $principalId = "$($assignment.principalId)"

                # A role assignment can outlive its principal (deleted user or group, removed
                # service principal). Graph answers 404 for that principal, which is a finding
                # about the assignment and not a reason to abandon every other one. Any other
                # failure still throws.
                if (-not $principalCache.ContainsKey($principalId)) {
                    try {
                        $principalCache[$principalId] = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryObjects/$principalId")
                    }
                    catch {
                        if ("$($_.ToString()) $($_.Exception.Message)" -notmatch 'Request_ResourceNotFound|NotFound') { throw }
                        $principalCache[$principalId] = $null
                    }
                }
                $object = $principalCache[$principalId]

                if ($null -eq $object) {
                    $roleAssignments.Add([PSCustomObject]@{
                            'Directory Role' = $definition.displayName
                            'Member Type'    = 'orphanedPrincipal'
                            'Member Names'   = "Orphaned principal $principalId"
                            'Member ID'      = $principalId
                        })
                    continue
                }

                $roleAssignments.Add([PSCustomObject]@{
                        'Directory Role' = $definition.displayName
                        'Member Type'    = (($object.'@odata.type') -split ('graph.'))[1]
                        'Member Names'   = $object.displayName
                        'Member ID'      = If ($object.userPrincipalName) { $object.userPrincipalName }Else { $object.id }
                    })
            }
        }

        $messages = [System.Collections.Generic.List[Object]]::new()

        $roleAssignments = $roleAssignments | Group-Object 'Member Names' | Select-Object Name, @{n = 'Member ID'; e = { If ($null -ne ($_.Group.'Member ID')) { $_.Group.'Member ID' | Select-Object -Unique } } }, @{n = 'Member Type'; e = { If ($null -ne ($_.Group.'Member Type')) { $_.Group.'Member Type' | Select-Object -Unique } } }, @{n = 'Roles'; e = { ($_.Group.'Directory Role') -join ',' } }

        $roleAssignments | Export-Csv (Join-Path $path 'AADRoleAssignments.csv') -NoTypeInformation

        foreach ($term in $roleAssignments) {
            $message = [PSCustomObject]@{
                Name  = $term.Name
                Prop  = [PSCustomObject]@{
                    UserPrincipalName = $term.'Member ID'
                    MemberType        = $term.'Member Type'
                    Roles             = $term.Roles
                }
                State = ''
            }
            $messages.Add($message)
        }

        $finding.AffectedObjects = $messages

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

Return Inspect-AADRoles
