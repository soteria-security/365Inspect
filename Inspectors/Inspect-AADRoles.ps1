$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)


Function Inspect-AADRoles {
    Try {
        $path = New-Item -ItemType Directory -Force -Path (Join-Path $path 'AzureAD-Roles')
        $roleAssignments = [System.Collections.Generic.List[Object]]::new()

        $definitions = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/roleManagement/directory/roleDefinitions").Value

        Foreach ($definition in $definitions) {
            $assignments = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/roleManagement/directory/roleAssignments").Value | Where-Object { $_.roleDefinitionId -eq $definition.id }

            foreach ($assignment in $assignments) {
                $objects = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryObjects/$($assignment.principalId)")

                $results = [System.Collections.Generic.List[Object]]::new()
                Foreach ($object in $objects) {
                    $result = [PSCustomObject]@{
                        'Directory Role' = $definition.displayName
                        'Member Type'    = (($object.'@odata.type') -split ('graph.'))[1]
                        'Member Names'   = $object.displayName
                        'Member ID'      = If ($object.userPrincipalName) { $object.userPrincipalName }Else { $object.id }
                    }
                    $results.Add($result)
                }

                if ($results.Count -gt 0) { $roleAssignments.AddRange($results) }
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

Return Inspect-AADRoles
