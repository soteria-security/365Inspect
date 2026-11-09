$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-SMSFirstFactorSignIn {
    Try {
        $configurations = [System.Collections.Generic.List[Object]]::new()
        $query = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/v1.0/policies/authenticationMethodsPolicy/authenticationMethodConfigurations")
        if ($null -ne $query.Value) { $configurations.AddRange($query.Value) }
        while ($null -ne $query.'@odata.nextlink') {
            $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
            if ($null -ne $query.Value) { $configurations.AddRange($query.Value) }
        }

        $sms = @($configurations | Where-Object { "$($_.'@odata.type')" -eq '#microsoft.graph.smsAuthenticationMethodConfiguration' })[0]

        If ($null -eq $sms) { Return $null }
        If ("$($sms.state)" -ne 'enabled') { Return $null }

        $includeTargets = @($sms.includeTargets)
        $firstFactorTargets = @($includeTargets | Where-Object { $_.isUsableForSignIn -eq $true })

        $rows = [System.Collections.Generic.List[Object]]::new()

        Function Resolve-SmsTargetName {
            Param($Target)
            $id = "$($Target.id)"
            If ($id -eq 'all_users') { Return 'All users' }
            $type = "$($Target.targetType)"
            Try {
                If ($type -eq 'group') {
                    $group = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/v1.0/groups/$($id)?`$select=id,displayName")
                    Return "$($group.displayName)"
                }
                If ($type -eq 'user') {
                    $user = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/v1.0/users/$($id)?`$select=id,userPrincipalName")
                    Return "$($user.userPrincipalName)"
                }
            }
            Catch {
                Return "$id (could not be resolved)"
            }
            Return $id
        }

        foreach ($target in $firstFactorTargets) {
            $rows.Add([PSCustomObject]@{
                    Name  = "SMS first-factor sign-in target: $(Resolve-SmsTargetName -Target $target)"
                    Prop  = [PSCustomObject]@{
                        'Target ID'               = "$($target.id)"
                        'Target Type'             = "$($target.targetType)"
                        'Usable For Sign-In'      = 'True'
                        'Registration Required'   = "$($target.isRegistrationRequired)"
                        'Effect'                  = 'Users in this target can sign in with a phone number and an SMS one-time passcode, with no username and no password. Microsoft states this sign-in method does not enforce multifactor authentication.'
                    }
                    State = ''
                }) | Out-Null
        }

        $multifactorOnlyTargets = @($includeTargets | Where-Object { $_.isUsableForSignIn -ne $true })

        If ($firstFactorTargets.Count -eq 0) {
            foreach ($target in $multifactorOnlyTargets) {
                $rows.Add([PSCustomObject]@{
                        Name  = "SMS enabled for multifactor and self-service password reset only: $(Resolve-SmsTargetName -Target $target)"
                        Prop  = [PSCustomObject]@{
                            'Target ID'             = "$($target.id)"
                            'Target Type'           = "$($target.targetType)"
                            'Usable For Sign-In'    = 'False'
                            'Registration Required' = "$($target.isRegistrationRequired)"
                            'Effect'                = 'SMS is available as a second factor and for self-service password reset for this target, but cannot be used as a primary credential.'
                        }
                        State = ''
                    }) | Out-Null
            }
        }

        If ($rows.Count -eq 0) { Return $null }

        $finding.AffectedObjects = $rows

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

Return Inspect-SMSFirstFactorSignIn
