$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)


Function Inspect-EntraBannedPasswordSettings {
    Try {
        <# $permissions = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/organization").Value

        If ($permissions.OnPremisesSyncEnabled -eq $true) {
            $settings = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/settings").value | Where-Object { $_.displayName -eq 'Password Rule Settings' }).Values

            $result = $settings | ForEach-Object {
                [PSCustomObject]@{
                    Name  = $_.Name
                    Value = $_.Value
                }
            }

            $results = @()

            If ($result.BannedPasswordCheckOnPremisesMode -ne 'Enforce') {
                $results += 'BannedPasswordCheckOnPremisesMode is not enforced'
            }

            If ($result.EnableBannedPasswordCheckOnPremises -eq $false) {
                $results += 'EnableBannedPasswordCheckOnPremises is not enabled'
            }

            If ($result.EnableBannedPasswordCheck -eq $false) {
                $results += 'EnableBannedPasswordCheck is not enabled'
            }

            $finding.AffectedObjects = $results
        }

        If ($null -ne $finding.Frameworks) {
            $finding.Frameworks = $finding.Frameworks | ConvertFrom-JSON
        }
        $finding.References = $finding.References | ConvertFrom-JSON

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
            Return $finding
        } #>
        
        $permissions = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/organization").Value

        $results = [System.Collections.Generic.List[Object]]::new()

        if ($permissions.OnPremisesSyncEnabled -eq $true) {

            $syncSettings = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directory/onPremisesSynchronization").value

            $phsEnabled = $syncSettings.features.passwordSyncEnabled

            if ($phsEnabled) {

                $settingsRaw = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/settings").value.Values

                $settings = @{}
                foreach ($entry in $settingsRaw) {
                    $val = $entry.value
                    if ($val -match '^(true|false)$') { 
                        $val = [bool]::Parse($val) 
                    }
                    $settings[$entry.name] = $val
                }

                if ($result.BannedPasswordCheckOnPremisesMode -ne 'Enforce') {
                    $results.Add('BannedPasswordCheckOnPremisesMode is not enforced')
                }

                if ($result.EnableBannedPasswordCheckOnPremises -eq $false) {
                    $results.Add('EnableBannedPasswordCheckOnPremises is not enabled')
                }

                if ($result.EnableBannedPasswordCheck -eq $false) {
                    $results.Add('EnableBannedPasswordCheck is not enabled')
                }

            }

            if ($results.Count -gt 0) {
                $finding.AffectedObjects = $results
            }
        }

        if (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
            return $finding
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

Return Inspect-EntraBannedPasswordSettings
