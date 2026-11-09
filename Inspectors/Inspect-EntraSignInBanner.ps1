$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-EntraSignInBanner {
    Try {
        $graph = "$(@($global:graphURI))"
        $govCloud = $graph -match '\.microsoft\.us$'

        $markers = @(
            'U.S. Government',
            'USG-authorized use only',
            'consent to monitoring',
            'penetration testing',
            'law enforcement',
            'IS user agreem'
        )

        $emptyEffect = If ($govCloud) {
            'A user signing in to this tenant is shown no notice and gives no recorded consent before access.'
        }
        Else {
            'A user signing in to this tenant is shown no system use notification before access.'
        }

        $adjudication = If ($govCloud) {
            'DISA publishes no string to match on, and the full Standard Mandatory DOD Notice and Consent Banner exceeds the 1024-character limit of this field, so DOD tenants carry an authorized shorter variant. The stored text is reported here for a reviewer to adjudicate against the banner text the organization is authorized to use.'
        }
        Else {
            'NIST SP 800-53 Rev 5 AC-8 and NIST SP 800-171 Rev 3 03.01.09 ask for a system use notification consistent with the laws, directives, and policies that apply to the organization. Neither prescribes wording. The stored text is reported here for a reviewer to adjudicate against the obligations the organization actually carries.'
        }

        Function Get-BannerSurface ($uri, $label, $language) {
            $headers = @{}
            If ($language) { $headers['Accept-Language'] = $language }
            Try {
                $response = If ($headers.Count -gt 0) { Invoke-GraphRequest -Method GET -Uri $uri -Headers $headers } Else { Invoke-GraphRequest -Method GET -Uri $uri }
            }
            Catch {
                If ($_.Exception.Message -match '\b404\b|NotFound|Request_ResourceNotFound') { Return [PSCustomObject]@{ Label = $label; Missing = $true; Text = '' } }
                Throw
            }
            If ($null -eq $response) { Return [PSCustomObject]@{ Label = $label; Missing = $true; Text = '' } }
            Return [PSCustomObject]@{ Label = $label; Missing = $false; Text = "$($response.signInPageText)" }
        }

        $tenantId = "$(@((Invoke-GraphRequest -Method GET -Uri "https://$graph/v1.0/organization").Value)[0].id)"
        If ([string]::IsNullOrWhiteSpace($tenantId)) { Return $null }

        $surfaces = [System.Collections.Generic.List[Object]]::new()
        $surfaces.Add((Get-BannerSurface "https://$graph/v1.0/organization/$tenantId/branding" 'Default sign-in experience' '0')) | Out-Null

        $errorMark = $Error.Count
        Try {
            $localizations = (Invoke-GraphRequest -Method GET -Uri "https://$graph/v1.0/organization/$tenantId/branding/localizations").Value
        }
        Catch {
            $localizations = @()
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }
        foreach ($localization in @($localizations)) {
            $id = "$($localization.id)"
            If ($id -eq '0' -or $id -eq 'default' -or [string]::IsNullOrWhiteSpace($id)) { continue }
            $surfaces.Add([PSCustomObject]@{ Label = "Localization: $id"; Missing = $false; Text = "$($localization.signInPageText)" }) | Out-Null
        }

        $rows = [System.Collections.Generic.List[Object]]::new()
        $withBanner = 0
        $withText = 0
        $withoutText = 0

        foreach ($surface in $surfaces) {
            $text = "$($surface.Text)".Trim()
            $matched = @($markers | Where-Object { $text -and $text -like "*$_*" })

            If ($surface.Missing) {
                $withoutText++
                $rows.Add([PSCustomObject]@{
                        Name  = $surface.Label
                        Prop  = [PSCustomObject]@{
                            'Sign-in Page Text' = 'No branding object exists for this surface'
                            'Notice Present'    = 'No'
                            'Effect'            = $emptyEffect
                        }
                        State = ''
                    }) | Out-Null
                continue
            }

            If (-not $text) {
                $withoutText++
                $rows.Add([PSCustomObject]@{
                        Name  = $surface.Label
                        Prop  = [PSCustomObject]@{
                            'Sign-in Page Text' = 'Empty'
                            'Notice Present'    = 'No'
                            'Effect'            = $emptyEffect
                        }
                        State = ''
                    }) | Out-Null
                continue
            }

            $withText++
            If ($matched.Count -gt 0) { $withBanner++ }

            $rows.Add([PSCustomObject]@{
                    Name  = $surface.Label
                    Prop  = [PSCustomObject]@{
                        'Sign-in Page Text' = If ($text.Length -gt 400) { "$($text.Substring(0, 400))..." } Else { $text }
                        'Character Count'   = "$($text.Length) of the 1024 the field allows"
                        'Notice Present'    = If ($govCloud) { If ($matched.Count -gt 0) { 'Phrases consistent with the DOD banner were found' } Else { 'No phrase consistent with the DOD banner was found' } } Else { 'Yes' }
                        'Phrases Matched'   = If ($govCloud) { If ($matched.Count -gt 0) { ($matched -join '; ') } Else { 'None' } } Else { 'Not assessed outside a US Government cloud, where no wording is prescribed' }
                        'Adjudication'      = $adjudication
                    }
                    State = ''
                }) | Out-Null
        }

        # A banner present and recognised on every surface is a pass, so it returns no finding
        # rather than being reported at this finding's severity. The conditions are the ones the
        # source edition used to reach its BannerPresent and SystemUseNotificationPresent states.
        $compliant = If ($govCloud) {
            ($withText -gt 0) -and ($withBanner -gt 0) -and ($withoutText -eq 0) -and ($withBanner -ge $withText)
        }
        Else {
            ($withText -gt 0) -and ($withoutText -eq 0)
        }

        If ($compliant) { Return $null }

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

Return Inspect-EntraSignInBanner
