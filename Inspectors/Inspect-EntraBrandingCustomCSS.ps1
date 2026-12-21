$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-EntraBrandingCustomCSS {
    Try {
        $retiredProperties = @(
            'position', 'top', 'right', 'bottom', 'left', 'z-index',
            'margin', 'margin-top', 'margin-bottom', 'margin-left', 'margin-right',
            'transform', 'opacity', 'overflow', 'filter', 'pointer-events', 'clip-path',
            'mix-blend-mode', 'translate', '-webkit-transform', '-moz-transform', '-ms-transform',
            '-o-transform', 'scale', 'rotate', 'perspective', 'display', 'visibility', 'inset', 'zoom',
            'offset', 'offset-path', 'offset-distance',
            'margin-block', 'margin-block-start', 'margin-block-end',
            'margin-inline', 'margin-inline-start', 'margin-inline-end',
            'order', 'grid-area', 'grid-column', 'grid-column-start', 'grid-column-end',
            'grid-row', 'grid-row-start', 'grid-row-end', 'isolation',
            'overflow-x', 'overflow-y', 'overflow-block', 'overflow-inline',
            'content-visibility', 'clip', 'mask', 'mask-image', '-webkit-mask', '-webkit-mask-image'
        )

        Function Get-BrandingCss {
            Param([string]$Uri)
            $errorMark = $Error.Count
            Try {
                $response = Invoke-GraphRequest -Method GET -Uri $Uri
            }
            Catch {
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                Return $null
            }
            If ($null -eq $response) { Return $null }
            If ($response -is [string]) { Return $response }
            If ($response -is [System.IO.Stream]) {
                $reader = New-Object System.IO.StreamReader($response)
                Try { Return $reader.ReadToEnd() } Finally { $reader.Dispose() }
            }
            If ($response -is [byte[]]) { Return [System.Text.Encoding]::UTF8.GetString($response) }
            Return "$response"
        }

        Function Find-RetiredProperties {
            Param([string]$Css, [string[]]$Properties)
            $hits = [System.Collections.Generic.List[string]]::new()
            If ([string]::IsNullOrWhiteSpace($Css)) { Return $hits }
            foreach ($property in $Properties) {
                $pattern = "(^|[{};\s])" + [regex]::Escape($property) + "\s*:"
                If ([regex]::IsMatch($Css, $pattern, 'IgnoreCase')) { $hits.Add($property) | Out-Null }
            }
            Return $hits
        }

        $organization = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/v1.0/organization")
        $tenantId = "$(@($organization.Value)[0].id)"
        If ([string]::IsNullOrWhiteSpace($tenantId)) { Return $null }

        $surfaces = [System.Collections.Generic.List[Object]]::new()
        # SOTERIA-VERIFIED 2026-10-21: customCSS is a Stream property, and Graph exposes the stream
        # properties of the DEFAULT branding only under localizations/default (or /0), never at
        # /branding/customCSS. Reading /branding/customCSS makes Graph parse 'customCSS' as a locale
        # id and answer 400 "Invalid locale id value customCSS", so the default branding was silently
        # never assessed. Sources: learn.microsoft.com/graph/api/organizationalbranding-get (v1.0),
        # "To retrieve Stream types of the default branding ... use the GET
        # organizationalBrandingLocalization method", example 4; and
        # learn.microsoft.com/graph/api/resources/organizationalbrandinglocalization (v1.0), which
        # types customCSS as Stream and fixes the default id as '0' or 'default'.
        $surfaces.Add([PSCustomObject]@{
                Label = 'Default branding'
                Uri   = "https://$($global:graphURI)/v1.0/organization/$tenantId/branding/localizations/default/customCSS"
            }) | Out-Null

        $errorMark = $Error.Count
        Try {
            $localizations = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/v1.0/organization/$tenantId/branding/localizations")
            foreach ($localization in @($localizations.Value)) {
                # the default locale is already covered above and is returned here as '0' or 'default'
                If ("$($localization.id)" -in @('0', 'default')) { continue }
                $surfaces.Add([PSCustomObject]@{
                        Label = "Localization: $($localization.id)"
                        Uri   = "https://$($global:graphURI)/v1.0/organization/$tenantId/branding/localizations/$($localization.id)/customCSS"
                    }) | Out-Null
            }
        }
        Catch {
            $surfaces.Add([PSCustomObject]@{ Label = 'LocalizationReadFailed'; Uri = $null }) | Out-Null
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        $rows = [System.Collections.Generic.List[Object]]::new()
        $surfacesWithCss = 0
        $surfacesWithRetired = 0
        $allRetired = [System.Collections.Generic.List[string]]::new()

        foreach ($surface in $surfaces) {
            If ($null -eq $surface.Uri) {
                $rows.Add([PSCustomObject]@{
                        Name  = 'Coverage gap: branding localizations could not be enumerated'
                        Prop  = [PSCustomObject]@{
                            'Effect' = 'Only the default branding was assessed. Custom CSS is configured per locale, so a localization could carry retired properties that this run did not see.'
                        }
                        State = ''
                    }) | Out-Null
                continue
            }

            $css = Get-BrandingCss -Uri $surface.Uri
            If ([string]::IsNullOrWhiteSpace($css)) { continue }

            $surfacesWithCss++
            $hits = Find-RetiredProperties -Css $css -Properties $retiredProperties

            If ($hits.Count -gt 0) {
                $surfacesWithRetired++
                foreach ($hit in $hits) { If (-not $allRetired.Contains($hit)) { $allRetired.Add($hit) | Out-Null } }
            }

            $rows.Add([PSCustomObject]@{
                    Name  = "$($surface.Label)"
                    Prop  = [PSCustomObject]@{
                        'Custom CSS Present'     = 'Yes'
                        'Stylesheet Size'        = "$($css.Length) characters"
                        'Retired Properties Used' = if ($hits.Count -gt 0) { ($hits -join ', ') } else { 'None' }
                        'Retired Property Count' = "$($hits.Count)"
                        'Assessment'             = if ($hits.Count -gt 0) {
                            'This stylesheet uses layout and positioning properties Microsoft is retiring. After deprecation these properties are blocked and stop functioning, and Microsoft states they have no supported migration or replacement.'
                        }
                        else {
                            'This stylesheet uses none of the retired layout and positioning properties. Microsoft has stated custom CSS will be retired entirely in a later phase, so this surface still faces a second remediation pass.'
                        }
                    }
                    State = ''
                }) | Out-Null
        }

        If ($surfacesWithCss -eq 0) { Return $null }

        $key = if ($surfacesWithRetired -gt 0) { 'RetiredPropertiesInUse' } else { 'CustomCssConfigured' }

        $finding.AffectedObjects = $rows
        If ($key -in @('CustomCssConfigured')) { Return $null }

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

Return Inspect-EntraBrandingCustomCSS
