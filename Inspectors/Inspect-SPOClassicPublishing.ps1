$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-SPOClassicPublishing {
    Try {
        $classicPublishingTemplates = [ordered]@{
            'BLANKINTERNETCONTAINER#0' = 'Publishing Portal Site'
            'CMSPUBLISHING#0'          = 'Publishing Site'
            'BLANKINTERNET#0'          = 'Publishing Site Blank'
            'ENTERWIKI#0'              = 'Enterprise Wiki'
            'SRCHCEN#0'                = 'Enterprise Search Center'
            'SPSSITES#0'               = 'Site Directory'
            'SPSNHOME#0'               = 'News Home Site'
            'PRODUCTCATALOG#0'         = 'Product Catalog'
            'SPSREPORTCENTER#0'        = 'Report Center'
            'SPSTOPIC#0'               = 'Topic Area Template'
        }

        $sites = @()
        $siteReadPath = ''
        Try {
            $sites = @(Get-SPOSite -Limit All -ErrorAction Stop)
            $siteReadPath = 'Get-SPOSite'
        }
        Catch {
            $sites = @(Get-PnPTenantSite -Detailed -ErrorAction Stop)
            $siteReadPath = 'Get-PnPTenantSite -Detailed'
        }

        $rows = [System.Collections.Generic.List[Object]]::new()

        $classicSites = @($sites | Where-Object { $classicPublishingTemplates.Keys -contains "$($_.Template)" })

        foreach ($site in $classicSites) {
            $template = "$($site.Template)"
            $rows.Add([PSCustomObject]@{
                    Name  = "Classic publishing site: $($site.Url)"
                    Prop  = [PSCustomObject]@{
                        'Template'                  = $template
                        'Template Name'             = "$($classicPublishingTemplates[$template])"
                        'Title'                     = "$($site.Title)"
                        'Deadline'                  = 'Creation of sites and subsites on this template, and activation of the classic publishing feature, stop for all tenants on 1 March 2027. Existing sites are not deleted or modified.'
                        'Page Read-Only Date'       = 'Classic user-created pages in this site become read-only on 1 October 2028 for tenants created before 1 March 2027, and on 1 March 2027 for tenants created on or after that date.'
                        'Custom Scripting (Point In Time)' = "DenyAddAndCustomizePages reads as '$($site.DenyAddAndCustomizePages)' at the time of this run. Microsoft reverts this setting automatically within 24 hours, so treat it as an observation rather than a configured state."
                    }
                    State = ''
                }) | Out-Null
        }

        $tenantSettings = $null
        Try { $tenantSettings = Get-PnPTenant -ErrorAction Stop }
        Catch {
            Try { $tenantSettings = Get-SPOTenant -ErrorAction Stop } Catch { $tenantSettings = $null }
        }

        $classicCreationState = 'Unknown'
        If ($null -ne $tenantSettings) {
            $names = @($tenantSettings.PSObject.Properties.Name)

            If ($names -contains 'AllowClassicPublishingSiteCreation') {
                $value = $tenantSettings.AllowClassicPublishingSiteCreation
                $classicCreationState = if ($null -eq $value) { 'NotConfigured' } elseif ($value -eq $true) { 'Allowed' } else { 'Blocked' }

                If ($classicCreationState -ne 'Blocked') {
                    $rows.Add([PSCustomObject]@{
                            Name  = 'Tenant allows creation of classic publishing sites'
                            Prop  = [PSCustomObject]@{
                                'AllowClassicPublishingSiteCreation' = if ($null -eq $value) { 'Not Configured (null)' } else { "$value" }
                                'Interpretation'                     = if ($null -eq $value) {
                                    'Not Configured is a third state, neither explicitly allowed nor blocked. Tenants provisioned before this setting existed can sit here, and it is the one durable configuration exposure in this finding.'
                                }
                                else { 'Classic publishing site creation is explicitly permitted.' }
                                'Enforcement'                        = 'Microsoft enforces this setting as False for all tenants on 1 March 2027, after which it cannot be changed. Setting it now is a control decision rather than a deadline requirement.'
                            }
                            State = ''
                        }) | Out-Null
                }
            }

            If ($names -contains 'AllowWebPropertyBagUpdateWhenDenyAddAndCustomizePagesIsEnabled') {
                $bagValue = $tenantSettings.AllowWebPropertyBagUpdateWhenDenyAddAndCustomizePagesIsEnabled
                If ($bagValue -eq $true) {
                    $rows.Add([PSCustomObject]@{
                            Name  = 'Web property bag updates are permitted while custom scripting is denied'
                            Prop  = [PSCustomObject]@{
                                'AllowWebPropertyBagUpdateWhenDenyAddAndCustomizePagesIsEnabled' = "$bagValue"
                                'Effect' = 'Property bag writes remain available on sites where DenyAddAndCustomizePages is enabled, which narrows the practical effect of denying custom scripting on those sites.'
                            }
                            State = ''
                        }) | Out-Null
                }
            }

            $rows.Add([PSCustomObject]@{
                    Name  = 'Baseline security mode: custom script state not readable'
                    Prop  = [PSCustomObject]@{
                        'Setting'          = "Don't allow new custom scripts in SharePoint sites"
                        'Read Path'        = 'None documented. Microsoft publishes no API, Graph endpoint, or PowerShell cmdlet that returns the Baseline security mode policy state, so this row records an undocumented read path rather than a configured value. Absence of a value here is not evidence the setting is off.'
                        'Where It Is Set'  = 'Microsoft 365 admin center > Settings > Org Settings > Security and Privacy > Baseline Security Mode.'
                        'Why It Matters'   = 'Microsoft names Baseline security mode as the answer to "How do I permanently block new custom scripts in OneDrive and SharePoint sites?". It is the durable tenant-wide control, and the per-site custom script readings in this finding are point-in-time by comparison.'
                        'Interaction'      = 'Microsoft states that "Changes to allow custom scripts are overridden to Not allowed within 24 hours" and that "any changes to custom script settings for a specific site last for a maximum of 24 hours. After that time, the setting resets to Blocked for that specific site." A per-site allowance observed in this run may therefore have already reverted.'
                        'How To Confirm'   = 'Check the setting in the admin center path above. It cannot be confirmed from this assessment.'
                    }
                    State = ''
                }) | Out-Null
        }
        Else {
            $rows.Add([PSCustomObject]@{
                    Name  = 'Coverage gap: tenant-level SharePoint settings could not be read'
                    Prop  = [PSCustomObject]@{
                        'Effect' = 'AllowClassicPublishingSiteCreation and AllowWebPropertyBagUpdateWhenDenyAddAndCustomizePagesIsEnabled were not evaluated. Absence of a finding on those settings is not evidence they are configured.'
                    }
                    State = ''
                }) | Out-Null
        }

        If ($rows.Count -eq 0) { Return $null }

        $rows.Add([PSCustomObject]@{
                Name  = 'Assessment scope'
                Prop  = [PSCustomObject]@{
                    'Sites Enumerated'      = "$($sites.Count)"
                    'Read Path'             = $siteReadPath
                    'Classic Publishing Sites' = "$($classicSites.Count)"
                    'Not Assessed'          = 'Classic user-created page inventory is deliberately out of scope. Microsoft directs that measurement to the Microsoft 365 Assessment Tool and to the Purview Audit ClassicPageCreated, ClassicPageEdited, and ClassicPageViewed events, which measure usage rather than existence.'
                }
                State = ''
            }) | Out-Null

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

Return Inspect-SPOClassicPublishing
