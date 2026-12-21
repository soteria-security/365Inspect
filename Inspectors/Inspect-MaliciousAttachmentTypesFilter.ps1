$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-MaliciousAttachmentTypesFilter {
    Try {
        $coreTypes = @('a3x', 'ace', 'ade', 'adp', 'ani', 'apk', 'app', 'appinstaller', 'applescript', 'application', 'appref-ms', 'appx', 'appxbundle', 'arj', 'asd', 'asx', 'bas', 'bat', 'bgi', 'cab', 'chm', 'cmd', 'com', 'cpl', 'daa', 'deb', 'desktopthemepackfile', 'dex', 'diagcab', 'dll', 'dmg', 'docm', 'elf', 'exe', 'fxp', 'gadget', 'hlp', 'ht', 'hta', 'htc', 'img', 'inf', 'ins', 'iqy', 'iso', 'isp', 'jar', 'jnlp', 'job', 'js', 'jse', 'kext', 'lha', 'lib', 'library', 'library-ms', 'lnk', 'lzh', 'macho', 'mam', 'mda', 'mdb', 'mde', 'mdt', 'mdw', 'mdz', 'mht', 'mhtml', 'mof', 'msc', 'msh', 'msh1', 'msh1xml', 'msh2', 'msh2xml', 'mshxml', 'msi', 'msix', 'msp', 'msrcincident', 'mst', 'ocx', 'ops', 'pcd', 'pif', 'plg', 'ppa', 'ppam', 'ppkg', 'prf', 'prg', 'ps1', 'ps11', 'ps11xml', 'ps1xml', 'ps2', 'ps2xml', 'psc1', 'psc2', 'reg', 'rev', 'scf', 'scpt', 'scr', 'sct', 'searchConnector-ms', 'service', 'settingcontent-ms', 'shb', 'shs', 'shtm', 'shtml', 'slk', 'so', 'stm', 'swf', 'sys', 'theme', 'themepack', 'timer', 'uif', 'url', 'vb', 'vbe', 'vbs', 'vhd', 'vhdx', 'vxd', 'website', 'wim', 'wiz', 'ws', 'wsc', 'wsf', 'wsh', 'xll', 'xnk', 'xz', 'z')
        $macroTypes = @('dotm', 'pptm', 'potm', 'ppsm', 'sldm', 'wll', 'xla', 'xlam', 'xlc', 'xlm', 'xlsm', 'xltm')
        $hardeningTypes = @('7z', 'bz2', 'csh', 'dbf', 'dcr', 'dif', 'dir', 'dot', 'gz', 'htm', 'html', 'ksh', 'pot', 'pub', 'py', 'pyc', 'pyo', 'pyw', 'pyz', 'pyzw', 'rar', 'sh', 'spl', 'svg', 'tar', 'uue', 'wbk', 'xlsb', 'xlt', 'xlw', 'xsl')
        $cisOnlyTypes = @('crt', 'cs', 'doc', 'eml', 'hwpx', 'ics', 'odt', 'oxps', 'pps', 'ppt', 'rtf', 'xls', 'xps')

        $policies = @(Get-MalwareFilterPolicy)
        $enabledRulePolicies = @(Get-MalwareFilterRule | Where-Object { $_.State -eq 'Enabled' } | ForEach-Object { "$($_.MalwareFilterPolicy)" })
        $presetRules = @(Get-EOPProtectionPolicyRule | Where-Object { $_.State -eq 'Enabled' })

        $defaultPolicies = @($policies | Where-Object { $_.Name -eq 'Default' })
        $customPolicies = @($policies | Where-Object { ($_.Name -ne 'Default') -and (($enabledRulePolicies -contains $_.Name) -or ($enabledRulePolicies -contains "$($_.Identity)")) })
        $evaluated = @($defaultPolicies + $customPolicies)
        $inboundTierNames = @(If ($customPolicies.Count -gt 0) { $customPolicies.Name } Else { $defaultPolicies.Name })

        $results = [System.Collections.Generic.List[Object]]::new()
        $tiers = [System.Collections.Generic.List[string]]::new()
        $disabledCount = 0

        ForEach ($policy in $evaluated) {
            $scope = If ($policy.Name -eq 'Default') { 'Default policy: inbound and outbound mail for every recipient no other policy covers' } Else { 'Custom policy: inbound mail for the recipients its rule targets' }

            If ($policy.EnableFileFilter -ne $true) {
                $disabledCount++
                $tiers.Add('Core')
                $results.Add([PSCustomObject]@{
                        Name  = $policy.Name
                        Prop  = [PSCustomObject]@{
                            FileFilterEnabled = $false
                            AppliesTo         = $scope
                        }
                        State = ''
                    })
                Continue
            }

            $fileTypes = @($policy.FileTypes | ForEach-Object { "$_" })
            $core = @($coreTypes | Where-Object { $fileTypes -notcontains $_ })
            $macro = @()
            $hardening = @()
            $cisOnly = @()

            If ($inboundTierNames -contains $policy.Name) {
                $macro = @($macroTypes | Where-Object { $fileTypes -notcontains $_ })
                $hardening = @($hardeningTypes | Where-Object { $fileTypes -notcontains $_ })
                $cisOnly = @($cisOnlyTypes | Where-Object { $fileTypes -notcontains $_ })
            }

            If ($core.Count -gt 0) { $tiers.Add('Core') }
            If ($macro.Count -gt 0) { $tiers.Add('Macro') }
            If ($hardening.Count -gt 0) { $tiers.Add('Hardening') }
            If ($cisOnly.Count -gt 0) { $tiers.Add('CisOnly') }

            If (($core.Count + $macro.Count + $hardening.Count + $cisOnly.Count) -gt 0) {
                $prop = [ordered]@{
                    FileFilterEnabled = $true
                    AppliesTo         = $scope
                }
                If ($core.Count -gt 0) { $prop['UnfilteredCoreTypes'] = $core -join ', ' }
                If ($macro.Count -gt 0) { $prop['UnfilteredMacroTypes'] = $macro -join ', ' }
                If ($hardening.Count -gt 0) { $prop['UnfilteredHardeningTypes'] = $hardening -join ', ' }
                If ($cisOnly.Count -gt 0) { $prop['UnfilteredCisOnlyTypes'] = $cisOnly -join ', ' }

                $results.Add([PSCustomObject]@{
                        Name  = $policy.Name
                        Prop  = [PSCustomObject]$prop
                        State = ''
                    })
            }
        }

        If ($results.Count -gt 0) {
            ForEach ($rule in $presetRules) {
                $results.Add([PSCustomObject]@{
                        Name  = "$($rule.Name)"
                        Prop  = [PSCustomObject]@{
                            State     = 'Enabled'
                            FileTypes = 'Microsoft default list (preset security policy)'
                            AppliesTo = 'Recipients included in this preset are governed by it, not by the policies listed above'
                        }
                        State = ''
                    })
            }

            $finding.AffectedObjects = $results

            If ($disabledCount -eq $evaluated.Count) {
            }
            ElseIf ($tiers -contains 'Core') {
            }
            ElseIf ($tiers -contains 'Macro') {
            }
            ElseIf ($tiers -contains 'Hardening') {
                Return $null
            }
            Else {
                Return $null
            }
        }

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

return Inspect-MaliciousAttachmentTypesFilter
