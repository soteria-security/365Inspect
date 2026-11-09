$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-MaliciousAttachmentTypesFilter {
    Try {
        # These file types are known to be used for malicious purposes.
        $malicious_file_types = @('7z', 'a3x', 'ace', 'ade', 'adp', 'ani', 'app', 'appinstaller', 'applescript', 'application', 'appref-ms', 'appx', 'appxbundle', 'arj', 'asd', 'asx', 'bas', 'bat', 'bat', 'bgi', 'bz2', 'cab', 'chm', 'cmd', 'cmd', 'com', 'com', 'cpl', 'cpl', 'crt', 'cs', 'csh', 'daa', 'dbf', 'dcr', 'deb', 'desktopthemepackfile', 'dex', 'diagcab', 'dif', 'dir', 'dll', 'dmg', 'doc', 'docm', 'dot', 'dotm', 'elf', 'eml', 'exe', 'fxp', 'gadget', 'gz', 'hlp', 'ht', 'hta', 'hta', 'htc', 'htm', 'htm', 'html', 'html', 'hwpx', 'ics', 'img', 'inf', 'inf', 'ins', 'iqy', 'iso', 'isp', 'jar', 'jnlp', 'job', 'js', 'js', 'jse', 'jse', 'kext', 'ksh', 'lha', 'lib', 'library-ms', 'lnk', 'lnk', 'lzh', 'macho', 'mam', 'mda', 'mdb', 'mde', 'mdt', 'mdw', 'mdz', 'mht', 'mhtml', 'mof', 'msc', 'msc', 'msh', 'msh1', 'msh1xml', 'msh2', 'msh2xml', 'mshxml', 'msi', 'msi', 'msix', 'msp', 'msp', 'msrcincident', 'mst', 'ocx', 'odt', 'ops', 'oxps', 'pcd', 'pif', 'pif', 'plg', 'pot', 'potm', 'ppa', 'ppam', 'ppkg', 'pps', 'ppsm', 'ppt', 'pptm', 'prf', 'prg', 'ps1', 'ps11', 'ps11xml', 'ps1xml', 'ps2', 'ps2xml', 'psc1', 'psc2', 'pub', 'py', 'pyc', 'pyo', 'pyw', 'pyz', 'pyzw', 'rar', 'reg', 'reg', 'rev', 'rtf', 'scf', 'scpt', 'scr', 'sct', 'searchConnector-ms', 'service', 'settingcontent-ms', 'sh', 'shb', 'shs', 'shtm', 'shtml', 'sldm', 'slk', 'so', 'spl', 'stm', 'svg', 'swf', 'sys', 'tar', 'theme', 'themepack', 'timer', 'uif', 'url', 'uue', 'vb', 'vb', 'vbe', 'vbs', 'vhd', 'vhdx', 'vxd', 'wbk', 'website', 'wim', 'wiz', 'wll', 'ws', 'wsc', 'wsc', 'wsf', 'wsf', 'wsh', 'wsh', 'xla', 'xlam', 'xlc', 'xll', 'xlm', 'xls', 'xlsb', 'xlsm', 'xlt', 'xltm', 'xlw', 'xml', 'xnk', 'xps', 'xsl', 'xz', 'z')
        $malware_filters = Get-MalwareFilterPolicy | Where-Object { $_.Name -notlike "*Preset*" }
        $resultingPolicies = [System.Collections.Generic.List[Object]]::new()
        $remediatedPolicies = [System.Collections.Generic.List[Object]]::new()
        $totalPolicyCount = ($malware_filters | Measure-Object).Count
        $disabledPoliciesCount = 0
        $disabledPolicies = [System.Collections.Generic.List[Object]]::new()

        ForEach ($filter in $malware_filters) {
            $unfiltered_file_types = [System.Collections.Generic.List[Object]]::new()
            $filteredExtensions = [System.Collections.Generic.List[Object]]::new()

            ForEach ($malicious_file_type in $malicious_file_types) {
                If ($filter.EnableFileFilter -eq $false) {
                    $disabledPoliciesCount++

                    $result = [PSCustomObject]@{
                        FilterName = $name
                        Prop       = [PSCustomObject]@{
                            Enabled = $filter.EnableFileFilter
                        }
                        State      = ''
                    }

                    $disabledPolicies.Add($result)
                }

                If (($filter.FileTypes -notcontains $malicious_file_type) -and ($filter.EnableFileFilter -eq $true)) {
                    $unfiltered_file_types.Add($malicious_file_type)
                    $name = $filter.name
                }

                If (($filter.FileTypes -contains $malicious_file_type) -and ($filter.EnableFileFilter -eq $true)) {
                    $filteredExtensions.Add($malicious_file_type)
                    $name = $filter.name
                }
            }

            If ($null -eq (Compare-Object -ReferenceObject $filteredExtensions -DifferenceObject $malicious_file_types)) {
                $remediatedPolicies.Add($filter.name)
            }

            If ($unfiltered_file_types.count -gt 0) {
                $result = [PSCustomObject]@{
                    FilterName = $name
                    Prop       = [PSCustomObject]@{
                        Enabled             = $filter.EnableFileFilter
                        UnfilteredFileTypes = ($unfiltered_file_types -join ", ")
                    }
                    State      = ''
                }

                $resultingPolicies.Add($result)
            }
        }

        If ((($resultingPolicies | Measure-Object).Count -gt 0) -and (($remediatedPolicies | Measure-Object).Count -eq 0)) {
            $finding.AffectedObjects = $resultingPolicies
        }`
            ElseIf ($disabledPoliciesCount -eq $totalPolicyCount) {
            $finding.AffectedObjects = $disabledPolicies
        }`
            Elseif (($remediatedPolicies | Measure-Object).Count -gt 0) {
            return $null
        }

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

return Inspect-MaliciousAttachmentTypesFilter
