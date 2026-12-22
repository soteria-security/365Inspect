$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-MSCommonAttachmentTypesFilter {
    Try {
        $common_file_types = @('ace', 'ani', 'apk', 'app', 'appx', 'arj', 'bat', 'cab', 'cmd', 'com', 'deb', 'dex', 'dll', 'docm', 'elf', 'exe', 'hta', 'img', 'iso', 'jar', 'jnlp', 'kext', 'lha', 'lib', 'library', 'lnk', 'lzh', 'macho', 'msc', 'msi', 'msix', 'msp', 'mst', 'pif', 'ppa', 'ppam', 'reg', 'rev', 'scf', 'scr', 'sct', 'sys', 'uif', 'vb', 'vbe', 'vbs', 'vxd', 'wsc', 'wsf', 'wsh', 'xll', 'xz', 'z')
        $results = [System.Collections.Generic.List[Object]]::new()

        $policies = @(Get-MalwareFilterPolicy)
        $enabledRulePolicies = @(Get-MalwareFilterRule | Where-Object { $_.State -eq 'Enabled' } | ForEach-Object { "$($_.MalwareFilterPolicy)" })
        $malware_filters = @($policies | Where-Object { ($_.Name -eq 'Default') -or ($enabledRulePolicies -contains $_.Name) -or ($enabledRulePolicies -contains "$($_.Identity)") })

        ForEach ($filter in $malware_filters) {
            If ($filter.EnableFileFilter -ne $true) {
                $results.Add([PSCustomObject]@{
                        Name  = "Filter Name: $($filter.Name)"
                        Prop  = [PSCustomObject]@{
                            Enabled      = $false
                            FilterStatus = 'The common attachments filter is turned off.'
                        }
                        State = ''
                    })
                Continue
            }

            $fileTypes = @($filter.FileTypes | ForEach-Object { "$_" })
            $unfiltered_file_types = @($common_file_types | Where-Object { $fileTypes -notcontains $_ })

            If ($unfiltered_file_types.Count -gt 0) {
                $results.Add([PSCustomObject]@{
                        Name  = "Filter Name: $($filter.Name)"
                        Prop  = [PSCustomObject]@{
                            Enabled            = $true
                            UnfilteredFileType = ($unfiltered_file_types -join ', ')
                        }
                        State = ''
                    })
            }
        }

        $finding.AffectedObjects = $results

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

return Inspect-MSCommonAttachmentTypesFilter
