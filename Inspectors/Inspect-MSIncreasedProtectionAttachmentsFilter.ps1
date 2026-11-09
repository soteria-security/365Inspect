$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-MSIncreasedProtectionAttachmentsFilter {
    Try {
        # These file types are from Microsoft's default definition of the common attachment types filter.
        $common_file_types = @("ade", "adp", "ani", "bas", "bat", "chm", "cmd", "com", "cpl", "crt", "hlp", "ht", "hta", "inf", "ins", "isp", "job", "js", "jse", "lnk", "mda", "mdb", "mde", "mdz", "msc", "msi", "msp", "mst", "pcd", "reg", "scr", "sct", "shs", "url", "vb", "vbe", "vbs", "wsc", "wsf", "wsh", "exe", "pif")
        
        $unfiltered_file_types = [System.Collections.Generic.List[Object]]::new()
        #$filtered_policies = @()
        $results = [System.Collections.Generic.List[Object]]::new()
        $malware_filters = Get-MalwareFilterPolicy | Where-Object { $_.Name -notlike "*Preset Security Policy" }

        If ($malware_filters.count -gt 1) {
            ForEach ($filter in $malware_filters) {
                $unfiltered_file_types = [System.Collections.Generic.List[Object]]::new()
                ForEach ($common_file_type in $common_file_types) {
                    If (($filter.FileTypes -notcontains $common_file_type) -and ($filter.EnableFileFilter -eq $true)) {
                        $unfiltered_file_types.Add($common_file_type)
                    }
                }
                if ($unfiltered_file_types.count -gt 0) {
                    $result = [PSCustomObject]@{
                        Name  = "Filter Name: $($filter.name)"
                        Prop  = [PSCustomObject]@{
                            UnfilteredFileType = ($unfiltered_file_types -join ',')
                        }
                        State = ''
                    }

                    $results.Add($result)
                }
                Elseif (($unfiltered_file_types.count -eq 0)) {
                    If ($filter.EnableFileFilter -eq $false) {
                        $result = [PSCustomObject]@{
                            Name  = "Filter Name: $($filter.name)"
                            Prop  = [PSCustomObject]@{
                                Enabled      = $filter.EnableFileFilter
                                FilterStatus = "Policy targets all file types, but filtering is disabled."
                            }
                            State = ''
                        }

                        $results.Add($result)
                    }
                    Else {
                        $result = [PSCustomObject]@{
                            Name  = "Filter Name: $($filter.name)"
                            Prop  = [PSCustomObject]@{
                                Enabled      = $filter.EnableFileFilter
                                FilterStatus = "Policy targets all file types - ensure proper assignments."
                            }
                            State = ''
                        }

                        $results.Add($result)
                    }
                }
            }
        }

        $finding.AffectedObjects = $results

        If ($null -ne $finding.AffectedObjects) {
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

return Inspect-MSIncreasedProtectionAttachmentsFilter
