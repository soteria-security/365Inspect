$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-OneDriveStorageOverQuota {
    Try {
        $threshold = 90

        $uri = "https://$(@($global:graphURI))/v1.0/reports/getOneDriveUsageAccountDetail(period='D7')"
        $reportData = $null
        Try {
            $resp = Invoke-MgGraphRequest -Uri $uri -Method GET -OutputType HttpResponseMessage -ErrorAction Stop
            $content = $resp.Content.ReadAsStringAsync().Result
            $reportData = $content | ConvertFrom-Csv
        } Catch {
            Try {
                $jsonUri = "https://$(@($global:graphURI))/v1.0/reports/getOneDriveUsageAccountDetail(period='D7')?`$format=application/json"
                $resp = Invoke-MgGraphRequest -Uri $jsonUri -Method GET -ErrorAction Stop
                $reportData = $resp.value
            } Catch { Return $null }
        }

        if ($null -eq $reportData -or @($reportData).Count -eq 0) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()
        foreach ($row in $reportData) {
            $usedGB = $null
            $quotaGB = $null
            $errorMark = $Error.Count
            Try {
                $usedField  = if ($row.'Storage Used (Byte)') { $row.'Storage Used (Byte)' } elseif ($row.storageUsedInBytes) { $row.storageUsedInBytes } else { $null }
                $quotaField = if ($row.'Storage Allocated (Byte)') { $row.'Storage Allocated (Byte)' } elseif ($row.storageAllocatedInBytes) { $row.storageAllocatedInBytes } else { $null }
                if ($null -eq $usedField -or $null -eq $quotaField) { continue }
                $usedGB  = [math]::Round([decimal]$usedField / 1GB, 2)
                $quotaGB = [math]::Round([decimal]$quotaField / 1GB, 2)
                if ($quotaGB -eq 0) { continue }
                $pctUsed = [math]::Round(($usedGB / $quotaGB) * 100, 1)
            } Catch {
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                continue
            }

            if ($pctUsed -ge $threshold) {
                $upn         = if ($row.'User Principal Name') { $row.'User Principal Name' } elseif ($row.userPrincipalName) { $row.userPrincipalName } else { 'Unknown' }
                $displayName = if ($row.'Display Name') { $row.'Display Name' } elseif ($row.displayName) { $row.displayName } else { $upn }
                $rows.Add([PSCustomObject]@{
                    Name  = $displayName
                    Prop  = [PSCustomObject]@{
                        'UserPrincipalName' = $upn
                        'DisplayName'       = $displayName
                        'StorageUsedGB'     = "$usedGB GB"
                        'QuotaGB'           = "$quotaGB GB"
                        'PercentUsed'       = "$pctUsed%"
                        'Status'            = if ($pctUsed -ge 100) { 'OVER QUOTA - read-only enforcement imminent' } else { 'At threshold - at risk of quota enforcement' }
                        'Action'            = 'Delete/archive content or increase quota before enforcement deadline'
                    }
                    State = ''
                })
            }
        }

        if ($rows.Count -gt 0) {
            $overQuotaCount = @($rows | Where-Object { $_.Prop.'PercentUsed' -match '^\d{3}' }).Count
            $finding.AffectedObjects = $rows
        }

        If (@($finding.AffectedObjects).Count -gt 0) { Return $finding }
    }
    Catch {
        Write-Warning "Error message: $($_.Exception.Message)"
        $message = $_.ToString(); $exception = $_.Exception; $strace = $_.ScriptStackTrace
        $failingline = $_.InvocationInfo.Line; $positionmsg = $_.InvocationInfo.PositionMessage
        $pscommandpath = $_.InvocationInfo.PSCommandPath; $failinglinenumber = $_.InvocationInfo.ScriptLineNumber
        $scriptname = $_.InvocationInfo.ScriptName
        Write-Verbose "Write to log"
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Write-Verbose "Errors written to log"
        Throw
    }
}

Return Inspect-OneDriveStorageOverQuota
