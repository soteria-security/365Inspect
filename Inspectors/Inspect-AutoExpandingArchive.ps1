$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-AutoExpandingArchive {
    Try {
        # License gate: Exchange Online Archiving must be present.
        # Service plan names: EXCHANGE_S_ARCHIVE / EXCHANGE_S_ARCHIVE_ADDON / EXCHANGE_ARCHIVING_ADDON / EOP / mid-tier+ Exchange.
        $skus = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/subscribedSkus").Value
        $archivePlanNames = @(
            'EXCHANGE_S_ARCHIVE',
            'EXCHANGE_S_ARCHIVE_ADDON',
            'EXCHANGE_S_ARCHIVE_ADDON_GOV',
            'EXCHANGE_ARCHIVE',
            'EXCHANGE_ARCHIVING_ADDON',
            'EXCHANGE_S_ENTERPRISE',
            'EXCHANGE_S_ENTERPRISE_GOV'
        )
        $hasArchive = $false
        foreach ($sku in $skus) {
            foreach ($plan in $sku.servicePlans) {
                if ($archivePlanNames -contains $plan.servicePlanName -and $plan.provisioningStatus -eq 'Success') {
                    $hasArchive = $true; break
                }
            }
            if ($hasArchive) { break }
        }
        if (-not $hasArchive) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()

        # 1. Tenant-level setting.
        $orgConfig = $null
        Try {
            $orgConfig = Get-OrganizationConfig -ErrorAction Stop
        }
        Catch {
            # No Exchange Online connection in this session.
            Return $null
        }

        $orgEnabled = $orgConfig.AutoExpandingArchiveEnabled -eq $true
        if (-not $orgEnabled) {
            $rows.Add([PSCustomObject]@{
                    Name  = 'Organization-Wide Auto-Expanding Archive'
                    Prop  = [PSCustomObject]@{
                        'Scope'                  = 'Tenant'
                        'AutoExpandingArchive'   = if ($null -eq $orgConfig.AutoExpandingArchive) { 'Not Set' } else { [string]$orgConfig.AutoExpandingArchiveEnabled }
                        'Recommendation'         = 'Run Set-OrganizationConfig -AutoExpandingArchive to enable tenant-wide auto-expanding archive.'
                    }
                    State = ''
                })
        }

        # 2. Per-mailbox check — only matters when org-level is enabled but specific mailboxes opt out.
        if ($orgEnabled) {
            Try {
                $archiveMailboxes = Get-Mailbox -ResultSize Unlimited -Archive -ErrorAction Stop
                foreach ($mb in $archiveMailboxes) {
                    if ($mb.AutoExpandingArchiveEnabled -eq $true) { continue }
                    $rows.Add([PSCustomObject]@{
                            Name  = $mb.DisplayName
                            Prop  = [PSCustomObject]@{
                                'Scope'                       = 'Mailbox'
                                'UPN'                         = $mb.UserPrincipalName
                                'AutoExpandingArchiveEnabled' = if ($null -eq $mb.AutoExpandingArchiveEnabled) { 'Not Set' } else { [string]$mb.AutoExpandingArchiveEnabled }
                                'ArchiveQuota'                = if ($null -ne $mb.ArchiveQuota) { [string]$mb.ArchiveQuota } else { 'Unknown' }
                                'Recommendation'              = "Run Enable-Mailbox -Identity '$($mb.UserPrincipalName)' -AutoExpandingArchive to opt this mailbox into auto-expansion."
                            }
                            State = ''
                        })
                }
            }
            Catch {
                # Per-mailbox scan failed (likely permission/connection); the tenant-level result is still useful.
            }
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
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

Return Inspect-AutoExpandingArchive
