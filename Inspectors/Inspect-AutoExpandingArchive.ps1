$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-AutoExpandingArchive {
    Try {
        # License gate: Exchange Online Archiving must be present.
        # Service plan names: EXCHANGE_S_ARCHIVE / EXCHANGE_S_ARCHIVE_ADDON / EXCHANGE_ARCHIVING_ADDON / EOP / mid-tier+ Exchange.
        # SOTERIA-VERIFIED 2026-10-20: gates on the requirement this inspector's own finding definitions
        # declare, resolved through the shared rule table rather than a token comparison kept here. One
        # vocabulary, one place to correct a rule, and the catalog is read once per run.
        $licensed = Test-LicenseRequirement -Requirement 'Exchange Online Archiving' -Catalog @(Get-TenantLicenseCatalogCached)

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Auto-Expanding Archive Disabled at Tenant or Mailbox Scope'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Exchange Online Archiving'
                        'Recommendation'  = 'Acquire Exchange Online Archiving (Exchange Online Plan 2 or Microsoft 365 E3/E5) to enable this capability.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Exchange Online Archiving'
            Return $finding
        }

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
                        'AutoExpandingArchive'   = if ($null -eq $orgConfig.AutoExpandingArchiveEnabled) { 'Not Set' } else { [string]$orgConfig.AutoExpandingArchiveEnabled }
                        'Recommendation'         = 'Run Set-OrganizationConfig -AutoExpandingArchive to enable tenant-wide auto-expanding archive.'
                    }
                    State = ''
                })
        }

        # 2. Per-mailbox check - only matters when org-level is enabled but specific mailboxes opt out.
        if ($orgEnabled) {
            $errorMark = $Error.Count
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
                Write-Warning "Inspect-AutoExpandingArchive: Get-Mailbox failed - $($_.Exception.Message)"
                Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }
        }

        if ($rows.Count -gt 0) {
            $discriminator = if ($rows | Where-Object { $_.Prop.Scope -eq 'Tenant' }) { 'TenantScope' } else { 'MailboxScope' }
            $finding.AffectedObjects = $rows
            If ($discriminator -eq 'Unlicensed') { Add-LicenseGateEvidence -Finding $finding -Requirement 'Exchange Online Archiving'; Return $finding }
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

Return Inspect-AutoExpandingArchive
