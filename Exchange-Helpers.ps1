function Get-ExchangeMemoStamp {
    return "$($global:TenantId)|$($global:tenantDomain)|$($global:SoteriaRunId)|exchange-inbox-rules-v1"
}

function Get-ExchangeMailboxInventory {
    $stamp = Get-ExchangeMemoStamp
    if ($null -eq $global:SoteriaExchangeMailboxes -or "$($global:SoteriaExchangeMailboxes.Stamp)" -ne $stamp) {
        $global:SoteriaExchangeMailboxes = [PSCustomObject]@{
            Stamp = $stamp
            Value = @(Get-EXOMailbox -ResultSize Unlimited -PropertySets Minimum -ErrorAction Stop)
        }
    }
    return $global:SoteriaExchangeMailboxes.Value
}

function Test-SystemInboxRule ($Rule) {
    return (($Rule.Name -eq 'Junk E-Mail Rule') -or ($Rule.Name -match 'Microsoft.Exchange.OOF') -or ($Rule.Name -eq 'MSFT:TDX OOF Rules'))
}

function Test-ForwardingInboxRule ($Rule) {
    return (($null -ne $Rule.ForwardTo) -or ($null -ne $Rule.ForwardAsAttachmentTo) -or ($null -ne $Rule.RedirectTo))
}

function Get-ExchangeInboxRuleSet ([string]$Mailbox) {
    $stamp = Get-ExchangeMemoStamp
    if ($null -eq $global:SoteriaInboxRuleCache -or "$($global:SoteriaInboxRuleCache.Stamp)" -ne $stamp) {
        $global:SoteriaInboxRuleCache = [PSCustomObject]@{
            Stamp = $stamp
            Value = @{}
        }
    }

    $cache = $global:SoteriaInboxRuleCache.Value
    $key = $Mailbox.ToLowerInvariant()

    if (-not $cache.ContainsKey($key)) {
        $entry = [PSCustomObject]@{
            Relevant = @()
            Visible  = @()
            Readable = $true
        }

        try {
            $entry.Relevant = @(Get-InboxRule -Mailbox $Mailbox -IncludeHidden -ErrorAction Stop | Where-Object { (-not (Test-SystemInboxRule $_)) -or (Test-ForwardingInboxRule $_) })
            if ($entry.Relevant.Count -gt 0) {
                $entry.Visible = @(Get-InboxRule -Mailbox $Mailbox -ErrorAction Stop)
            }
        }
        catch {
            $entry.Relevant = @()
            $entry.Visible = @()
            $entry.Readable = $false
            Write-Warning "Exchange-Helpers: could not read inbox rules for $($Mailbox): $($_.Exception.Message)"
        }

        $cache[$key] = $entry
    }

    return $cache[$key]
}
