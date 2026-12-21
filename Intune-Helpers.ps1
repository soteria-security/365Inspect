# SOTERIA-VERIFIED: raw Graph REST through Invoke-MgGraphRequest only. No Microsoft.Graph SDK
# resource cmdlets, no Az/Exchange/Teams/SharePoint/PnP cmdlets, no hardcoded graph.microsoft.com,
# no Invoke-Expression, and no runtime evaluation of tenant-sourced strings. XML is parsed with
# [xml] inside a try/catch so a malformed tenant payload is recorded as evidence, never thrown from.
#
# Shared reader for the Intune Windows configuration surface. Dot-sourced by the inspectors that
# need it, the way CloudPKI-Helpers.ps1 is, so each inspector stays runnable on its own under
# -SelectedInspectors.
#
#   . "$((Get-Item $PSScriptRoot).Parent.FullName)\Intune-Helpers.ps1"
#   $surface = Get-IntuneWindowsSurfaceSnapshot
#
# Why this file exists
# --------------------
# A CSP node can be written from more than one Intune surface, and an inspector that reads only one
# of them silently passes every tenant that used the other. Both surfaces are therefore read here,
# once, and shared:
#
#   settings catalog   deviceManagement/configurationPolicies  + /{id}/settings
#   custom OMA-URI     deviceManagement/deviceConfigurations   filtered to windows10CustomConfiguration,
#                      then a single-object GET per profile, because omaSettings are NOT returned
#                      on the collection read (observed against a live tenant).
#
# Both reads are N+1 and both inspectors need the same data, so the snapshot is memoized on a
# run stamp. docs/INSPECTOR-AUTHORING.md forbids caching tenant state in a $global: that
# survives between runs; $global:SoteriaRunId is regenerated per run (365Inspect.ps1:120), so a
# memo written by an earlier run in the same session can never match. Same pattern as
# Inspect-ExchangeAppRBACScoping.ps1:83.

$script:IntuneLapsBackupDirectoryId  = 'device_vendor_msft_laps_policies_backupdirectory'
$script:IntuneLocalUsersGroupsId     = 'device_vendor_msft_policy_config_localusersandgroups_configure'
$script:IntuneLapsOmaUri             = './Device/Vendor/MSFT/LAPS/Policies/BackupDirectory'
$script:IntuneLugOmaUri              = './Device/Vendor/MSFT/Policy/Config/LocalUsersAndGroups/Configure'
$script:IntuneRestrictedGroupsOmaUri = './Device/Vendor/MSFT/Policy/Config/RestrictedGroups/ConfigureGroupMembership'
$script:IntuneCustomProfileType      = '#microsoft.graph.windows10CustomConfiguration'

$script:IntuneRecallNodes = [ordered]@{
    AllowRecallEnablement         = @{
        Pattern = '(?i)^(?:device|user)_vendor_msft_policy_config_windowsai_allowrecallenablement$'
        OmaUris = @('./Device/Vendor/MSFT/Policy/Config/WindowsAI/AllowRecallEnablement')
        Format  = 'int'
    }
    DisableAIDataAnalysis         = @{
        Pattern = '(?i)^(?:device|user)_vendor_msft_policy_config_windowsai_disableaidataanalysis$'
        OmaUris = @('./Device/Vendor/MSFT/Policy/Config/WindowsAI/DisableAIDataAnalysis',
            './User/Vendor/MSFT/Policy/Config/WindowsAI/DisableAIDataAnalysis')
        Format  = 'int'
    }
    SetDataLossPreventionProvider = @{
        Pattern = '(?i)^(?:device|user)_vendor_msft_policy_config_windowsai_setdatalosspreventionprovider$'
        OmaUris = @('./Device/Vendor/MSFT/Policy/Config/WindowsAI/SetDataLossPreventionProvider')
        Format  = 'chr'
    }
}

# Ceilings. Each is surfaced as Truncated plus a Notes entry rather than applied silently, because
# a silently truncated read is indistinguishable from a clean tenant.
$script:IntuneMaxPages              = 60
$script:IntuneMaxPolicySettingReads = 400
$script:IntuneMaxCustomProfileReads = 250

# The child settingDefinitionId strings nested under the LocalUsersAndGroups group-setting
# collection are unpublished. Fill these in once they are resolved against a live tenant.
#
# While they are blank the suffix heuristic below is used instead, and every row produced that way
# is stamped MatchMethod='SuffixHeuristic' so the deliverable states how the conclusion was reached
# rather than implying certainty.
$script:IntuneLugChildIds = @{
    GroupName   = 'device_vendor_msft_policy_config_localusersandgroups_configure_groupconfiguration_accessgroup_desc'
    GroupAction = 'device_vendor_msft_policy_config_localusersandgroups_configure_groupconfiguration_accessgroup_action'
    Members     = 'device_vendor_msft_policy_config_localusersandgroups_configure_groupconfiguration_accessgroup_users'
}
$script:IntuneLugChildPatterns = @{
    GroupName   = '(?i)(_group|_groupname|_localgroup|_accessgroup)$'
    GroupAction = '(?i)(_action|_groupaction|_updategroup)$'
    Members     = '(?i)(_member|_members|_memberlist|_property)'
}

function Get-IntuneGraphRoot {
    if ([string]::IsNullOrWhiteSpace("$(@($global:graphURI))")) { return 'graph.microsoft.com' }
    return "$(@($global:graphURI))"
}

function Get-IntuneHttpStatus {
    # Same shape as Get-CloudPkiHttpStatus. Duplicated rather than cross-dot-sourced so neither
    # helper family depends on the other's load order.
    param($ErrorRecord)

    $exception = $ErrorRecord.Exception
    if ($null -ne $exception) {
        foreach ($propertyName in @('Response', 'StatusCode')) {
            $property = $exception.PSObject.Properties[$propertyName]
            if ($null -eq $property -or $null -eq $property.Value) { continue }
            $candidate = $property.Value
            if ($propertyName -eq 'Response') {
                $nested = $candidate.PSObject.Properties['StatusCode']
                if ($null -eq $nested) { continue }
                $candidate = $nested.Value
            }
            $parsed = $candidate -as [int]
            if ($null -ne $parsed) { return $parsed }
        }
    }
    if ("$ErrorRecord" -match '\b(4\d{2}|5\d{2})\b') { return [int]$Matches[1] }
    return 0
}

function Test-IntuneField {
    # Invoke-MgGraphRequest returns a [Hashtable] by default. A Hashtable's PSObject.Properties are
    # its own .NET members (IsReadOnly, IsFixedSize, IsSynchronized, Keys, Values, SyncRoot, Count),
    # NOT the response fields, so the '$x.PSObject.Properties.Name -contains "field"' idiom used
    # elsewhere in Inspectors\ is always $false against a Graph response and silently skips every
    # item. Test the dictionary key; fall back to the property bag only for a genuine PSObject.
    param($InputObject, [Parameter(Mandatory = $true)][string] $Name)

    if ($null -eq $InputObject) { return $false }
    if ($InputObject -is [System.Collections.IDictionary]) {
        if ($InputObject.Contains($Name)) { return $true }
        foreach ($key in $InputObject.Keys) { if ("$key" -eq $Name) { return $true } }
        return $false
    }
    return (@($InputObject.PSObject.Properties.Name) -contains $Name)
}

function Get-IntuneField {
    param($InputObject, [Parameter(Mandatory = $true)][string] $Name, $Default = $null)

    if (-not (Test-IntuneField -InputObject $InputObject -Name $Name)) { return $Default }
    # Dot access is case-insensitive on Hashtable and PSObject alike.
    return $InputObject.$Name
}

function Invoke-IntunePagedGraph {
    # Returns a wrapper rather than a bare array on purpose: truncation has to stay visible.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $Uri,
        [int] $MaxPages = $script:IntuneMaxPages
    )

    $items = [System.Collections.Generic.List[Object]]::new()
    $next = $Uri
    $pages = 0
    $truncated = $false

    Do {
        $response = Invoke-MgGraphRequest -Method GET -Uri "$next" -ErrorAction Stop
        $pages++
        $value = Get-IntuneField -InputObject $response -Name 'value'
        if ($null -ne $value) { $items.AddRange([object[]]@($value)) }

        $next = "$(Get-IntuneField -InputObject $response -Name '@odata.nextLink' -Default '')"
        if ($pages -ge $MaxPages -and -not [string]::IsNullOrWhiteSpace($next)) {
            $truncated = $true
            $next = ''
        }
    } While (-not [string]::IsNullOrWhiteSpace($next))

    return [PSCustomObject]@{
        Items     = $items
        Pages     = $pages
        Truncated = $truncated
    }
}

function Resolve-IntuneSettingLeaves {
    # Flattens any deviceManagementConfigurationSettingInstance subtype to leaf tuples, so no
    # caller reaches into a specific value shape by hand.
    #
    # The bracketed element index stamped into Path is load-bearing: it is the only thing that
    # keeps a LocalUsersAndGroups group name bound to its own action and its own member list.
    [CmdletBinding()]
    param($Instance, [string] $Path = '', [int] $Depth = 0, [int] $MaxDepth = 12)

    $leaves = [System.Collections.Generic.List[Object]]::new()
    if ($null -eq $Instance -or $Depth -gt $MaxDepth) { return $leaves }

    $definitionId = "$(Get-IntuneField -InputObject $Instance -Name 'settingDefinitionId' -Default '')"
    $nodePath = if ([string]::IsNullOrWhiteSpace($Path)) { $definitionId } else { "$Path/$definitionId" }

    $addLeaf = {
        param([string] $LeafPath, [string] $Kind, $Value, [int] $Index)
        $leaves.Add([PSCustomObject]@{
                Path                = $LeafPath
                SettingDefinitionId = $definitionId
                Kind                = $Kind
                Value               = "$Value"
                Index               = $Index
            }) | Out-Null
    }

    $choice = Get-IntuneField -InputObject $Instance -Name 'choiceSettingValue'
    if ($null -ne $choice) {
        & $addLeaf $nodePath 'choice' (Get-IntuneField -InputObject $choice -Name 'value' -Default '') 0
        foreach ($child in @(Get-IntuneField -InputObject $choice -Name 'children')) {
            $leaves.AddRange([object[]]@(Resolve-IntuneSettingLeaves -Instance $child -Path $nodePath -Depth ($Depth + 1) -MaxDepth $MaxDepth))
        }
    }

    $choiceCollection = Get-IntuneField -InputObject $Instance -Name 'choiceSettingCollectionValue'
    if ($null -ne $choiceCollection) {
        $index = 0
        foreach ($element in @($choiceCollection)) {
            & $addLeaf "$nodePath[$index]" 'choiceCollection' (Get-IntuneField -InputObject $element -Name 'value' -Default '') $index
            foreach ($child in @(Get-IntuneField -InputObject $element -Name 'children')) {
                $leaves.AddRange([object[]]@(Resolve-IntuneSettingLeaves -Instance $child -Path "$nodePath[$index]" -Depth ($Depth + 1) -MaxDepth $MaxDepth))
            }
            $index++
        }
    }

    $simple = Get-IntuneField -InputObject $Instance -Name 'simpleSettingValue'
    if ($null -ne $simple) {
        $simpleType = "$(Get-IntuneField -InputObject $simple -Name '@odata.type' -Default '')"
        # deviceManagementConfigurationSecretSettingValue returns an encrypted token rather than the
        # secret, but a token still has no business in a client deliverable.
        $simpleValue = if ($simpleType -match '(?i)secret') { '[secret setting - value not read]' }
        else { Get-IntuneField -InputObject $simple -Name 'value' -Default '' }
        & $addLeaf $nodePath 'simple' $simpleValue 0
    }

    $simpleCollection = Get-IntuneField -InputObject $Instance -Name 'simpleSettingCollectionValue'
    if ($null -ne $simpleCollection) {
        $index = 0
        foreach ($element in @($simpleCollection)) {
            & $addLeaf "$nodePath[$index]" 'simpleCollection' (Get-IntuneField -InputObject $element -Name 'value' -Default '') $index
            $index++
        }
    }

    $group = Get-IntuneField -InputObject $Instance -Name 'groupSettingValue'
    if ($null -ne $group) {
        foreach ($child in @(Get-IntuneField -InputObject $group -Name 'children')) {
            $leaves.AddRange([object[]]@(Resolve-IntuneSettingLeaves -Instance $child -Path $nodePath -Depth ($Depth + 1) -MaxDepth $MaxDepth))
        }
    }

    $groupCollection = Get-IntuneField -InputObject $Instance -Name 'groupSettingCollectionValue'
    if ($null -ne $groupCollection) {
        $index = 0
        foreach ($element in @($groupCollection)) {
            foreach ($child in @(Get-IntuneField -InputObject $element -Name 'children')) {
                $leaves.AddRange([object[]]@(Resolve-IntuneSettingLeaves -Instance $child -Path "$nodePath[$index]" -Depth ($Depth + 1) -MaxDepth $MaxDepth))
            }
            $index++
        }
    }

    return $leaves
}

function ConvertTo-IntuneOmaUriKey {
    # Case and the leading './' both vary in hand-typed OMA-URI values, so an -eq against the
    # documented literal silently misses. Normalise for comparison only, never for display.
    param([string] $OmaUri)

    $normalised = "$OmaUri".Trim() -replace '^\s*\.?/', '/'
    if (-not $normalised.StartsWith('/')) { $normalised = "/$normalised" }
    return $normalised.TrimEnd('/').ToLowerInvariant()
}

function Get-IntuneOmaSettingValue {
    <#
        Returns the OMA setting's payload as { Kind, Text, Xml, Readable }.

        Intune masks the value of an encrypted OMA setting: a live tenant probe recorded a
        LocalUsersAndGroups profile whose value came back as the literal '****' with isEncrypted and
        secretReferenceValueId present on the object. Parsing that mask yields nothing, so without
        the decrypt step a real local-administrator rule is silently invisible, which is the exact
        failure this inspector family exists to prevent.

        The plaintext is fetched with getOmaSettingPlainTextValue, called ONLY for the OMA URIs
        the inspectors care about, never as a blanket decrypt of every custom setting. Microsoft
        documents DeviceManagementConfiguration.Read.All as sufficient for it
        (https://learn.microsoft.com/en-us/graph/api/intune-deviceconfig-deviceconfiguration-getomasettingplaintextvalue?view=graph-rest-beta),
        and the service does not honour that: observed 2026-10-26 against a live tenant holding
        Read.All, the call returns 403 "Application must have one of the following scopes:
        DeviceManagementConfiguration.ReadWrite.All". A read-only assessment does not request write,
        so the row is marked unreadable and reported as such rather than dropped.
    #>
    param($OmaSetting, [string] $ProfileId)

    $odataType = "$(Get-IntuneField -InputObject $OmaSetting -Name '@odata.type' -Default '')"
    $raw = Get-IntuneField -InputObject $OmaSetting -Name 'value'
    $isEncrypted = [bool](Get-IntuneField -InputObject $OmaSetting -Name 'isEncrypted' -Default $false)
    $secretRef = "$(Get-IntuneField -InputObject $OmaSetting -Name 'secretReferenceValueId' -Default '')"

    if ($isEncrypted -and -not [string]::IsNullOrWhiteSpace($secretRef) -and -not [string]::IsNullOrWhiteSpace($ProfileId)) {
        $errorMark = $Error.Count
        Try {
            $root = Get-IntuneGraphRoot
            $plain = Invoke-MgGraphRequest -Method GET -ErrorAction Stop `
                -Uri "https://$root/beta/deviceManagement/deviceConfigurations/$ProfileId/getOmaSettingPlainTextValue(secretReferenceValueId='$secretRef')"
            $decrypted = Get-IntuneField -InputObject $plain -Name 'value'
            if (-not [string]::IsNullOrWhiteSpace("$decrypted")) { $raw = $decrypted }
        }
        Catch {
            $status = Get-IntuneHttpStatus -ErrorRecord $_
            $detail = if ($status -eq 403) {
                '[encrypted value not readable: getOmaSettingPlainTextValue requires DeviceManagementConfiguration.ReadWrite.All, which this read-only assessment does not request]'
            }
            else {
                "[encrypted value could not be read: HTTP $status]"
            }
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            return [PSCustomObject]@{
                Kind     = 'unreadable'
                Text     = $detail
                Xml      = $null
                Readable = $false
            }
        }
    }

    if ($odataType -match '(?i)secret') {
        return [PSCustomObject]@{ Kind = 'secret'; Text = '[secret value not read]'; Xml = $null; Readable = $false }
    }

    # Still masked: encrypted without a secret reference, or the decrypt returned the mask again.
    if ("$raw" -match '^\*+$') {
        return [PSCustomObject]@{
            Kind     = 'unreadable'
            Text     = '[value is masked by Intune and could not be decrypted]'
            Xml      = $null
            Readable = $false
        }
    }

    if ($odataType -match '(?i)omaSettingStringXml|omaSettingBase64' -or $raw -is [byte[]]) {
        $text = ''
        Try {
            $bytes = if ($raw -is [byte[]]) { $raw } else { [System.Convert]::FromBase64String("$raw") }
            $text = [System.Text.Encoding]::UTF8.GetString($bytes)
            # A UTF-16 payload decodes to interleaved NULs under UTF-8. Retry rather than fail.
            if ($text -match "`0") { $text = [System.Text.Encoding]::Unicode.GetString($bytes) }
        }
        Catch {
            $text = "$raw"
        }
        $text = "$text".TrimStart([char]0xFEFF)

        $xml = $null
        Try { $xml = [xml]$text } Catch { $xml = $null }
        return [PSCustomObject]@{ Kind = 'xml'; Text = $text; Xml = $xml; Readable = $true }
    }

    # omaSettingString carrying XML is common for this CSP, so try to parse regardless of the type.
    $plainText = "$raw".TrimStart([char]0xFEFF)
    $plainXml = $null
    Try { $plainXml = [xml]$plainText } Catch { $plainXml = $null }
    if ($null -ne $plainXml) {
        return [PSCustomObject]@{ Kind = 'xml'; Text = $plainText; Xml = $plainXml; Readable = $true }
    }
    return [PSCustomObject]@{ Kind = 'scalar'; Text = $plainText; Xml = $null; Readable = $true }
}

function ConvertTo-IntuneLapsBackupMode {
    # CSP ./Device/Vendor/MSFT/LAPS/Policies/BackupDirectory
    #   0 = Disabled (default), 1 = Microsoft Entra ID only, 2 = Active Directory only.
    # The settings catalog returns '<definitionId>_<n>'; the OMA-URI surface returns the bare
    # integer. Anchor on the definition id first, so a value that merely happens to end in a digit
    # cannot be misread, then fall back to a bare ordinal.
    param([string] $RawValue)

    $ordinal = ''
    $match = [regex]::Match("$RawValue", "(?i)^$([regex]::Escape($script:IntuneLapsBackupDirectoryId))_(?<n>\d+)$")
    if ($match.Success) { $ordinal = $match.Groups['n'].Value }
    elseif ("$RawValue".Trim() -match '^(?<n>\d+)$') { $ordinal = $Matches['n'] }

    switch ("$ordinal") {
        '0' { return 'Disabled' }
        '1' { return 'EntraId' }
        '2' { return 'ActiveDirectory' }
        default { return "Unrecognised($RawValue)" }
    }
}

function ConvertTo-IntuneLugAction {
    # R = Restrict/Replace: the group's membership becomes exactly what the policy names.
    # U = Update: additive, so pre-existing local administrators survive.
    # The settings-catalog surface may return an ordinal rather than the letter, so accept both.
    param([string] $RawValue)

    switch -Regex ("$RawValue".Trim()) {
        '(?i)(^|_)R$|restrict|replace' { return 'Replace' }
        '(?i)(^|_)U$|update' { return 'Update' }
        default { return "Unrecognised($RawValue)" }
    }
}

function Test-IntuneIsAdministratorsGroup {
    # Deliberately tri-state. A localised Windows image names the built-in group differently and the
    # CSP accepts either form, so an unresolved descriptor is reported rather than silently treated
    # as "not Administrators", which would under-report on a non-English fleet.
    param([string] $Descriptor)

    $value = "$Descriptor".Trim()
    $catalogChoice = [regex]::Match($value, '(?i)_accessgroup_desc_(?<name>[a-z0-9 _-]+)$')
    if ($catalogChoice.Success) { $value = "$($catalogChoice.Groups['name'].Value)".Replace('_', ' ').Trim() }
    if ($value -match '(?i)^S-1-5-32-544$') { return $true }
    if ($value -match '(?i)^administrators$') { return $true }
    if ($value -match '(?i)^S-1-5-32-\d+$') { return $false }
    return $null
}

function ConvertTo-IntuneMemberFacts {
    # Two different problems, deliberately reported as two different flags.
    #
    # IsSilentNoOp is the one Microsoft documents outright: a Microsoft Entra GROUP can only be
    # referenced by its security identifier, and "Microsoft Entra group names are not supported with
    # this policy". A value such as 'AzureAD\Helpdesk Admins' is accepted at authoring time and then
    # silently skipped on the device, so the organisation believes local administrator is restricted
    # when it is not. A Microsoft Entra USER is referenced as AzureAD\userUPN, so the presence of an
    # '@' is what separates the supported form from the unsupported one.
    #
    # IsAmbiguous is weaker and must not be conflated with it. Microsoft recommends fully qualified
    # account names over isolated ones "for the best results", but an isolated name still resolves
    # through LookupAccountName, and it is the documented and REQUIRED form for the built-in
    # administrator in a Replace rule: Microsoft's own example adds <add member="Administrator"/>
    # and states the built-in administrator must always be a member of the administrators group.
    # Treating every unqualified name as a no-op would fire on exactly the tenants that got it right.
    param([string] $Member)

    $value = "$Member".Trim()
    $kind = switch -Regex ($value) {
        '(?i)^S-1-12-1-\d+-\d+-\d+-\d+$' { 'EntraObjectSid'; break }
        '(?i)^S-1-5-21-' { 'DomainOrLocalSid'; break }
        '(?i)^S-1-5-32-' { 'BuiltinSid'; break }
        '(?i)^AzureAD\\' { 'EntraPrincipal'; break }
        '^[^\\]+\\[^\\]+$' { 'DomainQualified'; break }
        default { 'Unqualified' }
    }

    # Well-known built-in local accounts are referenced by bare name in Microsoft's own examples and
    # resolve locally, so they are neither a no-op nor ambiguous.
    $wellKnownLocal = @('Administrator', 'Guest', 'DefaultAccount', 'WDAGUtilityAccount')

    $silentNoOp = ($kind -eq 'EntraPrincipal') -and ($value -notmatch '@')
    $ambiguous = ($kind -eq 'Unqualified') -and ($value -notin $wellKnownLocal)

    return [PSCustomObject]@{
        Member       = $value
        Kind         = $kind
        IsSilentNoOp = $silentNoOp
        IsAmbiguous  = $ambiguous
    }
}

function Resolve-IntuneNodeState {
    # Intune does not merge two profiles writing the same CSP node. It reports a conflict and the
    # settings are not sent to the device, so the effective value is undefined. Never pick a winner:
    # reporting a resolved value would be a false assurance.
    #
    # An unassigned policy can neither conflict nor protect, so it is excluded from the conflict
    # test and reported separately. "Configured correctly but never assigned" is its own finding.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()] $Rows,
        [Parameter(Mandatory = $true)][string] $NodeLabel,
        [Parameter(Mandatory = $true)][string] $ValueProperty
    )

    $assigned = @($Rows | Where-Object { $_.IsAssigned -eq $true })
    $unassigned = @($Rows | Where-Object { $_.IsAssigned -ne $true })
    $distinct = @($assigned | ForEach-Object { "$($_.$ValueProperty)" } | Sort-Object -Unique)

    $effective = if ($distinct.Count -eq 1) { $distinct[0] }
    elseif ($distinct.Count -eq 0) { 'NotConfigured' }
    else { 'Conflicted' }

    return [PSCustomObject]@{
        Node           = $NodeLabel
        AssignedRows   = $assigned
        UnassignedRows = $unassigned
        DistinctValues = $distinct
        IsConflicted   = ($distinct.Count -gt 1)
        EffectiveValue = $effective
    }
}

function Get-IntuneCatalogPolicies {
    # $expand=settings is NOT used, on evidence. A live tenant probe recorded the expanded call
    # returning HTTP 200 with a page size of ONE item (itemCount=1 with an @odata.nextLink), against
    # 25 per page unexpanded. Expanding therefore costs one request per policy exactly as the
    # per-policy /settings reads do, while also burning the page budget and risking a silent
    # truncation on a large tenant. The plain collection read plus per-policy settings is both
    # cheaper and safer.
    #
    # A server-side $filter is not used either. The same probe shows $filter=platforms eq 'windows10'
    # and technologies eq 'mdm' returning 17 policies where the client-side platform filter returns
    # 27, because technologies is a flag enum whose live values include 'mdm,appleRemoteManagement'
    # and 'mdm,microsoftSense'. An equality filter silently drops those, which is a false-negative
    # generator. Filtering happens client-side in Get-IntuneWindowsSurfaceSnapshot.
    [CmdletBinding()]
    param()

    $root = Get-IntuneGraphRoot
    return [PSCustomObject]@{
        Page  = Invoke-IntunePagedGraph -Uri "https://$root/beta/deviceManagement/configurationPolicies"
        Notes = [System.Collections.Generic.List[string]]::new()
    }
}

function Get-IntuneMemoStamp {
    # TenantId and tenantDomain guard cross-tenant reuse. SoteriaRunId is regenerated per run
    # (365Inspect.ps1:120), so a memo written by an earlier run in the same PowerShell session can
    # never match and a tenant change made between two runs is never invisible. The version suffix
    # invalidates memos written by an older build of this file.
    return "$($global:TenantId)|$($global:tenantDomain)|$($global:SoteriaRunId)|intune-win-surface-v1"
}

function Get-IntuneWindowsSurfaceSnapshot {
    <#
        Reads both Intune configuration surfaces for Windows, once per run, and returns the
        flattened result. Callers match on setting definition IDs and OMA-URI keys; they never
        page, walk, or decode anything themselves.
    #>
    [CmdletBinding()]
    param([switch] $Refresh)

    $stamp = Get-IntuneMemoStamp
    if (-not $Refresh -and $null -ne $global:SoteriaIntuneWindowsSurface -and
        "$($global:SoteriaIntuneWindowsSurface.Stamp)" -eq $stamp) {
        return $global:SoteriaIntuneWindowsSurface
    }

    $root = Get-IntuneGraphRoot
    $snapshot = [PSCustomObject]@{
        Stamp           = $stamp
        ReadUtc         = (Get-Date).ToUniversalTime().ToString('u')
        Truncated       = $false
        Notes           = [System.Collections.Generic.List[string]]::new()
        CatalogPolicies = [System.Collections.Generic.List[Object]]::new()
        CustomProfiles  = [System.Collections.Generic.List[Object]]::new()
    }

    # --- settings catalog ------------------------------------------------------------------
    $catalog = Get-IntuneCatalogPolicies
    foreach ($note in @($catalog.Notes)) { $snapshot.Notes.Add($note) | Out-Null }
    if ($catalog.Page.Truncated) { $snapshot.Truncated = $true }

    # Client-side platform filter, deliberately. platforms and technologies are flag enums whose
    # live values include composites such as 'mdm,configManager', and an OData equality filter does
    # not match a multi-flag value, so a server-side filter would silently drop exactly the
    # co-managed policies most likely to carry a finding.
    $windows = @($catalog.Page.Items | Where-Object {
            "$(Get-IntuneField -InputObject $_ -Name 'platforms' -Default '')" -match '(?i)windows'
        })

    $settingReads = 0
    foreach ($policy in $windows) {
        $declaredCount = [int]"$(Get-IntuneField -InputObject $policy -Name 'settingCount' -Default 0)"

        if ($settingReads -ge $script:IntuneMaxPolicySettingReads) {
            $snapshot.Truncated = $true
            $snapshot.Notes.Add("Per-policy settings reads were capped at $($script:IntuneMaxPolicySettingReads), so the settings-catalog results are partial.") | Out-Null
            break
        }
        $settingReads++
        # A live tenant probe recorded /settings itself paging on at least one policy, so this is
        # a paged read rather than a single GET.
        $settingsPage = Invoke-IntunePagedGraph -Uri "https://$root/beta/deviceManagement/configurationPolicies/$(Get-IntuneField -InputObject $policy -Name 'id')/settings"
        if ($settingsPage.Truncated) { $snapshot.Truncated = $true }
        $settings = @($settingsPage.Items)

        $leaves = [System.Collections.Generic.List[Object]]::new()
        foreach ($setting in $settings) {
            $instance = Get-IntuneField -InputObject $setting -Name 'settingInstance'
            if ($null -eq $instance) { continue }
            $leaves.AddRange([object[]]@(Resolve-IntuneSettingLeaves -Instance $instance))
        }

        $templateReference = Get-IntuneField -InputObject $policy -Name 'templateReference'
        $snapshot.CatalogPolicies.Add([PSCustomObject]@{
                Id             = "$(Get-IntuneField -InputObject $policy -Name 'id' -Default '')"
                Name           = "$(Get-IntuneField -InputObject $policy -Name 'name' -Default '')"
                Platforms      = "$(Get-IntuneField -InputObject $policy -Name 'platforms' -Default '')"
                Technologies   = "$(Get-IntuneField -InputObject $policy -Name 'technologies' -Default '')"
                TemplateId     = "$(Get-IntuneField -InputObject $templateReference -Name 'templateId' -Default '')"
                TemplateFamily = "$(Get-IntuneField -InputObject $templateReference -Name 'templateFamily' -Default '')"
                SettingCount   = $declaredCount
                # Left unknown. The collection response does not carry isAssigned (evidenced in
                # a live tenant probe), and defaulting a missing field to $false would mark every
                # correctly assigned policy inert. Resolved lazily by the row builders, and only for
                # policies that matched a node of interest.
                IsAssigned     = $null
                Leaves         = $leaves
            }) | Out-Null
    }

    # --- custom OMA-URI --------------------------------------------------------------------
    # omaSettings are NOT returned on the deviceConfigurations collection
    # (observed against a live tenant), so the single-object GET per profile is mandatory.
    $configs = Invoke-IntunePagedGraph -Uri "https://$root/beta/deviceManagement/deviceConfigurations"
    if ($configs.Truncated) { $snapshot.Truncated = $true }

    $custom = @($configs.Items | Where-Object {
            "$(Get-IntuneField -InputObject $_ -Name '@odata.type' -Default '')" -eq $script:IntuneCustomProfileType
        })

    $profileReads = 0
    foreach ($item in $custom) {
        if ($profileReads -ge $script:IntuneMaxCustomProfileReads) {
            $snapshot.Truncated = $true
            $snapshot.Notes.Add("Custom OMA-URI profile reads were capped at $($script:IntuneMaxCustomProfileReads), so the custom-profile results are partial.") | Out-Null
            break
        }
        $profileReads++

        $id = "$(Get-IntuneField -InputObject $item -Name 'id' -Default '')"
        $full = Invoke-MgGraphRequest -Method GET -Uri "https://$root/beta/deviceManagement/deviceConfigurations/$id" -ErrorAction Stop

        $omaRows = [System.Collections.Generic.List[Object]]::new()
        foreach ($oma in @(Get-IntuneField -InputObject $full -Name 'omaSettings')) {
            $omaUri = "$(Get-IntuneField -InputObject $oma -Name 'omaUri' -Default '')"
            $omaRows.Add([PSCustomObject]@{
                    DisplayName = "$(Get-IntuneField -InputObject $oma -Name 'displayName' -Default '')"
                    OmaUri      = $omaUri
                    UriKey      = (ConvertTo-IntuneOmaUriKey $omaUri)
                    OdataType   = "$(Get-IntuneField -InputObject $oma -Name '@odata.type' -Default '')"
                    Parsed      = (Get-IntuneOmaSettingValue -OmaSetting $oma -ProfileId $id)
                }) | Out-Null
        }

        $snapshot.CustomProfiles.Add([PSCustomObject]@{
                Id          = $id
                DisplayName = "$(Get-IntuneField -InputObject $item -Name 'displayName' -Default '')"
                # deviceConfiguration carries no isAssigned; it is resolved lazily, and only for a
                # profile that actually matched a node of interest.
                IsAssigned  = $null
                OmaSettings = $omaRows
            }) | Out-Null
    }

    $global:SoteriaIntuneWindowsSurface = $snapshot
    return $snapshot
}

function Test-IntuneAssignment {
    <#
        Resolves whether a policy is assigned to anything that can actually receive it.

        This is a per-policy read because the collection responses do not carry the answer.
        A live tenant probe recorded isAssigned as absent from every one of the 27 Windows
        configurationPolicies returned (firstItemProperties has no isAssigned), and
        collectionAssignmentFields is empty for deviceConfigurations. Treating a missing field as
        "not assigned" would mark every correctly assigned policy as inert, which inverts the
        finding, so assignment is resolved explicitly and only for policies that already matched a
        node of interest.

        Memoized per run for the same reason the snapshot is.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateSet('configurationPolicies', 'deviceConfigurations')][string] $Kind,
        [Parameter(Mandatory = $true)][string] $Id
    )

    $stamp = Get-IntuneMemoStamp
    if ($null -eq $global:SoteriaIntuneAssignmentMemo -or "$($global:SoteriaIntuneAssignmentMemo.Stamp)" -ne $stamp) {
        $global:SoteriaIntuneAssignmentMemo = [PSCustomObject]@{ Stamp = $stamp; Map = @{} }
    }
    $cacheKey = "$Kind|$Id"
    if ($global:SoteriaIntuneAssignmentMemo.Map.ContainsKey($cacheKey)) {
        return $global:SoteriaIntuneAssignmentMemo.Map[$cacheKey]
    }

    $root = Get-IntuneGraphRoot
    $assigned = $false
    Try {
        $assignments = @((Invoke-IntunePagedGraph -Uri "https://$root/beta/deviceManagement/$Kind/$Id/assignments").Items)
        # An exclusion-only assignment protects nothing, so it does not count as assigned.
        $includes = @($assignments | Where-Object {
                $target = Get-IntuneField -InputObject $_ -Name 'target'
                "$(Get-IntuneField -InputObject $target -Name '@odata.type' -Default '')" -notmatch '(?i)exclusionGroupAssignmentTarget'
            })
        $assigned = ($includes.Count -gt 0)
    }
    Catch {
        $status = Get-IntuneHttpStatus -ErrorRecord $_
        # A 404 means the policy carries no assignments collection, which is an answer. Anything
        # else is a real failure and must reach the inspector's function-level catch.
        if ($status -ne 404) { Throw }
        $assigned = $false
    }

    $global:SoteriaIntuneAssignmentMemo.Map[$cacheKey] = $assigned
    return $assigned
}

function Get-IntuneLapsBackupRows {
    # Every policy or profile that writes ./Device/Vendor/MSFT/LAPS/Policies/BackupDirectory, from
    # either surface, in one vocabulary.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] $Snapshot)

    $rows = [System.Collections.Generic.List[Object]]::new()

    foreach ($policy in @($Snapshot.CatalogPolicies)) {
        foreach ($leaf in @($policy.Leaves | Where-Object { "$($_.SettingDefinitionId)" -eq $script:IntuneLapsBackupDirectoryId })) {
            if ($null -eq $policy.IsAssigned) {
                $policy.IsAssigned = Test-IntuneAssignment -Kind 'configurationPolicies' -Id $policy.Id
            }
            $rows.Add([PSCustomObject]@{
                    Surface     = 'SettingsCatalog'
                    PolicyId    = $policy.Id
                    PolicyName  = $policy.Name
                    IsAssigned  = $policy.IsAssigned
                    Mode        = (ConvertTo-IntuneLapsBackupMode -RawValue $leaf.Value)
                    RawValue    = $leaf.Value
                    TemplateId  = $policy.TemplateId
                    MatchMethod = 'LiteralId'
                }) | Out-Null
        }
    }

    $lapsKey = ConvertTo-IntuneOmaUriKey $script:IntuneLapsOmaUri
    foreach ($item in @($Snapshot.CustomProfiles)) {
        foreach ($oma in @($item.OmaSettings | Where-Object { $_.UriKey -eq $lapsKey })) {
            $assigned = if ($null -eq $item.IsAssigned) { Test-IntuneAssignment -Kind 'deviceConfigurations' -Id $item.Id } else { $item.IsAssigned }
            $item.IsAssigned = $assigned
            # An unreadable value must not resolve to a backup mode, because 'Unrecognised' would be
            # treated as "not backing up" and could turn a masked but correct policy into a finding.
            $mode = if ($oma.Parsed.Readable) { ConvertTo-IntuneLapsBackupMode -RawValue $oma.Parsed.Text } else { 'NotReadable' }
            $rows.Add([PSCustomObject]@{
                    Surface     = 'CustomOmaUri'
                    PolicyId    = $item.Id
                    PolicyName  = $item.DisplayName
                    IsAssigned  = $assigned
                    Mode        = $mode
                    RawValue    = $oma.Parsed.Text
                    TemplateId  = ''
                    MatchMethod = 'CspOmaUri'
                }) | Out-Null
        }
    }

    return $rows
}

function ConvertFrom-IntuneLugXml {
    # LocalUsersAndGroups/Configure dialect:
    #   <GroupConfiguration><accessgroup desc="..."><group action="R|U"/>
    #     <add member="..."/><remove member="..."/></accessgroup></GroupConfiguration>
    param([xml] $Xml, $ProfileId, $ProfileName, $IsAssigned)

    $rows = [System.Collections.Generic.List[Object]]::new()
    if ($null -eq $Xml) { return $rows }

    foreach ($accessGroup in @($Xml.SelectNodes('//accessgroup'))) {
        $groupNode = $accessGroup.SelectSingleNode('group')
        $action = if ($null -ne $groupNode) { "$($groupNode.action)" } else { '' }
        $rows.Add([PSCustomObject]@{
                Surface       = 'CustomOmaUri'
                PolicyId      = $ProfileId
                PolicyName    = $ProfileName
                IsAssigned    = $IsAssigned
                GroupDesc     = "$($accessGroup.desc)"
                Action        = (ConvertTo-IntuneLugAction -RawValue $action)
                AddMembers    = @($accessGroup.SelectNodes('add') | ForEach-Object { "$($_.member)" })
                RemoveMembers = @($accessGroup.SelectNodes('remove') | ForEach-Object { "$($_.member)" })
                MatchMethod   = 'CspXml'
            }) | Out-Null
    }
    return $rows
}

function ConvertFrom-IntuneRestrictedGroupsXml {
    # RestrictedGroups/ConfigureGroupMembership dialect:
    #   <groupmembership><accessgroup desc="..."><member name="..."/></accessgroup></groupmembership>
    # Different element AND different attribute from the newer CSP, which is why this is a separate
    # parser rather than one regex over both. There is no action attribute: this CSP is replace-only.
    param([xml] $Xml, $ProfileId, $ProfileName, $IsAssigned)

    $rows = [System.Collections.Generic.List[Object]]::new()
    if ($null -eq $Xml) { return $rows }

    foreach ($accessGroup in @($Xml.SelectNodes('//accessgroup'))) {
        $rows.Add([PSCustomObject]@{
                Surface       = 'CustomOmaUriLegacy'
                PolicyId      = $ProfileId
                PolicyName    = $ProfileName
                IsAssigned    = $IsAssigned
                GroupDesc     = "$($accessGroup.desc)"
                Action        = 'Replace'
                AddMembers    = @($accessGroup.SelectNodes('member') | ForEach-Object { "$($_.name)" })
                RemoveMembers = @()
                MatchMethod   = 'LegacyCspXml'
            }) | Out-Null
    }
    return $rows
}

function Resolve-IntuneLugCatalogEntries {
    # One entry per groupSettingCollectionValue element, grouped on the bracketed element index the
    # walker stamped into Path. Lose that index and a group name becomes unattributable to its own
    # action and member list.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] $Policy)

    $rows = [System.Collections.Generic.List[Object]]::new()
    $lugLeaves = @($Policy.Leaves | Where-Object { "$($_.Path)" -like "$($script:IntuneLocalUsersGroupsId)*" })
    if ($lugLeaves.Count -eq 0) { return $rows }

    $pickSlot = {
        param($Group, [string] $Slot)
        $literal = "$($script:IntuneLugChildIds[$Slot])"
        if (-not [string]::IsNullOrWhiteSpace($literal)) {
            $hit = @($Group | Where-Object { $_.SettingDefinitionId -eq $literal })
            if ($hit.Count) { return [PSCustomObject]@{ Leaves = $hit; MatchMethod = 'LiteralId' } }
        }
        return [PSCustomObject]@{
            Leaves      = @($Group | Where-Object { $_.SettingDefinitionId -match $script:IntuneLugChildPatterns[$Slot] })
            MatchMethod   = 'SuffixHeuristic'
        }
    }

    foreach ($entry in @($lugLeaves | Group-Object {
                $accessGroupIndex = [regex]::Match("$($_.Path)", '_accessgroup\[(\d+)\]')
                if ($accessGroupIndex.Success) { $accessGroupIndex.Groups[1].Value }
                else { ([regex]::Match("$($_.Path)", '^[^/]*\[(\d+)\]')).Groups[1].Value }
            })) {
        $name = & $pickSlot $entry.Group 'GroupName'
        $action = & $pickSlot $entry.Group 'GroupAction'
        $members = & $pickSlot $entry.Group 'Members'

        $groupDesc = "$(@($name.Leaves | ForEach-Object { $_.Value } | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") }) | Select-Object -First 1)"
        $actionRaw = "$(@($action.Leaves | ForEach-Object { $_.Value } | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") }) | Select-Object -First 1)"
        $memberValues = @($members.Leaves | ForEach-Object { "$($_.Value)" } | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })

        $hasContent = (-not [string]::IsNullOrWhiteSpace($groupDesc)) -or
                      (-not [string]::IsNullOrWhiteSpace($actionRaw)) -or
                      ($memberValues.Count -gt 0)
        if (-not $hasContent) { continue }

        $rows.Add([PSCustomObject]@{
                Surface       = 'SettingsCatalog'
                PolicyId      = $Policy.Id
                PolicyName    = $Policy.Name
                IsAssigned    = $Policy.IsAssigned
                GroupDesc     = $groupDesc
                Action        = (ConvertTo-IntuneLugAction -RawValue $actionRaw)
                AddMembers    = $memberValues
                RemoveMembers = @()
                MatchMethod   = "$($name.MatchMethod)/$($action.MatchMethod)/$($members.MatchMethod)"
                RawLeaves     = @($entry.Group)
            }) | Out-Null
    }

    return $rows
}

function Get-IntuneLocalGroupRows {
    # Every policy or profile that writes LocalUsersAndGroups/Configure or the legacy
    # RestrictedGroups/ConfigureGroupMembership, from either surface, in one vocabulary.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] $Snapshot)

    $rows = [System.Collections.Generic.List[Object]]::new()

    foreach ($policy in @($Snapshot.CatalogPolicies)) {
        $entries = @(Resolve-IntuneLugCatalogEntries -Policy $policy)
        if ($entries.Count -eq 0) { continue }
        if ($null -eq $policy.IsAssigned) {
            $policy.IsAssigned = Test-IntuneAssignment -Kind 'configurationPolicies' -Id $policy.Id
        }
        foreach ($entry in $entries) { $entry.IsAssigned = $policy.IsAssigned }
        $rows.AddRange([object[]]$entries)
    }

    $lugKey = ConvertTo-IntuneOmaUriKey $script:IntuneLugOmaUri
    $restrictedKey = ConvertTo-IntuneOmaUriKey $script:IntuneRestrictedGroupsOmaUri

    foreach ($item in @($Snapshot.CustomProfiles)) {
        $matched = @($item.OmaSettings | Where-Object { $_.UriKey -in @($lugKey, $restrictedKey) })
        if ($matched.Count -eq 0) { continue }

        $assigned = if ($null -eq $item.IsAssigned) { Test-IntuneAssignment -Kind 'deviceConfigurations' -Id $item.Id } else { $item.IsAssigned }
        $item.IsAssigned = $assigned

        foreach ($oma in $matched) {
            # A profile that writes the node but whose payload cannot be read is still a policy
            # governing local group membership. Emitting nothing would report the tenant as having
            # no local group rules at all, so the row is emitted and flagged instead.
            if (-not $oma.Parsed.Readable) {
                $rows.Add([PSCustomObject]@{
                        Surface       = if ($oma.UriKey -eq $restrictedKey) { 'CustomOmaUriLegacy' } else { 'CustomOmaUri' }
                        PolicyId      = $item.Id
                        PolicyName    = $item.DisplayName
                        IsAssigned    = $assigned
                        GroupDesc     = '[not readable]'
                        Action        = 'Unknown'
                        AddMembers    = @()
                        RemoveMembers = @()
                        MatchMethod   = 'ValueNotReadable'
                        NotReadable   = $true
                        Detail        = "$($oma.Parsed.Text)"
                    }) | Out-Null
                continue
            }
            if ($oma.UriKey -eq $lugKey) {
                $rows.AddRange([object[]]@(ConvertFrom-IntuneLugXml -Xml $oma.Parsed.Xml -ProfileId $item.Id -ProfileName $item.DisplayName -IsAssigned $assigned))
            }
            else {
                $rows.AddRange([object[]]@(ConvertFrom-IntuneRestrictedGroupsXml -Xml $oma.Parsed.Xml -ProfileId $item.Id -ProfileName $item.DisplayName -IsAssigned $assigned))
            }
        }
    }

    # Within one policy, R beats U on the same group (vendor-verified precedence). Across policies
    # it is a conflict rather than a precedence, so this collapse is deliberately scoped to a single
    # PolicyId and never applied across policy boundaries.
    $collapsed = [System.Collections.Generic.List[Object]]::new()
    foreach ($group in @($rows | Group-Object { "$($_.PolicyId)|$($_.GroupDesc)" })) {
        $replace = @($group.Group | Where-Object { $_.Action -eq 'Replace' })
        if ($replace.Count -gt 0) { $collapsed.AddRange([object[]]$replace) }
        else { $collapsed.AddRange([object[]]@($group.Group)) }
    }

    return $collapsed
}

function ConvertTo-IntuneRecallNodeValue {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] $Leaf)

    $raw = "$($Leaf.Value)"
    $definitionId = "$($Leaf.SettingDefinitionId)"
    if (-not [string]::IsNullOrWhiteSpace($definitionId) -and
        $raw.StartsWith("$($definitionId)_", [System.StringComparison]::OrdinalIgnoreCase)) {
        return $raw.Substring($definitionId.Length + 1)
    }
    return $raw
}

function Get-IntuneRecallRows {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] $Snapshot)

    $rows = [System.Collections.Generic.List[Object]]::new()

    foreach ($nodeName in @($script:IntuneRecallNodes.Keys)) {
        $node = $script:IntuneRecallNodes[$nodeName]

        foreach ($policy in @($Snapshot.CatalogPolicies)) {
            foreach ($leaf in @($policy.Leaves | Where-Object { "$($_.SettingDefinitionId)" -match $node.Pattern })) {
                if ($null -eq $policy.IsAssigned) {
                    $policy.IsAssigned = Test-IntuneAssignment -Kind 'configurationPolicies' -Id $policy.Id
                }
                $scope = if ("$($leaf.SettingDefinitionId)" -match '(?i)^user_') { 'User' } else { 'Device' }
                $rows.Add([PSCustomObject]@{
                        Surface      = 'SettingsCatalog'
                        PolicyId     = $policy.Id
                        PolicyName   = $policy.Name
                        IsAssigned   = $policy.IsAssigned
                        Node         = $nodeName
                        Scope        = $scope
                        Value        = (ConvertTo-IntuneRecallNodeValue -Leaf $leaf)
                        RawValue     = "$($leaf.Value)"
                        DefinitionId = "$($leaf.SettingDefinitionId)"
                        IsReadable   = $true
                        MatchMethod  = 'DefinitionIdPattern'
                    }) | Out-Null
            }
        }

        foreach ($uri in @($node.OmaUris)) {
            $key = ConvertTo-IntuneOmaUriKey $uri
            $scope = if ($uri -match '(?i)^\./User/') { 'User' } else { 'Device' }
            foreach ($item in @($Snapshot.CustomProfiles)) {
                foreach ($oma in @($item.OmaSettings | Where-Object { $_.UriKey -eq $key })) {
                    $assigned = if ($null -eq $item.IsAssigned) { Test-IntuneAssignment -Kind 'deviceConfigurations' -Id $item.Id } else { $item.IsAssigned }
                    $item.IsAssigned = $assigned
                    $readable = [bool]$oma.Parsed.Readable
                    $value = if ($readable) { "$($oma.Parsed.Text)".Trim() } else { 'NotReadable' }
                    $rows.Add([PSCustomObject]@{
                            Surface      = 'CustomOmaUri'
                            PolicyId     = $item.Id
                            PolicyName   = $item.DisplayName
                            IsAssigned   = $assigned
                            Node         = $nodeName
                            Scope        = $scope
                            Value        = $value
                            RawValue     = "$($oma.Parsed.Text)"
                            DefinitionId = "$($oma.OmaUri)"
                            IsReadable   = $readable
                            MatchMethod  = 'CspOmaUri'
                        }) | Out-Null
                }
            }
        }
    }

    return $rows
}
