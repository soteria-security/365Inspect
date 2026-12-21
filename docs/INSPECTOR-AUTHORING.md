# Inspector Authoring

How to write an inspector for 365*Inspect*.

Scaffolding lives in [`Templates/`](../Templates). Copy both files, rename them to match, and fill them in.

This describes the inspector contract in this repository. An inspector populates `AffectedObjects` and returns `$finding`.

## The split contract

Every inspector is **two files that share a base name**:

* `Inspectors/<Name>.ps1` carries the logic.
* `Inspectors/<Name>.json` carries the finding metadata.

The names must match exactly. Discovery is by `.ps1` base name, and the paired JSON is looked up from it. An inspector whose JSON is missing is **skipped with a warning**, not treated as an error.

At run time the harness reads the JSON into a variable named `$finding`, converts `AffectedObjects` into a live `List[Object]` so it can be appended to, and then executes the `.ps1` **in its own scope**. The inspector therefore receives `$finding` without declaring it.

Two consequences worth internalising:

* **An inspector cannot run standalone.** Outside the harness, `$finding` does not exist.
* **You mutate the object you were given and return it.** You do not construct a finding.

## A complete inspector

`Inspectors/Inspect-UsersCanStartTrials.ps1`:

```powershell
$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$path = @($global:deliverables_path)

Function Inspect-UsersCanStartTrials {
    Try {
        $trials = (Invoke-GraphRequest -Method GET -Uri "/beta/admin/appsAndServices").Settings

        If ($trials.isAppAndServicesTrialEnabled) {
            $finding.AffectedObjects = $trials.isAppAndServicesTrialEnabled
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

Return Inspect-UsersCanStartTrials
```

By convention the internal function name matches the filename, and the file ends by returning the result of invoking it.

## Return contract

There are four legal returns:

* **`Return $finding`** when there is something to report at the inspector's static `RiskRating`.
* **`Return $null`**, or return nothing, when the check passed.
* **`Return $null`** also when the result is one this edition does not score: an inventory for review or an informational state. A returned finding always carries the static `RiskRating`, so returning one for these results would deduct points for a condition that is not a failure.
* **`Add-LicenseGateEvidence`, then `Return $finding`**, when the tenant is not licensed for the capability or it is unavailable in the national cloud. The harness renders the finding Informational and deducts nothing. See [License gating](#license-gating).

Guard the return on having affected objects. A finding whose `AffectedObjects` is null is dropped from every report format, so returning one produces a silent no-op:

```powershell
If (@($finding.AffectedObjects).Count -gt 0) { Return $finding }
```

The harness records one of four results per inspector, and these feed the assessment score:

| Result | Meaning | Effect on score |
| --- | --- | --- |
| `Finding` | Returned a finding | Counted; deducts, unless the finding is license gated |
| `Clean` | Returned nothing | Counted as a pass |
| `Error` | Threw | **Excluded** and disclosed |
| `Skipped` | Metadata JSON missing | **Excluded** and disclosed |

## Affected objects

The renderer recognises three shapes.

**A bare value.** Rendered as a single value row.

```powershell
$finding.AffectedObjects = $trials.isAppAndServicesTrialEnabled
```

**A named object with properties.** The most common shape. Each property becomes a label and value pair.

```powershell
$finding.AffectedObjects.Add([PSCustomObject]@{
        Name = $policy.displayName
        Prop = [PSCustomObject]@{
            'State'          = $policy.state
            'Included Users' = ($policy.conditions.users.includeUsers -join ', ')
        }
    })
```

**A named group.** When `Prop` is an array, each element becomes its own labelled sub-block.

Anything else is rendered under the label `(unstructured)`, which is a sign the shape needs fixing.

A `State` key appears in many existing inspectors. **Nothing in the harness or the renderer reads it.** New inspectors may omit it.

`LicenseGate` is a reserved property. Only `Add-LicenseGateEvidence` writes it, and the harness gates a finding when every affected object carries it. Never set it directly.

## Error handling

Both of the following are sanctioned, and the choice is not cosmetic.

* **`Throw` after logging** marks the inspector `Error`, which **excludes it from the score** and names it in the report's disclosure line.
* **`Return $null` after logging** marks the inspector `Clean`, which **counts it as a pass**.

Swallowing a genuine failure with `Return $null` inflates the score by crediting a check that never evaluated anything. Use `Return $null` only when the catch represents a genuinely benign condition. Otherwise rethrow.

Every inspector opens with `$ErrorActionPreference = "Stop"` and `$WarningPreference = "Continue"`, and dot-sources `Write-ErrorLog.ps1`. Pass all eight parameters to `Write-ErrorLog`; the error log is far less useful without them.

## The metadata JSON

All 392 inspectors carry the same 22 top-level fields. Populate every one.

| Field | Type | Notes |
| --- | --- | --- |
| `metadata` | object | `InspectorVersion`, `InspectorID`, `Author`, `Organization`, `CreationDate`, `LastModifiedDate`. `InspectorID` is a five-digit zero-padded string and must be unique. |
| `FindingName` | string | **Load-bearing.** The aggregator rejects any emitted finding without it. |
| `Description` | string | What the condition is and why it matters. |
| `Remediation` | string | How to fix it, in prose. |
| `UserImpact` | string | HTML. One `<span class='ui-impact'>` block per audience, each carrying a `ui-pill` severity pill. Copy the shape from an existing inspector. |
| `DefaultValue` | string | The Microsoft default. |
| `ExpectedValue` | string | The desired state. |
| `ReturnedValue` | string | **Reserved.** Empty in all inspectors; nothing reads it. |
| `PowerShellRemediation` | string or array | Example commands, or `"Not Applicable"`. Arrays are joined with newlines. |
| `PowerShellModule` | string | The module those commands need, or `"Not Applicable"`. |
| `AdminCenter` | string | Friendly portal name. |
| `AdminUri` | array | Objects with **lowercase** `name` and `url`. |
| `LicenseRequirement` | string | See license gating below. `"Not Applicable"` when none. |
| `Impact` | enum | Static potential severity: how bad this class of finding is in general. Sets the inspector's possible points. |
| `RiskRating` | enum | Static assessed severity: the rating of the result the inspector reports, and the rating the score deducts by. Equal to `Impact` unless the reported result is rated differently, for example an inventory for review rated `Review Required`. |
| `AffectedObjects` | array | Ships as `[]`; populated at run time. |
| `ObjectType` | string | What the affected objects are, for example `Policy`, `Tenant Setting`, `User`, `Mailbox`. |
| `References` | array | Objects with **capitalized** `Url` and `Text`. |
| `Frameworks` | array | See below. |
| `Service` | enum | Comma joined when multiple. |
| `ServiceGroup` | enum | `Graph`, `Exchange`, `SharePoint`, or `Teams`. |
| `RemediationEffort` | enum | `LOW`, `MEDIUM`, or `HIGH`, uppercase. |

Note the casing inconsistency between `AdminUri` (lowercase keys) and `References` (capitalized keys). It is real; match it.

### Severity

One six-value enum, shared by `Impact` and `RiskRating`.

| Value | Report badge | Score weight |
| --- | --- | --- |
| `Critical` | CRITICAL | 10.0 |
| `High` | HIGH | 7.5 |
| `Medium` | MEDIUM | 5.0 |
| `Low` | LOW | 2.5 |
| `Review Required` | REVIEW_REQUIRED | 0.0 |
| `Informational` | INFO | 0.0 |

Anything unrecognised renders as INFO.

### Service

Valid tokens: `EntraID`, `Exchange`, `SharePoint`, `Teams`, `Intune`, `Tenant`, `SecurityandCompliance`, `Defender`, `Copilot`. Comma join for multi-service inspectors, for example `"Exchange,SecurityandCompliance"`.

Use only these tokens. The older `AzureAD` value is retired. Free text such as `Microsoft Teams` or `Exchange Online` produces bogus service chips in the report and misattributes the per-service score, which keys on the first token.

### Frameworks

```json
"Frameworks": [
  {
    "Name": "CIS 365 Foundations",
    "Version": "v7.0.0",
    "Controls": [
      {
        "CategoryLabel": "Section",
        "ControlLabel": "Recommendation",
        "Category": "Email & collaboration",
        "Control": "2.1.6",
        "ControlName": "(L1) Ensure Exchange Online Spam Policies are set to notify administrators",
        "ControlDescription": "In Microsoft 365 organizations with mailboxes in Exchange Online ..."
      }
    ]
  }
]
```

The only framework this edition maps is the CIS Microsoft 365 Foundations Benchmark v7.0.0. Use `"Name": "CIS 365 Foundations"` and `"Version": "v7.0.0"` exactly, and leave the array empty (`[]`) when no recommendation applies. Do not add any other framework.

`Control` is the recommendation number shown in the mapping table, and `ControlName` is its title. These feed the Framework Mapping tab, where your inspector becomes a piece of evidence for every control it lists, so map only controls the check genuinely evidences. Over-mapping turns a passing check into false assurance for a control it never examined.

## License gating

An inspector that reads a licensed surface must not report a licensing gap as a failure, and must not error on one. It returns the finding with an evidence line stating that the tenant is not licensed, and the harness renders it Informational with zero deduction. Two halves, and both are needed.

**Proactive: check before calling.** Only the 28 canonical requirement strings in `Resolve-LicenseGate.ps1` work. Gating **fails open**, so a typo silently disables it rather than wrongly suppressing a finding.

```powershell
If (-not (Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached))) {
    Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
    Return $finding
}
```

**Reactive: catch the API saying no.** A SKU check alone is not sufficient. A plan can be present while the tenant was never onboarded, and some capabilities are gated on something `subscribedSkus` does not express. This must be the **first** thing in the catch, before the error-log block:

```powershell
Catch {
    If (Test-LicenseBlockedError -ErrorRecord $_) {
        Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
        Return $finding
    }
    Write-Warning "Error message: $($_.Exception.Message)"
    # ... error log block ...
    Throw
}
```

`Test-LicenseBlockedError` matches only HTTP 402, and 400 or 403 whose message hits a narrow licensing pattern. A plain authorization 403 deliberately does not match, because that is a defect in the application registration and must surface as an error rather than being recorded as a licensing gap.

`Add-LicenseGateEvidence` keeps any rows already collected, adds a `Not licensed` line naming the required licence when none exists, and marks every row. Pass `-Reason Cloud` when the capability is not published in the tenant's national cloud; the line then reads `Not available in this cloud`.

The JSON `LicenseRequirement` drives a second, catalog-based gate that marks **every** finding the inspector returns. Set it only when the whole inspector depends on that licence. Otherwise leave it `Not Applicable` and rely on the helper.

`Inspectors/Inspect-NamedLocationHygiene.ps1` is the reference implementation of both halves.

## Helper libraries

Dot-source from the repository root so the inspector still works under `-SelectedInspectors`:

```powershell
. (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Dns-Helpers.ps1')
```

| File | Entry points | Use for |
| --- | --- | --- |
| `Write-ErrorLog.ps1` | `Write-ErrorLog` | Error logging. Eight parameters, all of which should be passed. |
| `Resolve-LicenseGate.ps1` | `Add-LicenseGateEvidence`, `Get-TenantLicenseCatalogCached`, `Test-LicenseRequirement`, `Get-LicenseGateDetail`, `Get-TenantSubscribedSkusCached`, `Resolve-LicenseRequirementName` | Proactive license checks. The cached readers memoise the tenant catalog once per run. |
| `Resolve-LicenseName.ps1` | `Get-ProductDisplayName`, `Get-ServicePlanDisplayName`, `Get-LicenseReferenceDate` | Microsoft's published names for SKU and service plan identifiers, read from the reference CSV in `Reference/`. |
| `Exchange-Helpers.ps1` | `Get-ExchangeMailboxInventory`, `Get-ExchangeInboxRuleSet`, `Test-SystemInboxRule`, `Test-ForwardingInboxRule` | Exchange mailbox inventory and inbox rules, read once per run and shared across inspectors. |
| `Resolve-LicenseError.ps1` | `Test-LicenseBlockedError`, `Get-ApiErrorStatus` | Reactive license checks. |
| `Dns-Helpers.ps1` | `Resolve-DnsRecordValue -Name -Type <TXT\|CNAME\|MX> [-Server]` | Cross-platform DNS. Throws `Non-existent domain` on NXDOMAIN so callers can distinguish absent from unresolvable. |
| `Intune-Helpers.ps1` | `Get-IntuneWindowsSurfaceSnapshot` and 23 others | Intune. Reads both the settings catalog and custom OMA-URI, because a CSP node can be written from either and reading one silently passes every tenant that used the other. Memoised per run. |
| `CloudPKI-Helpers.ps1` | `Get-CloudPkiAuthorities`, `Get-CloudPkiCbaConfiguration` and 12 others | Cloud PKI and certificate-based authentication. |

## Conventions

* **Never hardcode `graph.microsoft.com`.** Build URIs from the detected endpoint so sovereign tenants work: `"https://$($global:graphURI)/beta/..."`.
* **Paginate.** Loop on `@odata.nextLink`, accumulating into a `List[Object]`. `Invoke-IntunePagedGraph` and `Invoke-CloudPkiGraphGet` do this for their domains; elsewhere it is manual.
* **Globals available to you:** `$finding`, `$global:graphURI`, `$global:SoteriaRunId`, `$global:ServicePrincipalName`, `$global:TenantId`, `$global:TenantType`, `$global:tenantDomain`, `$global:AppId`, `$global:deliverables_path` (where to write any supporting file), `$out_path`, `$UserPrincipalName`, `$Domain`, and `$Auth`.
* **`Invoke-GraphRequest`** is the Microsoft.Graph module's alias for `Invoke-MgGraphRequest`, not a local function.
* **Serialization depth is 50.** Deeper objects log a warning and lose data.
* **Inspectors needing application authentication** must be added to the harness exclusion list so they do not run and fail under `-Auth MFA`.
* **Park an inspector** by moving both files to `Ignore/`, which is gitignored. That removes it from the inventory without deleting it.
* **Run `Validate-ReportListRendering.ps1`** if your `Description` or `Remediation` uses lists. Two CSS rules in the template compete over list rendering, and the validator asserts the override is intact.

Once both files are in `Inspectors/`, the inspector is part of the inventory and runs on the next execution.
