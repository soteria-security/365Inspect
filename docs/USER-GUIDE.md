# 365Inspect User Guide

Install through to reading results. For authentication specifics see [AUTHENTICATION.md](AUTHENTICATION.md), and for the report itself see [REPORT-GUIDE.md](REPORT-GUIDE.md).

## Requirements

**PowerShell 7.4 or later**, on Windows, Linux, or macOS. Windows PowerShell 5.1 is not supported: ExchangeOnlineManagement 3.9.0 and PnP.PowerShell both require PowerShell 7.4 or later on every platform.

365*Inspect* does not enforce the PowerShell version itself. The requirement comes from its module dependencies and from its use of `Connect-MgGraph -ContextScope Process`, so an older host will fail at connection time rather than at startup.

### Modules

The script validates these on startup and offers to install anything missing or outside the supported range. Pass `-SkipModuleCheck` to bypass the check. Version caps still apply, because 365*Inspect* imports MicrosoftTeams and PnP.PowerShell at the selected version when it connects.

| Module | Minimum version | Maximum version | Platforms |
| --- | --- | --- | --- |
| ExchangeOnlineManagement | 3.9.0 | None | All |
| Microsoft.Graph | 2.1.0 | None | All |
| Microsoft.Graph.Beta | 2.1.0 | None | All |
| PnP.PowerShell | 1.10.0 | **3.3.0** | All |
| MicrosoftTeams | 8.0.0 | None | All |
| ImportExcel | 7.8.4 | None | All |
| PowerShellGet | 2.2.5 | None | Windows only |
| DnsClient-PS | 1.1.1 | None | Linux and macOS only |

`Resolve-DnsName` does not exist outside Windows, so the DNS inspectors use DnsClient-PS there instead.

PowerShellGet is detected with `Get-Module -ListAvailable`, because PowerShell 7 ships it built in. A missing or older copy produces a warning, not a failed check.

### Version caps

A module entry may carry a maximum version as well as a minimum. Where one exists, the dependency check selects the highest installed version inside that window rather than the newest version present, and imports it with `-RequiredVersion` when connecting. A cap is added only when the newest release is known to break a run, and it is lifted once the upstream fix ships in a stable release.

**PnP.PowerShell is capped at 3.3.0.** Releases 3.4.0 and 3.4.1 crash the host process with a stack overflow as soon as `Connect-PnPOnline` runs. The dependency resolver introduced in 3.4.0 rebinds an already loaded `Microsoft.Identity.Client` by simple name without comparing versions, then recurses until the stack is exhausted. 365*Inspect* imports MicrosoftTeams before any other module, and Teams loads its copy of that assembly at import, so the crash is deterministic rather than intermittent. The symptom is a very long repeated stack trace through `PnPPowerShellModuleInitializer.ResolveDependency` and an exit code of `0xC00000FD`. It is tracked upstream as [pnp/powershell issue 5480](https://github.com/pnp/powershell/issues/5480), fixed in 3.5.0; the cap remains until 3.5.0 passes interactive sign-in testing.

Two interactions are worth knowing:

* **The update check is skipped for capped modules.** `Update-Check` calls `Remove-DupeModules`, which uninstalls every version except the one the gallery reports as latest. For a capped module that would delete the only usable build, so the dependency check does not run the update check against it.
* **`-SkipModuleCheck` keeps the cap only while a version inside the window is installed.** With none installed, the newest version loads.

### Platform differences

One capability remains Windows-only. 365*Inspect* detects it and adapts rather than failing.

* **Certificate thumbprint authentication.** `-thumbprint` resolves the certificate from the Windows certificate store, which has no equivalent on Linux or macOS. Use `-CertificatePath` to supply a PKCS#12 (.pfx) file instead. That option works on every platform, Windows included. On Linux and macOS, `-CertificatePath` is required for application authentication.

`Create-365InspectApp.ps1` is Windows-only, because it calls `New-SelfSignedCertificate` and writes to `Cert:\CurrentUser\My`. Run it once on Windows, export the certificate as a .pfx, and pass that file to `-CertificatePath` from any platform.

## Parameters

Run the script from the repository root. Inspectors are discovered relative to the current working directory, not to the script location.

| Parameter | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `-OutPath` | string | Yes | | Folder for the report. Created if absent. |
| `-UserPrincipalName` | string | Yes | | The assessor's UPN. Reduces repeated credential prompts and is recorded in the report. |
| `-Auth` | string | Yes | | `ALREADY_AUTHED`, `MFA`, or `APP`. **Case sensitive.** |
| `-Domain` | string | No | prompted | Tenant domain. Drives sovereign cloud detection. |
| `-reportType` | string | No | `All` | `All`, `HTML`, `CSV`, `XML`, or `JSON`. Case insensitive. |
| `-appID` | string | No | prompted | Application (client) ID. Used with `-Auth APP`. |
| `-thumbprint` | string | No | prompted | Certificate thumbprint from the Windows certificate store. Windows only. |
| `-CertificatePath` | string | No | prompted | Path to a .pfx file. Takes precedence over `-thumbprint`. |
| `-CertificatePassword` | securestring | No | prompted | Password for the .pfx file. |
| `-PnpPowerShellApplicationId` | string | No | prompted | Your own PnP PowerShell application ID. Required for SharePoint under `-Auth MFA`. |
| `-SelectedInspectors` | string[] | No | all | Run only these inspectors. Comma separated. |
| `-ExcludedInspectors` | string[] | No | none | Skip these inspectors. Comma separated. |
| `-SkipModuleCheck` | switch | No | off | Skip dependency validation and connect immediately. Also bypasses the [version caps](#version-caps). |
| `-SkipUpdateCheck` | switch | No | off | Skip the PSGallery update check. **See the warning below.** |
| `-NoSecurityCompliance` | switch | No | off | Do not connect to the Security and Compliance Center (IPPS). Connected by default. Without a Security and Compliance session, the 14 inspectors that depend on it are excluded from the run and the score. |

Two notes that cost people time:

* **`-Auth` values are case sensitive.** `-Auth mfa` fails parameter validation. Use `MFA`, `APP`, or `ALREADY_AUTHED`.
* **`-SkipUpdateCheck` is worth understanding before you omit it.** Without it, the update check calls `Remove-DupeModules`, which uninstalls every non-latest version of the dependency modules from the machine using `Uninstall-PSResource`. If you deliberately keep pinned module versions side by side, pass `-SkipUpdateCheck`.

The `-Environment` parameter has been removed. Sovereign cloud endpoints are resolved from `-Domain`. See [AUTHENTICATION.md](AUTHENTICATION.md).

## Running an assessment

Interactive, with MFA:

    .\365Inspect.ps1 -OutPath ..\365_report -UserPrincipalName myuser@mytenant.onmicrosoft.com -Domain mytenant.onmicrosoft.com -Auth MFA

Application authentication with a certificate thumbprint, on Windows:

    .\365Inspect.ps1 -OutPath ..\365_report -UserPrincipalName myuser@mytenant.onmicrosoft.com -Domain mytenant.onmicrosoft.com -Auth APP -appID <Application/Client ID> -thumbprint <Certificate Thumbprint>

Application authentication with a certificate file, on any platform:

    ./365Inspect.ps1 -OutPath ../365_report -UserPrincipalName myuser@mytenant.onmicrosoft.com -Domain mytenant.onmicrosoft.com -Auth APP -appID <Application/Client ID> -CertificatePath ./365inspect.pfx

A subset of inspectors:

    .\365Inspect.ps1 -OutPath ..\365_report -UserPrincipalName myuser@mytenant.onmicrosoft.com -Auth MFA -SelectedInspectors Inspect-NamedLocationHygiene, Inspect-RegisteredApps

    .\365Inspect.ps1 -OutPath ..\365_report -UserPrincipalName myuser@mytenant.onmicrosoft.com -Auth MFA -ExcludedInspectors Inspect-RegisteredApps

`-ExcludedInspectors` is applied before `-SelectedInspectors`, so exclusion wins when an inspector appears in both.

Under `-Auth MFA` you may see several sequential login prompts. Exchange, SharePoint, Teams, and the other services each maintain their own administration module and session. This is expected.

365*Inspect* prints status as each inspector runs. Run time scales with tenant size, because some inspectors enumerate every user or mailbox. A 50-user tenant finishes quickly; a 10,000-user tenant takes considerably longer.

**The run ends with an interactive prompt** asking whether to disconnect your sessions. Answering keeps the services connected for a subsequent `-Auth ALREADY_AUTHED` run. This prompt blocks unattended execution, so account for it in any scheduled or CI usage.

## Output

Everything is written under `-OutPath`.

| Artifact | Name | Written when |
| --- | --- | --- |
| HTML report | `Report_<yyyy-MM-dd_hh-mm-ss>.html` | `HTML` or `All` |
| CSV report | `Report_<yyyy-MM-dd_hh-mm-ss>.csv` | `CSV` or `All` |
| XML report | `Report_<yyyy-MM-dd_hh-mm-ss>.xml` | `XML` or `All` |
| JSON report | `Report_<yyyy-MM-dd_hh-mm-ss>.json` | `JSON` or `All` |
| Per-inspector findings | `Findings_JSON/<InspectorName>.json` | Always |
| Aggregated findings | `Findings_JSON/Findings.json` | Always |
| Assessment score | `Score_<yyyy-MM-dd_hh-mm-ss>.json` | Always |
| Affected-object overflow | `<FindingName>.txt` | CSV report only, when a finding has more than 50 affected objects |
| Error log | `log/ErrorLog.log` | On first error |
| Archive | `<org_name>_Report.zip` | Always |

Notes on the artifacts:

* **`Findings_JSON` is cleared at the start of every run.** Copy anything you want to keep before re-running into the same folder.
* **The archive is rebuilt on every run.** It is written inside `-OutPath` and excludes itself, so re-running into the same folder replaces the previous archive rather than failing.
* **Timestamps are 24-hour**, so repeated runs on the same day sort correctly and do not collide.
* **The error log is a fixed filename**, appended to, not timestamped per run.

### Format differences

The four report formats are not equivalent, and the difference matters when you compare them.

* **The HTML report** sorts by assessed severity (runtime `RiskRating`, falling back to the static `Impact`) and honors license gating, rendering a gated finding as informational.
* **CSV, XML, and JSON** sort by static `Impact` and ignore license gating entirely. A gated finding still shows its original severity in those formats.
* **CSV carries seven extra columns** for remediation tracking that the other formats do not: Applicable Frameworks, Accepted Risk, Remediation Status, Required Resources, Start Date, Completion Date, and Notes.
* **CSV is comma delimited**, written with `Export-Csv -NoTypeInformation`. It opens correctly in Excel. Earlier versions used a caret delimiter; that is no longer the case.
* **Only the CSV report spills large affected-object lists to text files.** Past 50 objects the cell is replaced with a pointer to `<FindingName>.txt`. The HTML report instead shows the first 15 inline and puts the rest behind a flyout panel, and includes all of them when printed.

## Troubleshooting

* **The process dies with `Stack overflow` and exit code `0xC00000FD` just after `Connecting to SharePoint Service`.** PnP.PowerShell 3.4.0 or 3.4.1 is loaded. It is capped at 3.3.0 for this reason, and it loads anyway when no version inside the cap is installed, or when it was imported before launch. Install a version inside the cap with `Install-Module PnP.PowerShell -RequiredVersion 3.3.0 -Scope CurrentUser`, then run from a new PowerShell session. See [Version caps](#version-caps).
* **The run stops with "MicrosoftTeams bundles Microsoft.Identity.Client ... older than ...".** On PowerShell 7, Teams and Exchange Online share one copy of that assembly and Teams loads first. Update MicrosoftTeams.
* **Dependency check fails and the script exits.** Install the named modules at or above the minimum version, or re-run and accept the installation prompt. `-SkipModuleCheck` bypasses validation but does not fix a genuinely missing module.
* **You are prompted for a PnP PowerShell Application ID.** Since September 2024, PnP.PowerShell requires tenants to register their own application. Create one with `Register-PnPEntraIDAppForInteractiveLogin -ApplicationName "<name>" -Tenant <tenant>.onmicrosoft.com -Interactive`, then pass the resulting ID as `-PnpPowerShellApplicationId`. See the [PnP registration guide](https://pnp.github.io/powershell/articles/registerapplication.html).
* **Thumbprint authentication throws on Linux or macOS.** There is no certificate store to resolve against. Use `-CertificatePath` with a .pfx file.
* **SharePoint and OneDrive site administrator inspectors do not run under `-Auth MFA`.** Four inspectors require application authentication and are excluded automatically. See [AUTHENTICATION.md](AUTHENTICATION.md).
* **Findings are missing for a licensed feature.** Check whether the finding was license gated. The run prints `License gated (requires <requirement>): <FindingName>` for each one, and gating fails open, so an unrecognized requirement string never gates.
* **Inspectors are not found.** Run the script from the repository root.
