<img src="https://github.com/soteria-security/365Inspect/assets/88730003/af894eb2-7ed8-4082-a51c-dd2da0663ed3" align=right></br></br></br></br>

# Purpose

Further the state of Microsoft 365 security by authoring a PowerShell script that automates the security assessment of Microsoft 365 environments.

# What 365Inspect Does

365*Inspect* runs 392 read-only inspectors against a Microsoft 365 tenant and produces a self-contained report of what it found.

* **Breadth.** Inspectors cover Microsoft Entra ID, Exchange Online, SharePoint Online and OneDrive, Microsoft Teams, Intune, Microsoft Purview and the Security and Compliance Center, Defender, Power Platform, and tenant-wide settings.
* **Framework mapping.** Inspectors that evidence a CIS Microsoft 365 Foundations Benchmark v7.0.0 recommendation carry that mapping, and the report rolls them up into a verdict per recommendation.
* **Assessment score.** A severity-weighted score out of 100, with a band, per-service sub-scores, and a published methodology. Inspectors that errored or were skipped are excluded from the score and disclosed rather than quietly counted as passes.
* **Output formats.** HTML, CSV, XML, and JSON, written together by default.
* **Cross-platform.** Windows, Linux, and macOS under PowerShell 7.4 or later.

![365Inspect report overview](Images/report/report-overview.png)

# Soteria Inspect

[Soteria Inspect](https://soteria.io/solutions/soteria-inspect/#) is born from the 365Inspect project and is Soteria's SaaS solution to aid in assessing the security of a Microsoft 365 tenant with over 200 points of inspection across the full suite of Microsoft 365 services.

Soteria Inspect for Microsoft 365 allows customers to track changes to each finding's affected objects over time as well as remediation efforts, and now includes multi-tenancy for MSP's and parent organizations to keep a finger on the pulse of their child tenants.

Soteria Inspect for Microsoft 365 is available directly through [Soteria](https://soteria.io/solutions/soteria-inspect/#get-started) or through the [Azure Marketplace](https://azuremarketplace.microsoft.com/en-US/marketplace/apps/soteriallc1661865420827.soteria-inspect-365?ocid=GTMRewards_WhatsNewBlog_soteria-inspect-365_11172023)

See all of our [Soteria Inspect for Microsoft 365 offers](https://azuremarketplace.microsoft.com/en-us/marketplace/apps?search=Soteria&page=1)

<details>
<summary>See the feature comparison</summary>

All three run the same inspector library across the same Microsoft 365 services. They differ in how each result is evaluated, what it is mapped to, and how the assessment is delivered.

| Capability | 365Inspect (Community) | Soteria Assessments | [Soteria Inspect for Microsoft 365](https://soteria.io/inspect365) |
| --- | --- | --- | --- |
| **Delivery** | PowerShell script you run yourself | Point-in-time assessment performed by Soteria | Hosted SaaS with a client portal |
| **Severity** | One static rating per inspector | Rated for the specific result found | Rated for the specific result found |
| **Finding content** | One title, description, and remediation per inspector | Written for the specific result found | Written for the specific result found |
| **Framework mapping** | CIS Microsoft 365 Foundations Benchmark v7.0.0 | CIS Microsoft 365 Foundations plus 12 additional control frameworks | CIS Microsoft 365 Foundations plus 12 additional control frameworks |
| **Attack path analysis** | Not included | Included | Not included |
| **Comparison with a previous assessment** | Not included | Included | Changes to each finding's affected objects tracked over time |
| **Remediation tracking** | Not included | Not included | Included |
| **Scheduled scans** | Not included | Not included | Included |
| **Multi-tenant management for MSPs and parent organizations** | Not included | Not included | Included |
| **Threat modeling** | Not included | Optional add-on | Not included |
| **Remediation services** | Not included | Optional add-on | Not included |
| **Availability** | Free and open source under the MIT License | Engaged through Soteria | Through Soteria or the Azure Marketplace |

</details>

# Quick Start

**Requirements.** PowerShell 7.4 or later on Windows, Linux, or macOS. Windows PowerShell 5.1 is not supported. An account or application with the privileges listed under [Necessary Privileges](#necessary-privileges).

Install the required modules:

    Install-Module -Name ExchangeOnlineManagement -AllowClobber -Force
    Install-Module -Name Microsoft.Graph -AllowClobber -Force
    Install-Module -Name Microsoft.Graph.Beta -AllowClobber -Force
    Install-Module -Name PnP.PowerShell -AllowClobber -Force -RequiredVersion 3.3.0
    Install-Module -Name MicrosoftTeams -AllowClobber -Force
    Install-Module -Name ImportExcel -AllowClobber -Force

PnP.PowerShell is pinned on purpose. Releases 3.4.0 and later crash the PowerShell process during the SharePoint connection, so 365*Inspect* caps it at 3.3.0. See [Version caps](docs/USER-GUIDE.md#version-caps).

On Linux and macOS, add DnsClient-PS, because `Resolve-DnsName` is unavailable there:

    Install-Module -Name DnsClient-PS -AllowClobber -Force

Clone or download the repository, then run from the repository root:

    .\365Inspect.ps1 -OutPath ..\365_report -UserPrincipalName myuser@mytenant.onmicrosoft.com -Domain mytenant.onmicrosoft.com -Auth MFA

365*Inspect* validates module versions on startup and offers to install anything missing. Government and other National Cloud Deployments need no environment switch: the correct endpoints are detected from the tenant domain.

**Run it from the repository root.** Inspectors are discovered relative to the current working directory.

# Documentation

| Guide | Covers |
| --- | --- |
| [User Guide](docs/USER-GUIDE.md) | Requirements, every parameter, running an assessment, output artifacts, and troubleshooting |
| [Authentication](docs/AUTHENTICATION.md) | The three authentication modes, certificates, sovereign clouds, app registration, and the full permission list |
| [Report Guide](docs/REPORT-GUIDE.md) | A tour of the HTML report, the assessment score, framework mapping, and license gating |
| [Inspector Authoring](docs/INSPECTOR-AUTHORING.md) | The inspector contract, the metadata schema, helper libraries, and conventions |

# Necessary Privileges

365*Inspect* cannot run properly unless the account you authenticate with has appropriate privileges. At minimum it requires:

* **Global Administrator** or **Global Reader**
* **Exchange Administrator**
* **SharePoint Administrator**
* **Teams Reader**

These are permissive roles. Because of the way Microsoft Graph delegates consent, lesser privileges are not sufficient for the full inspector suite. Application and Cloud Application Administrator roles are restricted from granting permissions for the Microsoft Graph PowerShell modules. See [Microsoft Docs: Application Administrator](https://docs.microsoft.com/en-us/azure/active-directory/roles/permissions-reference#application-administrator).

Global Reader is supported for application authentication at the cost of a small number of inspectors. Full details, including the complete API permission list and the `Create-365InspectApp.ps1` walkthrough, are in [docs/AUTHENTICATION.md](docs/AUTHENTICATION.md).

As you will run 365*Inspect* with administrative privileges, place it in a logical location and make sure the folder contents are readable and writable only by the administrative user. 365*Inspect* does not need to be run in an administrative PowerShell window.

# Change Log

**Current release**

* **New report.** Rebuilt as a single self-contained HTML file with a navigation sidebar, severity summary cards, a finding distribution chart, collapsible finding cards, live filtering and search, dark mode, and PDF export.
* **Assessment score.** A severity-weighted score out of 100 with bands, per-service sub-scores, a published methodology, and honest exclusion of inspectors that did not evaluate. Written separately to `Score_<timestamp>.json`.
* **Framework mapping.** A dedicated report tab rolling inspector mappings into a verdict per CIS Microsoft 365 Foundations Benchmark v7.0.0 recommendation.
* **License gating.** Findings that depend on a license the tenant does not hold are marked, rendered as informational, and scored at zero rather than reported as failures.
* **Cross-platform support.** Windows, Linux, and macOS under PowerShell 7.4 or later.
* **Automatic cloud detection.** The `-Environment` parameter has been removed. Commercial, GCC, GCC High, DoD, and China endpoints are resolved from the tenant domain.
* **Certificate file authentication.** `-CertificatePath` accepts a PKCS#12 (.pfx) file on every platform, including Windows.
* **JSON output.** `-ReportType JSON`, plus `All` as the new default.

<details>
<summary>Older Changes</summary>

* Support for reduced role requirements for application authentication. Service principals may be assigned Global Reader at the cost of some inspectors executing.
* Reduced application permission scope. `DelegatedPermissionGrant.ReadWrite.All` replaced with `DelegatedPermissionGrant.Read.All`.
* Support for [National Cloud Deployments](https://learn.microsoft.com/en-us/graph/deployments).
* Support for application authentication.

</details>

# Coming Soon!

* [You tell us!](https://github.com/soteria-security/365Inspect/issues/new?assignees=&labels=&projects=&template=feature_request.md&title=)

# Contributing

We encourage community involvement and contributions. Please read the [Contributing Guidelines](.github/ISSUE_TEMPLATE/CONTRIBUTING.md), and see [docs/INSPECTOR-AUTHORING.md](docs/INSPECTOR-AUTHORING.md) for the inspector contract.

# About Security

365*Inspect* is a script harness that runs other inspector script modules stored in the `.\Inspectors` folder. As with any other script you may run with elevated privileges, you should observe certain security hygiene practices:

* No untrusted user should have write access to the 365*Inspect* folder or files, as that user could then overwrite scripts or templates therein and induce you to run malicious code.
* No script module should be placed in `.\Inspectors` unless you trust the source of that script module.

# About Soteria

Soteria offers a wide range of security and advisory solutions including Incident Response, Managed Detection and Response, Security Assessments, Penetration Testing, and more. Contact us for all your needs!
