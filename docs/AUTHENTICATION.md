# Authentication

How 365*Inspect* connects, what it needs, and how to prepare an application registration.

## Modes

`-Auth` accepts exactly three values, and they are **case sensitive**.

### `MFA`

Interactive delegated authentication. 365*Inspect* connects to each service in turn, so expect several browser prompts: Microsoft Graph, the Security and Compliance Center, Exchange Online, SharePoint through PnP, and Microsoft Teams.

Graph is requested with these 26 delegated scopes:

`AuditLog.Read.All`, `Reports.Read.All`, `Policy.Read.All`, `Directory.Read.All`, `IdentityProvider.Read.All`, `Organization.Read.All`, `SecurityEvents.Read.All`, `ThreatIndicators.Read.All`, `SecurityActions.Read.All`, `User.Read.All`, `UserAuthenticationMethod.Read.All`, `Mail.Read`, `MailboxSettings.Read`, `DeviceManagementManagedDevices.Read.All`, `DeviceManagementApps.Read.All`, `UserAuthenticationMethod.ReadWrite.All`, `DeviceManagementServiceConfig.Read.All`, `DeviceManagementConfiguration.Read.All`, `SharePointTenantSettings.Read.All`, `CrossTenantInformation.ReadBasic.All`, `DeviceManagementCloudCA.Read.All`, `DeviceManagementRBAC.Read.All`, `RoleManagement.Read.Directory`, `DeviceLocalCredential.ReadBasic.All`, `RoleManagement.Read.Defender`, `NetworkAccess.Read.All`.

SharePoint requires your own PnP PowerShell application ID in this mode. See the troubleshooting section of the [User Guide](USER-GUIDE.md).

### `APP`

Certificate-based application-only authentication. Requires `-appID` and either `-thumbprint` or `-CertificatePath`. Both are prompted for when omitted.

* `-thumbprint` resolves from the Windows certificate store. Windows only; it throws immediately on Linux and macOS.
* `-CertificatePath` loads a PKCS#12 (.pfx) file and works on every platform, Windows included. `-CertificatePassword` is prompted for when omitted.
* When both are supplied, `-CertificatePath` wins.
* The .pfx must contain a private key. 365*Inspect* throws if it does not.

### `ALREADY_AUTHED`

Connects to nothing and reuses the sessions in your current PowerShell host. Useful for a second run after a first one, since 365*Inspect* offers to leave sessions open when it finishes. When the existing Graph context is application-only, the application ID and thumbprint are recovered from it automatically.

### Device code flow is deliberately not offered

Soteria recommends blocking the device code flow in client tenants, so the tool does not depend on it. There is no `-Auth DEVICE`.

## Sovereign and national clouds

There is **no `-Environment` parameter**. It was removed. Supplying it now fails.

365*Inspect* reads the tenant's OpenID configuration from the `-Domain` you supply and selects endpoints from the `tenant_region_sub_scope` it reports:

| Reported sub-scope | Detected tenant type |
| --- | --- |
| `GCC` | GCC |
| `GCCCON` or `DODCON` | GCC High |
| `DOD` | DoD |
| anything else | Commercial |

A China tenant is detected separately, from a region scope of `AS` combined with a `.chinacloudapi.cn` Graph endpoint.

The detected type selects every per-service endpoint:

| | GCC High | DoD | China | Commercial and GCC |
| --- | --- | --- | --- | --- |
| Graph | `USGov` | `USGovDoD` | `China` | `Global` |
| Exchange Online | `O365USGovGCCHigh` | `O365USGovDoD` | `O365China` | `O365Default` |
| PnP / SharePoint | `USGovernmentHigh` | `USGovernmentDoD` | `China` | `Production` |
| Teams | `TeamsGCCH` | `TeamsDoD` | `TeamsChina` | default |

The same command therefore works everywhere:

    .\365Inspect.ps1 -OutPath ..\365_report -UserPrincipalName myuser@mytenant.onmicrosoft.us -Domain mytenant.onmicrosoft.us -Auth MFA

365*Inspect* prints a confirmation banner listing the auditor, auth mode, domain, application ID, thumbprint, and detected tenant type before it connects. Check the tenant type there if results look wrong.

## Roles

At minimum the authenticating identity needs:

* **Global Administrator** or **Global Reader**
* **Exchange Administrator**
* **SharePoint Administrator**
* **Teams Reader**

Global Reader is supported in place of Global Administrator, at the cost of a small number of inspectors that read surfaces Global Reader cannot.

### Inspectors excluded under delegated authentication

Four inspectors depend on application-only access to every site and are excluded automatically when `-Auth MFA` is used:

* `Inspect-OneDriveSiteAdmins`
* `Inspect-OneDriveVersionLimit`
* `Inspect-SPOSiteAdmins`
* `Inspect-SPOSiteVersionLimit`

Run with `-Auth APP` to include them.

## Preparing an application registration

Recommended order:

1. **Prepare the client machine.** Windows, Linux, or macOS. Install the modules listed in the [User Guide](USER-GUIDE.md). Make sure access controls on the folder are appropriate.
2. **Create the certificate.** A self-signed certificate is sufficient.
3. **Create the application.** Register it, assign the API permissions below, grant admin consent, assign the directory roles, and upload the certificate.
4. **Record the application ID and certificate thumbprint.**

### Create-365InspectApp.ps1

`Create-365InspectApp.ps1` automates most of this. It is **Windows-only**, because it calls `New-SelfSignedCertificate` and writes to `Cert:\CurrentUser\My`.

    .\Create-365InspectApp.ps1 -appName 365Inspect

For a tenant outside the commercial cloud, pass the matching Graph environment. Run `Get-MgEnvironment` for the names your module supports:

    .\Create-365InspectApp.ps1 -appName 365Inspect -Environment USGov

It prompts for a certificate password, then:

* Creates a self-signed certificate with a **one-year lifetime** and exports `<appName>.pfx` and `<appName>.cer` into the current directory.
* Creates or updates the application registration with the full `requiredResourceAccess` set across 10 resource applications, including Microsoft Graph, Exchange, SharePoint, Yammer, and the Office 365 Management APIs.
* Creates the service principal and uploads the certificate as a key credential.
* Assigns the service principal to Global Administrator, SharePoint Administrator, Exchange Administrator, and Teams Reader. A role that has never been assigned in the tenant is activated from its template first.
* Prints the application ID and an admin consent URL.

**Admin consent is not granted programmatically.** Open the consent URL it prints and grant consent before the first run.

### Sovereign and national cloud tenants

`-Environment` selects the cloud. Every Graph URI the script issues is built from that environment's own service root, taken from `Get-MgEnvironment`, so the module is the source of truth and newly added clouds work without a change here:

| `-Environment` | Graph service root |
| --- | --- |
| `Global` | `https://graph.microsoft.com` |
| `USGov` | `https://graph.microsoft.us` |
| `USGovDoD` | `https://dod-graph.microsoft.us` |
| `China` | `https://microsoftgraph.chinacloudapi.cn` |

GCC tenants stay on `Global`. Only GCC High uses `USGov`.

**An application must be registered separately in each cloud.** Microsoft requires this: cloud instances are isolated, each with its own portal, and a registration created in the commercial cloud cannot be used against a GCC High, DoD, or 21Vianet tenant. Tokens are not interchangeable across clouds either. Run the script once per cloud you assess, and keep the resulting application IDs and certificates separate.

Changing the endpoint is necessary but not sufficient. The permission payload declares access to 10 first-party resource applications, and not all of them are published in every national cloud. The script therefore checks which of those resource applications exist in the tenant, requests permissions only against those, and warns for each one it omits. An omitted resource means the inspectors that depend on it return no results, so read those warnings. If none of the resources are found, the script stops rather than creating a useless application, which usually means `-Environment` does not match the tenant's cloud.

Two things to be aware of:

* The admin consent link is emitted for the commercial, US Gov, DoD, and China clouds. For the regional sovereign clouds, Microsoft has not published a portal host, so the script prints the application ID and instructions instead of guessing a URL.
* Keep the exported .pfx. It is the only way to authenticate from Linux or macOS, through `-CertificatePath`.

See also:

* [Tutorial: Register an app with Microsoft Entra ID](https://learn.microsoft.com/en-us/power-apps/developer/data-platform/walkthrough-register-app-azure-active-directory)
* [App-only authentication for unattended scripts in Exchange Online PowerShell](https://docs.microsoft.com/en-us/powershell/exchange/app-only-auth-powershell-v2)
* [Application and service principal objects in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals?tabs=browser)
* [Microsoft Entra authentication and national clouds](https://learn.microsoft.com/en-us/entra/identity-platform/authentication-national-cloud)
* [Microsoft Graph national cloud deployments](https://learn.microsoft.com/en-us/graph/deployments)

## Required API permissions

<details>
<summary>Expand the full list</summary>

* AccessReview.Read.All
* AdministrativeUnit.Read.All
* Agreement.Read.All
* AgreementAcceptance.Read.All
* APIConnectors.Read.All
* AppCatalog.Read.All
* Application.Read.All
* AuditLog.Read.All
* AuthenticationContext.Read.All
* Calendars.Read
* CallRecord-PstnCalls.Read.All
* CallRecords.Read.All
* Channel.ReadBasic.All
* ChannelMember.Read.All
* ChannelMessage.Read.All
* ChannelSettings.Read.All
* Chat.Read.All
* Chat.ReadBasic.All
* Chat.UpdatePolicyViolation.All
* ChatMember.Read.All
* ChatMessage.Read.All
* CloudPC.Read.All
* ConsentRequest.Read.All
* Contacts.Read
* CrossTenantInformation.ReadBasic.All
* CrossTenantUserProfileSharing.Read.All
* CustomAuthenticationExtension.Read.All
* CustomSecAttributeAssignment.Read.All
* CustomSecAttributeDefinition.Read.All
* DelegatedAdminRelationship.Read.All
* DelegatedPermissionGrant.Read.All
* Device.Read.All
* DeviceLocalCredential.ReadBasic.All
* DeviceManagementApps.Read.All
* DeviceManagementCloudCA.Read.All
* DeviceManagementConfiguration.Read.All
* DeviceManagementManagedDevices.Read.All
* DeviceManagementRBAC.Read.All
* DeviceManagementServiceConfig.Read.All
* Directory.Read.All
* DirectoryRecommendations.Read.All
* Domain.Read.All
* eDiscovery.Read.All
* EduAdministration.Read.All
* EduAssignments.Read.All
* EduAssignments.ReadBasic.All
* EduRoster.Read.All
* EduRoster.ReadBasic.All
* EntitlementManagement.Read.All
* ExternalConnection.Read.All
* ExternalItem.Read.All
* Files.Read.All
* Group.Read.All
* GroupMember.Read.All
* IdentityProvider.Read.All
* IdentityRiskEvent.Read.All
* IdentityRiskyServicePrincipal.Read.All
* IdentityRiskyUser.Read.All
* IdentityUserFlow.Read.All
* InformationProtectionPolicy.Read.All
* LicenseAssignment.ReadWrite.All
* LifecycleWorkflows.Read.All
* Mail.Read
* Mail.ReadBasic
* Mail.ReadBasic.All
* MailboxSettings.Read
* Member.Read.Hidden
* NetworkAccess.Read.All
* Notes.Read.All
* OnlineMeetingArtifact.Read.All
* OnlineMeetingRecording.Read.All
* OnlineMeetings.Read.All
* OnlineMeetingTranscript.Read.All
* OrgContact.Read.All
* Organization.Read.All
* People.Read.All
* Place.Read.All
* Policy.Read.All
* Policy.Read.ConditionalAccess
* Policy.Read.PermissionGrant
* Policy.ReadWrite.CrossTenantAccess
* Printer.Read.All
* PrintJob.Read.All
* PrintJob.ReadBasic.All
* PrintSettings.Read.All
* PrivilegedAccess.Read.AzureAD
* PrivilegedAccess.Read.AzureADGroup
* PrivilegedAccess.Read.AzureResources
* ProgramControl.Read.All
* RecordsManagement.Read.All
* ReportSettings.Read.All
* Reports.Read.All
* RoleManagement.Read.All
* RoleManagement.Read.CloudPC
* RoleManagement.Read.Defender
* RoleManagement.Read.Directory
* RoleManagementAlert.Read.Directory
* Schedule.Read.All
* SearchConfiguration.Read.All
* SecurityActions.Read.All
* SecurityAlert.Read.All
* SecurityEvents.Read.All
* SecurityIncident.Read.All
* ServiceHealth.Read.All
* ServiceMessage.Read.All
* ServicePrincipalEndpoint.Read.All
* SharePointTenantSettings.Read.All
* ShortNotes.Read.All
* Sites.Read.All
* Synchronization.Read.All
* Team.ReadBasic.All
* TeamMember.Read.All
* TeamsActivity.Read.All
* TeamsAppInstallation.ReadForChat.All
* TeamsAppInstallation.ReadForTeam.All
* TeamsAppInstallation.ReadForUser.All
* TeamSettings.Read.All
* TeamsTab.Read.All
* TeamworkDevice.Read.All
* TeamworkTag.Read.All
* TermStore.Read.All
* ThreatAssessment.Read.All
* ThreatHunting.Read.All
* ThreatIndicators.Read.All
* ThreatSubmission.Read.All
* TrustFrameworkKeySet.Read.All
* User.Read.All
* UserAuthenticationMethod.Read.All
* UserShiftPreferences.Read.All

</details>
