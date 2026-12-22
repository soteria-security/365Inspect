$ErrorActionPreference = "Stop"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$path = @($global:deliverables_path)

Function Inspect-CopilotLicensedAdmins {
    Try {
        $copilotUsers = [System.Collections.Generic.List[object]]::new()
        $copilotAccess = [System.Collections.Generic.List[object]]::new()
        
        $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users?`$filter=assignedLicenses/any(x:x/skuId eq 639dec6b-bb19-468b-871c-c5c441c4b0cb)")

        $copilotUsers.AddRange(($query).Value) | Out-Null

        If ($query.'@odata.nextlink') {
            While ($query.'@odata.nextlink') {
                $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
                $copilotUsers.AddRange(($query).Value) | Out-Null
            }
        }

        $roleAssignments = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/roleManagement/directory/roleAssignments").value
        $roleDefinitions = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/roleManagement/directory/roleDefinitions?`$filter=isBuiltIn eq false").value

        $roleRiskDescriptions = @{
            "Global Administrator"                          = @{
                Risk        = "High"
                Description = "Complete access to all Microsoft 365 and Azure AD features. Can read, modify, and manage everything across the organization. Copilot could surface any sensitive data from any source within the tenant."
            }
            "Global Reader"                                 = @{
                Risk        = "High"
                Description = "Read-only access to everything a Global Administrator can see. Can access all emails, files, SharePoint sites, Teams chats, OneDrive accounts, and configurations organization-wide through Copilot queries."
            }
            "Exchange Administrator"                        = @{
                Risk        = "High"
                Description = "Full access to all Exchange Online mailboxes across the organization. Copilot can read and summarize all organizational emails, including executive communications, HR matters, legal discussions, and confidential correspondence."
            }
            "SharePoint Administrator"                      = @{
                Risk        = "High"
                Description = "Access to all SharePoint sites and all users' OneDrive accounts. Can access all organizational documents, including confidential files across all departments, financial records, legal documents, and HR files."
            }
            "Teams Administrator"                           = @{
                Risk        = "High"
                Description = "Access to all Teams settings and potentially all team content, channels, and chats. Copilot can view private team conversations, shared files, meeting recordings, and transcripts across the organization."
            }
            "Privileged Authentication Administrator"       = @{
                Risk        = "High"
                Description = "Can reset passwords and manage authentication methods for any user, including Global Administrators. Combined with Copilot access to communications, could facilitate sophisticated account takeover attacks or internal threats."
            }
            "Security Administrator"                        = @{
                Risk        = "High"
                Description = "Full access to security features, reports, incident data, threat intelligence, and security configurations. Could expose vulnerability information, security investigations, incident response data, and organizational security posture."
            }
            "Compliance Administrator"                      = @{
                Risk        = "High"
                Description = "Access to all compliance features, DLP policies, retention policies, audit logs, and potentially sensitive investigation data. Copilot could surface compliance violations, legal holds, or ongoing investigation information."
            }
            "Compliance Data Administrator"                 = @{
                Risk        = "High"
                Description = "Can manage compliance data, perform content searches, and access preserved content. Similar to eDiscovery access but with broader compliance data reach across the organization."
            }
            "Application Administrator"                     = @{
                Risk        = "High"
                Description = "Can manage all aspects of enterprise applications and service principals. May access application data, API permissions, credentials, and configurations that contain sensitive business logic or customer data."
            }
            "Cloud Application Administrator"               = @{
                Risk        = "High"
                Description = "Similar to Application Administrator but with cloud app focus. Can access cloud application registrations, credentials, and configurations. Risk of exposing API keys, service account credentials, or third-party integration data."
            }
            "Hybrid Identity Administrator"                 = @{
                Risk        = "High"
                Description = "Manages identity synchronization between on-premises and cloud. Can access password hash synchronization configurations, federation settings, and identity infrastructure that could be used for lateral movement."
            }
            "Directory Synchronization Accounts"            = @{
                Risk        = "High"
                Description = "Service accounts with broad directory read access for synchronization purposes. If compromised and used with Copilot, could extract extensive directory information."
            }
            "Security Reader"                               = @{
                Risk        = "Moderate"
                Description = "Read-only access to security information, reports, alerts, and security configurations. Copilot could expose security vulnerabilities, active threats, or security investigation details that should remain confidential."
            }
            "Privileged Role Administrator"                 = @{
                Risk        = "Moderate"
                Description = "Can manage role assignments and view all privileged access configurations. Copilot could map the entire organizational security structure, identify who has access to what, and expose privilege escalation paths."
            }
            "User Administrator"                            = @{
                Risk        = "Moderate"
                Description = "Can manage user accounts, reset passwords for non-admins, and read user profiles across the organization. Access to personal information, employment data, and the ability to access user accounts through password resets."
            }
            "Helpdesk Administrator"                        = @{
                Risk        = "Moderate"
                Description = "Can reset passwords for non-admin users and manage support tickets. Combined with Copilot, could reset a user's password and then use Copilot to access their data."
            }
            "Password Administrator"                        = @{
                Risk        = "Moderate"
                Description = "Similar to Helpdesk Administrator. Can reset passwords for non-admin users, enabling potential unauthorized access to user accounts and their data via Copilot."
            }
            "Authentication Administrator"                  = @{
                Risk        = "Moderate"
                Description = "Can manage authentication methods for non-admin users. Could manipulate MFA settings to gain access to accounts, then use Copilot to extract user data."
            }
            "Reports Reader"                                = @{
                Risk        = "Moderate"
                Description = "Access to usage reports, activity reports, and analytics across Microsoft 365. Copilot could reveal usage patterns, identify sensitive user behaviors, track executive activities, or expose organizational metrics."
            }
            "Billing Administrator"                         = @{
                Risk        = "Moderate"
                Description = "Access to billing information, subscription details, and financial data related to Microsoft 365 licenses. Could expose organizational spending, budget information, or financial planning details."
            }
            "License Administrator"                         = @{
                Risk        = "Moderate"
                Description = "Can view all license assignments across the organization. Copilot could map organizational structure, identify which users have premium services, and infer departmental budgets or user importance."
            }
            "Power Platform Administrator"                  = @{
                Risk        = "Moderate"
                Description = "Full access to Power Apps, Power Automate, Power Virtual Agents, and Dataverse. Can access business data stored in custom applications, automated workflows that may contain business logic, and customer information."
            }
            "Dynamics 365 Administrator"                    = @{
                Risk        = "Moderate"
                Description = "Access to all Dynamics 365 data including CRM information, customer data, sales pipeline, financial data, and business intelligence. Highly sensitive business and customer information."
            }
            "Intune Administrator"                          = @{
                Risk        = "Moderate"
                Description = "Manages all mobile device management and application management policies. Access to device inventory, potentially personal device information, corporate device locations, and installed applications."
            }
            "Cloud Device Administrator"                    = @{
                Risk        = "Moderate"
                Description = "Can manage device objects in Azure AD. Access to device information, BitLocker keys, and device compliance data. Could be used to map organizational infrastructure."
            }
            "Groups Administrator"                          = @{
                Risk        = "Moderate"
                Description = "Can manage all Microsoft 365 Groups, their membership, and settings. Could identify sensitive groups (executive teams, finance, HR), understand organizational structure, and map access patterns."
            }
            "Identity Governance Administrator"             = @{
                Risk        = "Moderate"
                Description = "Manages identity governance features including access reviews, entitlement management, and privileged identity management. Can see who has access to what and why, exposing governance policies and access patterns."
            }
            "Attribute Assignment Administrator"            = @{
                Risk        = "Moderate"
                Description = "Can assign custom security attributes to directory objects. Could manipulate or view attribute assignments used for sensitive access control decisions."
            }
            "Attribute Definition Administrator"            = @{
                Risk        = "Moderate"
                Description = "Can define custom security attributes used throughout the organization. Understanding these definitions could reveal security architecture and access control mechanisms."
            }
            "eDiscovery Administrator"                      = @{
                Risk        = "Moderate"
                Description = "Can perform all eDiscovery Manager tasks plus manage cases. Full access to content preserved for legal matters, litigation holds, and compliance searches. Extremely sensitive legal and investigation data."
            }
            "eDiscovery Manager"                            = @{
                Risk        = "Moderate"
                Description = "Can perform compliance searches, place content locations on hold, and export search results. Access to content under legal investigation, potentially including attorney-client privileged communications."
            }
            "Service Support Administrator"                 = @{
                Risk        = "Low"
                Description = "Access to service health information, create support tickets, and view service roadmap. Could expose upcoming organizational changes, known service issues, or planned infrastructure modifications."
            }
            "Message Center Reader"                         = @{
                Risk        = "Low"
                Description = "Can read Microsoft 365 service announcements and health messages. May reveal upcoming features being deployed, service changes, or organizational preparedness for new capabilities."
            }
            "Directory Readers"                             = @{
                Risk        = "Low"
                Description = "Can read basic directory information. While limited, combined with Copilot could still map organizational structure, user relationships, and group memberships more easily than through traditional interfaces."
            }
            "Office Apps Administrator"                     = @{
                Risk        = "Low"
                Description = "Manages Office apps settings and configurations. Could expose organizational policies for Office applications, deployment strategies, or feature rollouts."
            }
            "Search Administrator"                          = @{
                Risk        = "Low"
                Description = "Manages Microsoft Search configurations, bookmarks, and Q&A. Could manipulate search results or view what organizational content is being prioritized for search."
            }
            "Power BI Administrator"                        = @{
                Risk        = "Low"
                Description = "Access to all Power BI workspaces, reports, dashboards, and datasets. Could expose business intelligence, analytics, financial dashboards, and strategic metrics across the organization."
            }
            "Teams Devices Administrator"                   = @{
                Risk        = "Low"
                Description = "Manages Teams devices and configurations. Access to device inventory, room configurations, and potentially meeting room usage patterns that could reveal sensitive meeting schedules."
            }
            "Teams Communications Administrator"            = @{
                Risk        = "Low"
                Description = "Manages Teams voice and communication features. Access to call analytics, phone numbers, and communication patterns that could reveal organizational communication structure."
            }
            "Organizational Messages Writer"                = @{
                Risk        = "Low"
                Description = "Can create organization-wide messages. While primarily write access, combined with other permissions could be used for social engineering or to manipulate organizational communications."
            }
            "Yammer Administrator"                          = @{
                Risk        = "Low"
                Description = "Full access to Yammer networks and communities. If Yammer is used for sensitive discussions, could access confidential community conversations and organizational culture insights."
            }
            "Viva Goals Administrator"                      = @{
                Risk        = "Low"
                Description = "Access to all OKRs (Objectives and Key Results) across the organization. Could expose strategic goals, departmental objectives, performance metrics, and executive priorities."
            }
            "Viva Pulse Administrator"                      = @{
                Risk        = "Low"
                Description = "Access to employee feedback, sentiment data, and organizational health metrics. Could expose morale issues, department-specific concerns, or employee sentiment about leadership."
            }
            "Usage Summary Reports Reader"                  = @{
                Risk        = "Low"
                Description = "Can view usage summary reports for Microsoft 365 services. Could identify low-engagement users, understand adoption patterns, or track which executives use which services."
            }
            "Attack Simulation Administrator"               = @{
                Risk        = "Low"
                Description = "Can create and manage phishing simulations. Could view which users are vulnerable to phishing, understand security awareness levels, or misuse simulation infrastructure."
            }
            "Attack Payload Author"                         = @{
                Risk        = "Low"
                Description = "Can create attack payloads for simulations. Combined with attack simulation data, could identify vulnerable users and craft targeted attacks based on simulation results."
            }
            "Azure Information Protection Administrator"    = @{
                Risk        = "Low"
                Description = "Manages sensitivity labels, protection policies, and encryption. Could understand what data is classified as sensitive, view protection policies, or manipulate data classification."
            }
            "B2C IEF Keyset Administrator"                  = @{
                Risk        = "Low"
                Description = "Manages encryption keys for Azure AD B2C. Access to cryptographic configurations that could expose security architecture or customer identity infrastructure."
            }
            "B2C IEF Policy Administrator"                  = @{
                Risk        = "Low"
                Description = "Manages custom policies for Azure AD B2C. Could expose customer identity flows, authentication logic, or customer data handling procedures."
            }
            "Conditional Access Administrator"              = @{
                Risk        = "Low"
                Description = "Can create and manage Conditional Access policies. Copilot could reveal security policies, identify which users have restricted access, or expose authentication requirements for sensitive resources."
            }
            "Customer LockBox Access Approver"              = @{
                Risk        = "Low"
                Description = "Approves Microsoft support access requests. Could see what data Microsoft support has accessed, why, and when, potentially revealing active incidents or investigations."
            }
            "Desktop Analytics Administrator"               = @{
                Risk        = "Low"
                Description = "Access to desktop analytics data including device health, application crashes, and Windows updates. Could map organizational infrastructure and identify vulnerable devices."
            }
            "Domain Name Administrator"                     = @{
                Risk        = "Low"
                Description = "Manages domain names and federation settings. Could expose organizational domain structure, planned domain changes, or federation configurations."
            }
            "Exchange Recipient Administrator"              = @{
                Risk        = "Low"
                Description = "Can manage Exchange recipients, mailboxes, and distribution groups. While not full Exchange admin, still has significant access to mailbox configurations and recipient information."
            }
            "External ID User Flow Administrator"           = @{
                Risk        = "Low"
                Description = "Manages user flows for external identities. Could expose how external users (partners, customers) interact with organizational resources."
            }
            "External ID User Flow Attribute Administrator" = @{
                Risk        = "Low"
                Description = "Manages attributes collected during external user registration. Could see what information is collected from external users and how it's used."
            }
            "Knowledge Administrator"                       = @{
                Risk        = "Low"
                Description = "Manages knowledge, learning, and insights features. Could access organizational learning content, training materials, or knowledge base articles that may contain business processes."
            }
            "Knowledge Manager"                             = @{
                Risk        = "Low"
                Description = "Similar to Knowledge Administrator but may have more granular content management. Access to organizational knowledge that could include proprietary processes or competitive information."
            }
            "Network Administrator"                         = @{
                Risk        = "Low"
                Description = "Manages network settings and configurations. Could expose network architecture, VPN configurations, or connectivity requirements for sensitive resources."
            }
            "Permissions Management Administrator"          = @{
                Risk        = "Low"
                Description = "Manages Microsoft Entra Permissions Management. Could see permission analytics across cloud infrastructure, identify over-privileged identities, or map resource access."
            }
            "Printer Administrator"                         = @{
                Risk        = "Low"
                Description = "Manages universal print and printer configurations. While seemingly low risk, could see which printers are used by which departments, potentially revealing document printing patterns."
            }
            "Windows 365 Administrator"                     = @{
                Risk        = "Low"
                Description = "Manages Windows 365 Cloud PCs. Access to virtual desktop configurations, provisioning policies, and potentially user Cloud PC data."
            }
            "Authentication Policy Administrator"           = @{
                Risk        = "Low"
                Description = "Can manage authentication method policies including MFA requirements. Could understand which users require which authentication methods, potentially identifying privileged users."
            }
            "Kaizala Administrator"                         = @{
                Risk        = "Low"
                Description = "Full access to Kaizala service (if used). Could access mobile-first communication data, field worker communications, or location-based organizational data."
            }
            "Skype for Business Administrator"              = @{
                Risk        = "Low"
                Description = "Manages Skype for Business settings. Access to communication configurations, call records, and meeting data if Skype for Business is still in use."
            }
            "Fabric Administrator"                          = @{
                Risk        = "Low"
                Description = "Manages Microsoft Fabric (Power BI, Data Factory, Synapse). Access to organizational data analytics, data pipelines, and potentially raw business data in data warehouses."
            }
            "Virtual Visits Administrator"                  = @{
                Risk        = "Low"
                Description = "Manages Teams virtual visits. Depending on usage (healthcare, customer service), could access appointment data, customer interactions, or sensitive meeting information."
            }
            "Windows Update Deployment Administrator"       = @{
                Risk        = "Low"
                Description = "Manages Windows updates across the organization. Could see device inventory, update deployment strategies, and identify potentially vulnerable devices awaiting updates."
            }
            "Edge Administrator"                            = @{
                Risk        = "Low"
                Description = "Manages Microsoft Edge browser configurations and policies. Could access browsing policies, site lists, or organizational browser settings that reveal restricted websites."
            }
            "Insights Administrator"                        = @{
                Risk        = "Low"
                Description = "Access to Viva Insights data including workplace analytics. Could see productivity metrics, collaboration patterns, meeting effectiveness, and after-hours work trends."
            }
            "Insights Business Leader"                      = @{
                Risk        = "Low"
                Description = "Similar to Insights Administrator but may be focused on specific teams. Access to team productivity data, work patterns, and collaboration insights."
            }
            "Modern Commerce Administrator"                 = @{
                Risk        = "Low"
                Description = "Manages commercial purchases, subscriptions, and billing for cloud services. Access to financial data, spending patterns, and organizational procurement information."
            }
        }

        $affected = [System.Collections.Generic.List[object]]::new()
        $adminContexts = [System.Collections.Generic.List[object]]::new()

        ForEach ($user in $copilotUsers) {
            $groupMemberships = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/Users/$($user.id)/memberOf").value
            $adminRoles = @($groupMemberships | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.directoryRole' })
            $memberGroups = @($groupMemberships | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.group' })

            $userRoles = [System.Collections.Generic.List[object]]::new()

            ForEach ($role in $adminRoles) {
                $roleInfo = $roleRiskDescriptions[$role.displayName]
                $userRoles.Add([PSCustomObject]@{
                        Role        = "$($role.displayName)"
                        Risk        = If ($roleInfo) { $roleInfo.Risk } Else { 'Unclassified' }
                        Description = If ($roleInfo) { $roleInfo.Description } Else { 'This role is not in the risk catalog. Review its permissions and the data Copilot can reach through it.' }
                    }) | Out-Null
            }

            $customAssignments = @($roleAssignments | Where-Object { $_.principalId -eq $user.id })
            ForEach ($assignment in $customAssignments) {
                $customRole = $roleDefinitions | Where-Object { ($_.id -eq $assignment.roleDefinitionId) -or ($_.templateId -eq $assignment.roleDefinitionId) } | Select-Object -First 1
                If ($customRole -and ($userRoles.Role -notcontains "$($customRole.displayName)")) {
                    $userRoles.Add([PSCustomObject]@{
                            Role        = "$($customRole.displayName)"
                            Risk        = 'Unclassified'
                            Description = If (-not [string]::IsNullOrWhiteSpace("$($customRole.description)")) { "Custom directory role. $($customRole.description)" } Else { 'Custom directory role. Review its permissions and the data Copilot can reach through it.' }
                        }) | Out-Null
                }
            }

            If ($userRoles.Count -eq 0) { Continue }

            $adminContexts.Add([PSCustomObject]@{
                    User             = $user
                    GroupMail        = @($groupMemberships.mail)
                    MemberGroups     = $memberGroups
                    Roles            = $userRoles
                    Sites            = [System.Collections.Generic.List[object]]::new()
                    Mailboxes        = [System.Collections.Generic.List[object]]::new()
                    Teams            = [System.Collections.Generic.List[object]]::new()
                }) | Out-Null
        }

        If ($adminContexts.Count -gt 0) {
            $contextByUpn = @{}
            ForEach ($ctx in $adminContexts) {
                $key = "$($ctx.User.userPrincipalName)"
                If (-not [string]::IsNullOrWhiteSpace($key)) { $contextByUpn[$key] = $ctx }
            }
            $adminUpns = @($contextByUpn.Keys)

            $mailboxDelegation = @{}
            ForEach ($upn in $adminUpns) { $mailboxDelegation[$upn] = [System.Collections.Generic.List[object]]::new() }

            $allMailboxes = @(Get-EXOMailbox -ResultSize Unlimited -ErrorAction Stop)

            ForEach ($mbx in $allMailboxes) {
                $smtp = "$($mbx.PrimarySmtpAddress)"
                If ([string]::IsNullOrWhiteSpace($smtp)) { Continue }

                $permissions = @(Get-MailboxPermission -Identity $smtp -ErrorAction SilentlyContinue | Where-Object { ($adminUpns -contains "$($_.User)") -and ($_.AccessRights -ne "None") })
                $calendarPerms = @(Get-MailboxFolderPermission -Identity "$($smtp):\Calendar" -ErrorAction SilentlyContinue | Where-Object { ($adminUpns -contains "$($_.User)") -and ($_.AccessRights -ne "None") })

                If (($permissions.Count -eq 0) -and ($calendarPerms.Count -eq 0)) { Continue }

                ForEach ($upn in $adminUpns) {
                    $userPerms = @($permissions | Where-Object { "$($_.User)" -eq $upn })
                    $userCalendar = @($calendarPerms | Where-Object { "$($_.User)" -eq $upn })
                    If (($userPerms.Count -eq 0) -and ($userCalendar.Count -eq 0)) { Continue }

                    $mailboxDelegation[$upn].Add([PSCustomObject]@{
                            Mailbox        = $smtp
                            User           = $upn
                            MailboxAccess  = If ($userPerms.Count -gt 0) { ($userPerms.AccessRights -join ', ') } Else { 'None' }
                            CalendarAccess = If ($userCalendar.Count -gt 0) { ($userCalendar.AccessRights -join ', ') } Else { 'None' }
                            CalendarFolder = If ($userCalendar.Count -gt 0) { "$($smtp):\Calendar" } Else { $null }
                        }) | Out-Null
                }
            }

            ForEach ($upn in $adminUpns) {
                If ($mailboxDelegation[$upn].Count -gt 0) { $contextByUpn[$upn].Mailboxes.AddRange($mailboxDelegation[$upn]) | Out-Null }
            }

            [string]$client = @($global:appID)
            [string]$cert = (Get-MgContext).CertificateThumbprint
            [string]$org = @($global:tenantDomain)

            ForEach ($site in @(Get-PnPTenantSite)) {
                Connect-PnPOnline -Url $site.Url -ClientId $client -Thumbprint $cert -Tenant $org
                $siteUsers = @(Get-PnPUser)

                ForEach ($ctx in $adminContexts) {
                    $upn = "$($ctx.User.userPrincipalName)"
                    $groupMail = $ctx.GroupMail
                    $userAccess = @($siteUsers | Where-Object { $_.LoginName -like "*$upn*" -or $_.Email -in $groupMail })

                    If ($userAccess.Count -gt 0) {
                        $ctx.Sites.Add([PSCustomObject]@{
                                SiteName    = $site.Url
                                IsSiteAdmin = ($userAccess.IsSiteAdmin -contains $true)
                                Group       = (@($userAccess | Where-Object { $_.PrincipalType -eq 'SecurityGroup' }).Count -gt 0)
                            }) | Out-Null
                    }
                }
            }

            ForEach ($team in @(Get-Team)) {
                ForEach ($member in @(Get-TeamUser -GroupId $team.GroupId -ErrorAction SilentlyContinue)) {
                    $memberKey = "$($member.User)"
                    If ([string]::IsNullOrWhiteSpace($memberKey)) { Continue }
                    If (-not $contextByUpn.ContainsKey($memberKey)) { Continue }

                    $contextByUpn[$memberKey].Teams.Add([PSCustomObject]@{
                            Team   = $team.DisplayName
                            ID     = $team.GroupID
                            Access = $member.Role
                        }) | Out-Null
                }
            }

            $copilotAccess = [System.Collections.Generic.List[object]]::new()

            ForEach ($ctx in $adminContexts) {
                $user = $ctx.User
                $userRoles = $ctx.Roles
                $memberGroups = $ctx.MemberGroups
                $sites = $ctx.Sites
                $mailboxes = $ctx.Mailboxes
                $teams = $ctx.Teams

                $copilotAccess.Add([PSCustomObject]@{
                        Name              = $user.displayName
                        UserPrincipalName = $user.userPrincipalName
                        RoleAssignments   = $userRoles
                        GroupMemberships  = @($memberGroups | ForEach-Object { [PSCustomObject]@{ displayName = "$($_.displayName)"; id = "$($_.id)"; groupTypes = @($_.groupTypes) } })
                        MailboxAccess     = $mailboxes
                        SiteAccess        = $sites
                        TeamsAccess       = $teams
                    }) | Out-Null

                $prop = [ordered]@{
                    'UserPrincipalName' = "$($user.userPrincipalName)"
                }
                ForEach ($r in $userRoles) { $prop["Role: $($r.Role)"] = "$($r.Risk) risk. $($r.Description)" }
                $prop['Group Memberships'] = "$($memberGroups.Count) groups (full access map exported to Client Deliverables\CoPilotAccess.json)"
                $adminSites = @($sites | Where-Object { $_.IsSiteAdmin -eq $true } | ForEach-Object { $_.SiteName })
                $prop['SharePoint Site Access'] = "$($sites.Count) sites (full list exported to Client Deliverables\CoPilotAccess.json)"
                $prop['SharePoint Site Administrator'] = If ($adminSites.Count -gt 0) { $adminSites -join ', ' } Else { 'None' }
                $prop['Delegated Mailbox Access'] = If ($mailboxes.Count -gt 0) { @($mailboxes | ForEach-Object { "$($_.Mailbox) (mailbox: $($_.MailboxAccess); calendar: $($_.CalendarAccess))" }) -join '; ' } Else { 'None found' }
                $ownerTeams = @($teams | Where-Object { "$($_.Access)" -eq 'owner' } | ForEach-Object { $_.Team })
                $memberTeams = @($teams | Where-Object { "$($_.Access)" -ne 'owner' } | ForEach-Object { $_.Team })
                $prop['Teams Owner'] = If ($ownerTeams.Count -gt 0) { $ownerTeams -join ', ' } Else { 'None' }
                $prop['Teams Member'] = If ($memberTeams.Count -gt 0) { $memberTeams -join ', ' } Else { 'None' }

                $affected.Add([PSCustomObject]@{
                        Name  = "$($user.displayName) ($($user.userPrincipalName))"
                        Prop  = [PSCustomObject]$prop
                        State = ''
                    }) | Out-Null
            }

            $copilotAccess | ConvertTo-Json -Depth 10 | Out-File (Join-Path $path 'CoPilotAccess.json')
        }

        If ($affected.Count -gt 0) {
            $finding.AffectedObjects = $affected
            Return $finding
        }

        Return $null
    }
    Catch {
        Write-Warning "Error message: $_"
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

Return Inspect-CopilotLicensedAdmins
