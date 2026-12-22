$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$path = @($global:deliverables_path)

$msftApplications = @{
    '0cb7b9ec-5336-483b-bc31-b15b5788de71' = 'ASM Campaign Servicing'
    '497effe9-df71-4043-a8bb-14cf78c4b63b' = 'Exchange Admin Center'
    '797f4846-ba00-4fd7-ba43-dac1f8f63013' = 'Windows Azure Service Management API'
    '93d53678-613d-4013-afc1-62e9e444a0a5' = 'Office Online Add-in SSO'
    '00b41c95-dab0-4487-9791-b9d2c32c80f2' = 'Office 365 Management'
    '14d82eec-204b-4c2f-b7e8-296a70dab67e' = 'Microsoft Graph Command Line Tools'
    '62256cef-54c0-4cb4-bcac-4c67989bdc40' = 'OMSOctopiPROD'
    '08e18876-6177-487e-b8b5-cf950c1e598c' = 'SharePoint Online Web Client Extensibility'
    '26abc9a8-24f0-4b11-8234-e86ede698878' = 'SubstrateDirectoryEventProcessor'
    '28b567f6-162c-4f54-99a0-6887f387bbcc' = 'Microsoft Storefronts'
    '8edd93e1-2103-40b4-bd70-6e34e586362d' = 'Windows Azure Security Resource Provider'
    '99b904fd-a1fe-455c-b86c-2f9fb1da7687' = 'Microsoft Exchange ForwardSync'
    'c35cb2ba-f88b-4d15-aa9d-37bd443522e1' = 'GroupsRemoteApiRestClient'
    'e1ef36fd-b883-4dbf-97f0-9ece4b576fc6' = 'Yammer Web Embed'
    '2abdc806-e091-4495-9b10-b04d93c3f040' = 'Office Online Client Microsoft Entra ID- Augmentation Loop'
    'cf53fce8-def6-4aeb-8d30-b158e7b1cf83' = 'Microsoft Stream Portal'
    '7ab7862c-4c57-491e-8a45-d52a7e023983' = 'App Service'
    'e9f49c6b-5ce5-44c8-925d-015017e9f7ad' = 'Azure Data Lake'
    '51be292c-a17e-4f17-9a7e-4b661fb16dd2' = 'Microsoft Exchange ProtectedServiceHost'
    '91ca2ca5-3b3e-41dd-ab65-809fa3dffffa' = 'Sticky Notes API'
    'a970bac6-63fe-4ec5-8884-8536862c42d4' = 'Substrate Search Settings Management Service'
    'cc15fd57-2c6c-4117-a88c-83b1d56b4bbe' = 'Microsoft Teams Services'
    '0000001a-0000-0000-c000-000000000000' = 'MicrosoftAzureActiveAuthn'
    'a3475900-ccec-4a69-98f5-a65cd5dc5306' = 'Partner Customer Delegated Admin Offline Processor'
    '95de633a-083e-42f5-b444-a4295d8e9314' = 'Microsoft Whiteboard Services'
    '27922004-5251-4030-b22d-91ecd9a37ea4' = 'Outlook Mobile'
    'fc0f3af4-6835-4174-b806-f7db311fd2f3' = 'Microsoft Intune Windows Agent'
    '23523755-3a2b-41ca-9315-f81f3f566a95' = 'ACOM Azure Website'
    'ae8e128e-080f-4086-b0e3-4c19301ada69' = 'Scheduling'
    'fb78d390-0c51-40cd-8e17-fdbfab77341b' = 'Microsoft Exchange REST API Based Powershell'
    '69893ee3-dd10-4b1c-832d-4870354be3d8' = 'AEM-DualAuth'
    '17d5e35f-655b-4fb0-8ae6-86356e9a49f5' = 'Office Online Client Microsoft Entra ID- Maker'
    'de8bc8b5-d9f9-48b1-a8ad-b748da725064' = 'Graph Explorer'
    '74658136-14ec-4630-ad9b-26e160ff0fc6' = 'ADIbizaUX'
    '4b233688-031c-404b-9a80-a4f3f2351f90' = 'Office.com'
    '67e3df25-268a-4324-a550-0de1c7f97287' = 'Microsoft Office Web Apps Service'
    '1786c5ed-9644-47b2-8aa0-7201292175b6' = 'Microsoft Bing Default Search Engine'
    '93625bc8-bfe2-437a-97e0-3d0060024faa' = 'Microsoft password reset service'
    '00000002-0000-0000-c000-000000000000' = 'Windows Azure Active Directory'
    '18fbca16-2224-45f6-85b0-f7bf2b39b3f3' = 'Microsoft Docs'
    'c1c74fed-04c9-4704-80dc-9f79a2e515cb' = 'Yammer Web'
    '00000005-0000-0ff1-ce00-000000000000' = 'Viva Engage (formerly Yammer)'
    'c9a559d2-7aab-4f13-a6ed-e7e9c52aec87' = 'Microsoft Forms'
    'bdd48c81-3a58-4ea9-849c-ebea7f6b6360' = 'Password Breach Authenticator'
    '2d7f3606-b07d-41d1-b9d2-0d0c9296a6e8' = 'Microsoft Bing Search for Microsoft Edge'
    '00000004-0000-0ff1-ce00-000000000000' = 'Skype for Business Online'
    '00000007-0000-0ff1-ce00-000000000000' = 'Microsoft Exchange Online Protection'
    '905fcf26-4eb7-48a0-9ff0-8dcc7194b5ba' = 'Sway'
    '00000009-0000-0000-c000-000000000000' = 'Power BI Service'
    '2d4d3d8e-2be3-4bef-9f87-7875a61c29de' = 'OneNote'
    '944f0bd1-117b-4b1c-af26-804ed95e767e' = 'Media Analysis and Transformation Service'
    '94c63fef-13a3-47bc-8074-75af8c65887a' = 'Office Delve'
    '871c010f-5e61-4fb1-83ac-98610a7e9110' = 'Microsoft Power BI'
    'a3b79187-70b2-4139-83f9-6016c58cd27b' = 'WindowsDefenderATP Portal'
    '00000003-0000-0000-c000-000000000000' = 'Microsoft Graph'
    '835b2a73-6e10-4aa5-a979-21dfda45231c' = 'Azure Lab Services Portal'
    '61109738-7d2b-4a0b-9fe3-660b1ff83505' = 'SpoolsProvisioning'
    '80ccca67-54bd-44ab-8625-4b79c4dc7775' = 'Microsoft 365 Security and Compliance Center'
    '26a7ee05-5602-4d76-a7ba-eae8b7b67941' = 'Windows Search'
    'b6e69c34-5f1f-4c34-8cdf-7fea120b8670' = 'Office Online Client MSA- Loki'
    '3c896ded-22c5-450f-91f6-3d1ef0848f6e' = 'WeveEngine'
    '16aeb910-ce68-41d1-9ac3-9e1673ac9575' = 'IrisSelectionFrontDoor'
    '38049638-cc2c-4cde-abe4-4479d721ed44' = 'Microsoft Approval Management'
    'd9b8ec3a-1e4e-4e08-b3c2-5baf00c0fcb0' = 'HxService'
    '268761a2-03f3-40df-8a8b-c3db24145b6b' = 'Universal Store Native Client'
    '74bcdadc-2fdc-4bb3-8459-76d06952a0e9' = 'Microsoft Intune Web Company Portal'
    'f5eaa862-7f08-448c-9c4e-f4047d4d4521' = 'FindTime'
    'ab9b8c07-8f02-4f72-87fa-80105867a763' = 'OneDrive SyncEngine'
    '9ea1ad79-fdb6-4f9a-8bc3-2b70f96e34c7' = 'Bing'
    '3090ab82-f1c1-4cdf-af2c-5d7a6f3e2cc7' = 'Microsoft Defender for Cloud Apps'
    '00000007-0000-0000-c000-000000000000' = 'Dataverse'
    '0000000c-0000-0000-c000-000000000000' = 'Microsoft App Access Panel'
    '1b3c667f-cde3-4090-b60b-3d2abd0117f0' = 'Windows Spotlight'
    'dfe74da8-9279-44ec-8fb2-2aed9e1c73d0' = 'O365 SkypeSpaces Ingestion Service'
    '45a330b1-b1ec-4cc1-9161-9f03992aa49f' = 'Windows Store for Business'
    'b4bddae8-ab25-483e-8670-df09b9f1d0ea' = 'Signup'
    'ffcb16e8-f789-467c-8ce9-f826a080d987' = 'SharedWithMe'
    '7ae974c5-1af7-4923-af3a-fb1fd14dcb7e' = 'OutlookUserSettingsConsumer'
    'd3590ed6-52b3-4102-aeff-aad2292ab01c' = 'Microsoft Office'
    '04b07795-8ddb-461a-bbee-02f9e1bf7b46' = 'Microsoft Azure CLI'
    '4d5c2d63-cf83-4365-853c-925fd1a64357' = 'OfficeShredderWacClient'
    '7b7531ad-5926-4f2d-8a1d-38495ad33e17' = 'Azure Advanced Threat Protection'
    '37182072-3c9c-4f6a-a4b3-b3f91cacffce' = 'AzureSupportCenter'
    '20a11fe0-faa8-4df5-baf2-f965f8f9972e' = 'ContactsInferencingEmailProcessor'
    'bb2a2e3a-c5e7-4f0a-88e0-8e01fd3fc1f4' = 'CPIM Service'
    '60c8bde5-3167-4f92-8fdb-059f6176dc0f' = 'Enterprise Roaming and Backup'
    '1fec8e78-bce4-4aaf-ab1b-5451cc387264' = 'Microsoft Teams'
    '022907d3-0f1b-48f7-badc-1ba6abab6d66' = 'Azure SQL Database'
    'e64aa8bc-8eb4-40e2-898b-cf261a25954f' = 'CRM Power BI Integration'
    '6253bca8-faf2-4587-8f2f-b056d80998a7' = 'Microsoft Edge Insider Addons Prod'
    'c44b4083-3bb0-49c1-b47d-974e53cbdf3c' = 'Azure Portal'
    '4345a7b9-9a63-4910-a426-35363201d503' = 'O365 Suite UX'
    'a9b49b65-0a12-430b-9540-c80b3332c127' = 'Office Online Search'
    '1950a258-227b-4e31-a9cf-717495945fc2' = 'Microsoft Azure PowerShell'
    'b23dd4db-9142-4734-867f-3577f640ad0c' = 'Office Online Client Microsoft Entra ID- Loki'
    'ee272b19-4411-433f-8f28-5c13cb6fd407' = 'Microsoft 365 Support Service'
    'cf36b471-5b44-428c-9ce7-313bf84528de' = 'Microsoft Bing Search'
    '0cd196ee-71bf-4fd6-a57c-b491ffd4fb1e' = 'Media Analysis and Transformation Service'
    '98db8bd6-0cc0-4e67-9de5-f187f1cd1b41' = 'Microsoft Substrate Management'
    '00000006-0000-0ff1-ce00-000000000000' = 'Microsoft Office 365 Portal'
    '00000003-0000-0ff1-ce00-000000000000' = 'Office 365 SharePoint Online'
    '29d9ed98-a469-4536-ade2-f981bc1d605e' = 'Microsoft Authentication Broker'
    '0f698dd4-f011-4d23-a33e-b36416dcb1e6' = 'OfficeClientService'
    '66a88757-258c-4c72-893c-3e8bed4d6899' = 'Office 365 Search Service'
    'b669c6ea-1adf-453f-b8bc-6d526592b419' = 'Focused Inbox'
    '65d91a3d-ab74-42e6-8a2f-0add61688c74' = 'Microsoft Approval Management'
    'd176f6e7-38e5-40c9-8a78-3998aab820e7' = 'Microsoft Online Syndication Partner Portal'
    '00000015-0000-0000-c000-000000000000' = 'Microsoft Dynamics ERP'
    '89bee1f7-5e6e-4d8a-9f3d-ecd601259da7' = 'Office365 Shell WCSS-Client'
    '5572c4c0-d078-44ce-b81c-6cbf8d3ed39e' = 'Vortex [wsfed enabled]'
    'fdf9885b-dd37-42bf-82e5-c3129ef5a302' = 'Microsoft Support'
    '35d54a08-36c9-4847-9018-93934c62740c' = 'PeoplePredictions'
    '13937bba-652e-4c46-b222-3003f4d1ff97' = 'Substrate Context Service'
    '4765445b-32c6-49b0-83e6-1d93765276ca' = 'OfficeHome'
    'd73f4b35-55c9-48c7-8b10-651f6f2acb2e' = 'MCAPI Authorization Prod'
    '00000002-0000-0ff1-ce00-000000000000' = 'Office 365 Exchange Online'
    '47629505-c2b6-4a80-adb1-9b3a3d233b7b' = 'Microsoft Exchange Web Services'
    '5e3ce6c0-2b1f-4285-8d4b-75ee78787346' = 'Microsoft Teams Web Client'
    '97cb1f73-50df-47d1-8fb0-0271f2728514' = 'Transcript Ingestion'
    'a57aca87-cbc0-4f3c-8b9e-dc095fdc8978' = 'IAM Supportability'
    '243c63a3-247d-41c5-9d83-7788c43f1c43' = 'Office Online Core SSO'
}

Function Inspect-AppsUnverifiedPublishers {
    Try {
        # Get all Service Principals (Applications) in the tenant`
        $sPrincipals = [System.Collections.ArrayList]::new()

        $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/serviceprincipals")
        If ($null -ne $query.Value) { $sPrincipals.AddRange([object[]]@($query.Value)) | Out-Null }

        if ($query.'@odata.nextlink') {
            $request = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
            If ($null -ne $request.Value) { $sPrincipals.AddRange([object[]]@($request.Value)) | Out-Null }
            while ($null -ne $request.'@odata.nextlink') {
                $request = (Invoke-GraphRequest -Method GET -Uri "$($request.'@odata.nextlink')")
                If ($null -ne $request.Value) { $sPrincipals.AddRange([object[]]@($request.Value)) | Out-Null }
            }
        }

        $sPrincipals = $sPrincipals | Where-Object { $_.servicePrincipalType -ne "ManagedIdentity" } 

        # Get all Service Principals (Applications) created by known Microsoft publisher IDs`
        $appOwnerIDs = [System.Collections.ArrayList]::new()
        $appOwnerIDs.AddRange([object[]]@($sPrincipals | Where-Object { ($_.publisherName -like "Microsoft*") -or ($_.publisherName -like "*mspmecloud*") } | Select-Object -ExpandProperty AppOwnerOrganizationId | Sort-Object -Unique))

        # Explicitly add known Microsoft service tenants (these are commonly used for first-party / built-in SPs)
        $knownMicrosoftTenants = @(
            'f8cdef31-a31e-4b4a-93e4-5f571e91255a',   # Microsoft Services (covers "AAD App Management", many others)
            '72f988bf-86f1-41af-91ab-2d7cd011db47',   # Microsoft corporate
            '9188040d-6c67-4c5b-b112-36a304b66dad'    # Microsoft Accounts
        )

        foreach ($tid in $knownMicrosoftTenants) {
            if ($appOwnerIDs -notcontains $tid) {
                $appOwnerIDs.Add($tid) | Out-Null
            }
        }

        # Add the tenant's own ID to the list to exclude self-created apps
        $ownTenant = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/organization").value.id
        $appOwnerIDs.Add($ownTenant) | Out-Null

        # Get all applications that were NOT created by Microsoft or the tenant, AND have unverified publishers, increasing risk of illicit permissions grants`
        $unverifiedPublishers = [System.Collections.ArrayList]::new();
        
        $nonMicrosoft = $sPrincipals | Where-Object { $_.AppOwnerOrganizationId -notin $appOwnerIDs -and $_.appId -notin $msftApplications.Keys }

        foreach ($app in $nonMicrosoft) {
            $fullSp = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals/$($app.id)"
            $vp = $fullSp.verifiedPublisher

            if ($null -eq $vp -or $null -eq $vp.verifiedPublisherId) {
                $publisher = if ($app.publisherName) { $app.publisherName } else { "No Publisher Name Provided" }

                $result = [PSCustomObject]@{
                    Name  = $app.displayName
                    Prop  = [PSCustomObject]@{
                        ServicePrincipalType = $app.servicePrincipalType
                        Publisher            = $publisher
                    }
                    State = ''
                }
                $unverifiedPublishers.Add($result) | Out-Null
            }
        }

        $groupedResults = $unverifiedPublishers | Group-Object -Property Name

        $uniqueResults = [System.Collections.ArrayList]::new();

        ForEach ($group in $groupedResults) {
            $uniqueResults.Add($group.Group[0]) | Out-Null
        }

        $unverifiedPublishers = $uniqueResults

        $flattened = $uniqueResults | ForEach-Object { $_ | Select-Object @{n = 'Name'; e = { $_.Name } }, @{n = 'ServicePrincipalType'; e = { $_.Prop.ServicePrincipalType } }, @{n = 'Publisher'; e = { $_.Prop.Publisher } } }

        If (Get-Command Export-Excel -ErrorAction SilentlyContinue) {
            $flattened | Export-Excel -Path (Join-Path $path 'Applications_With_Unverified_Publishers.xlsx') -AutoSize -AutoFilter -TableStyle Medium16
        }
        Else {
            $flattened | Export-Csv -Path (Join-Path $path 'Applications_With_Unverified_Publishers.csv') -NoTypeInformation
        }

        $finding.AffectedObjects.Add($uniqueResults) | Out-Null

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

Return Inspect-AppsUnverifiedPublishers
