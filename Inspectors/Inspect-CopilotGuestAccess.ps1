$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseNames = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseName.ps1')

. $licenseNames

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-CopilotGuestAccess {
    Try {
        $embeddedPlans = @("00e1ec7b-e4a3-40d1-9441-b69b597ab222", "08d7bce8-6e16-490e-89db-1d508e5e9609", "21502a13-c8dc-4744-be9c-177fd9d2eafc", "24c35284-d768-4e53-84d9-b7ae73dddf69", "3b555118-da6a-4418-894f-7df1e2096870", "5a1c7b8d-0739-4ca8-bf69-ec87e69133ac", "8330dae3-d349-44f7-9cad-1b23c64baabe", "a3f586b6-8cce-4d9b-99d6-55238397f77a", "a6051f20-9cbc-47d2-930d-419183bf6cf1", "ac5cef5d-921b-4f97-9ef3-c99076e5470f", "b1f3042b-a390-4b56-ab61-b88e7e767a97", "c1f79c29-5d7a-4bec-a2c1-1a76774864c0", "cbdc14ab-d96c-4c30-b9f4-6ada7cdc1d46", "d52db95a-5ecb-46b6-beb0-190ab5cda4a8", "dab7782a-93b1-4074-8bb1-0e61318bea0b", "e5a17adf-8f0d-4b57-bc14-d331235f9307", "f245ecc8-75af-4f8e-b61f-27d8114de5f3", "ffa3a2a0-3820-462a-aa81-8a4d741f0cba", "12b8c807-2e20-48fc-b453-542b6ee9d171", "32a0e471-8a27-4167-b24f-941559912425", "4b590615-0888-425a-a965-b3bf7789848d", "9b8fe788-6174-4c4e-983b-3330c93ec278", "c2cda955-3359-44e5-989f-852ca0cfa02f", "e97c048c-37a4-45fb-ab50-922fbf07a370", "46c119d4-0379-4a9d-85e4-97c66d3f909e", "7cfd9a2b-e110-4c39-bf20-c6a3f36a3121", "c32f9321-a627-406d-a114-1f9c81aaafac", "05e9a617-0261-4cee-bb44-138d3ef5d965", "06ebc4ee-1bb5-47dd-8120-11324bc54e06", "0c21030a-7e60-4ec7-9a0f-0042e0e0211a", "184efa21-98c3-4e5d-95ab-d07053a96e67", "18a4bd3f-0b5b-4887-b04f-61dd0ee15f5e", "1e988bf3-8b7c-4731-bec0-4e2a2946600c", "2113661c-6509-4034-98bb-9c47bd28d63c", "26124093-3d78-432b-b5dc-48bf992543d5", "3271cf8e-2be5-4a09-a549-70fd05baaa17", "44ac31e7-2999-4304-ad94-c948886741d4", "4eb45c5b-0d19-4e33-b87c-adfc25268f20", "602e6573-55a3-46b1-a1a0-cc267991501a", "6ee4114a-9b2d-4577-9e7a-49fa43d222d3", "90277bc7-a6fe-4181-99d8-712b08b8d32b", "99cc8282-2f74-4954-83b7-c6a9a1999067", "a23dbafb-3396-48b3-ad9c-a304fe206043", "a640eead-25f6-4bec-97e3-23cfd382d7c2", "a91fc4e0-65e5-4266-aa76-4037509c1626", "c2ac2ee4-9bb1-47e4-8541-d689c7e83371", "c2fe850d-fbbb-4858-b67d-bd0c6e746da3", "c42b9cae-ea4f-4ab7-9717-81576235ccac", "ca9d1dd9-dfe9-4fef-b97c-9bc1ea3c3658", "cd2925a3-5076-4233-8931-638a8c94f773", "d61d61cc-f992-433f-a577-5bd016037eeb", "db684ac5-c0e7-4f92-8284-ef9ebde75d33", "dcf0408c-aaec-446c-afd4-43e3683943ea", "f5b15d67-b99e-406b-90f1-308452f94de6", "5c739a73-651d-4c2c-8a4e-fe4ba12253b0", "b0f809d5-a662-4391-a5aa-136e9c565b9d", "e2be619b-b125-455f-8660-fb503e431a5d", "e823ca47-49c4-46b3-b38d-ca11d5abe3d2", "639dec6b-bb19-468b-871c-c5c441c4b0cb")

        $copilotLicenses = [System.Collections.ArrayList]::new()
        
        $query = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users?`$filter=userType eq 'Guest'&`$count=true&`$select=id,displayName,userPrincipalName,assignedLicenses"

        $matchingUsers = @($query.value | Where-Object { @($_.assignedLicenses | Where-Object { $_.skuId -in $embeddedPlans }).Count -gt 0 })

        if ($matchingUsers.Count -gt 0) {
            $copilotLicenses.AddRange($matchingUsers) | Out-Null
        }

        while ($query.'@odata.nextlink') {
            $query = Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')"

            $matchingUsers = @($query.value | Where-Object { @($_.assignedLicenses | Where-Object { $_.skuId -in $embeddedPlans }).Count -gt 0 })

            if ($matchingUsers.Count -gt 0) {
                $copilotLicenses.AddRange($matchingUsers) | Out-Null
            }
        }
        $skuPartNumbers = @{}
        ForEach ($sku in @(Get-TenantSubscribedSkusCached)) {
            If ($sku.skuId) { $skuPartNumbers["$($sku.skuId)".ToLowerInvariant()] = "$($sku.skuPartNumber)" }
        }

        ForEach ($guest in $copilotLicenses) {
            $granting = @(@($guest.assignedLicenses) | Where-Object { $_.skuId -in $embeddedPlans } | ForEach-Object {
                    $skuId = "$($_.skuId)".ToLowerInvariant()
                    $product = Get-ProductDisplayName -SkuId $skuId -SkuPartNumber $skuPartNumbers[$skuId]
                    If ($product.Name) { "$($product.Name)" } Else { $skuId }
                })

            $label = If ("$($guest.displayName)".Trim()) { "$($guest.displayName)" } Else { "$($guest.userPrincipalName)" }

            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = $label
                    Prop  = [PSCustomObject]@{
                        'UserPrincipalName' = "$($guest.userPrincipalName)"
                        'ObjectId'          = "$($guest.id)"
                        'UserType'          = 'Guest'
                        'GrantingLicenses'  = ($granting -join '; ')
                    }
                    State = ''
                }) | Out-Null
        }

        If (@($finding.AffectedObjects).Count -gt 0) {
            Return $finding
        }

        Return $null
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

Return Inspect-CopilotGuestAccess