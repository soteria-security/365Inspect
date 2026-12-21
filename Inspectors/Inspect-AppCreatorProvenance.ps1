$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$path = @($global:deliverables_path)

Function Inspect-AppCreatorProvenance {
    Try {
        $microsoftOwnerTenants = @(
            'f8cdef31-a31e-4b4a-93e4-5f571e91255a',
            '72f988bf-86f1-41af-91ab-2d7cd011db47',
            '9188040d-6c67-4c5b-b112-36a304b66dad'
        )

        # Cache: appId → display name (resolved via /servicePrincipals?$filter=appId eq '...').
        $creatorCache = @{}

        function Resolve-CreatorName ($appId) {
            if ([string]::IsNullOrEmpty($appId)) { return 'Unknown' }
            if ($creatorCache.ContainsKey($appId)) { return $creatorCache[$appId] }
            $errorMark = $Error.Count
            Try {
                $sp = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/v1.0/servicePrincipals?`$filter=appId eq '$appId'&`$select=displayName,appId").Value | Select-Object -First 1
                if ($null -ne $sp) {
                    $creatorCache[$appId] = $sp.displayName
                    return $sp.displayName
                }
            }
            Catch {
                Write-Warning "Inspect-AppCreatorProvenance: Invoke-GraphRequest failed - $($_.Exception.Message)"
                Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }
            $creatorCache[$appId] = 'Unknown (not resolvable)'
            return $creatorCache[$appId]
        }

        $rows = [System.Collections.Generic.List[Object]]::new()

        # 1. Applications.
        $applications = [System.Collections.Generic.List[Object]]::new()
        $q = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/v1.0/applications?`$select=id,appId,displayName,createdByAppId,createdDateTime,publisherDomain&`$top=999"
        if ($null -ne $q.Value) { $applications.AddRange($q.Value) }
        while ($null -ne $q.'@odata.nextlink') {
            $q = Invoke-GraphRequest -Method GET -Uri "$($q.'@odata.nextlink')"
            if ($null -ne $q.Value) { $applications.AddRange($q.Value) }
        }

        foreach ($app in $applications) {
            $creatorAppId = $app.createdByAppId
            if ([string]::IsNullOrEmpty($creatorAppId)) { continue }

            $creatorName = Resolve-CreatorName $creatorAppId

            $rows.Add([PSCustomObject]@{
                    Name  = $app.displayName
                    Prop  = [PSCustomObject]@{
                        'ObjectType'      = 'Application'
                        'AppId'           = $app.appId
                        'CreatedByAppId'  = $creatorAppId
                        'CreatorName'     = $creatorName
                        'CreatedDateTime' = if ($null -ne $app.createdDateTime) { [string]$app.createdDateTime } else { 'Unknown' }
                        'Recommendation'  = 'Confirm the creating application is an authorized provisioner. If unknown or unsanctioned, investigate this application and any of its credentials or grants.'
                    }
                    State = ''
                })
        }

        # 2. Service principals.
        $servicePrincipals = [System.Collections.Generic.List[Object]]::new()
        $q = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/v1.0/servicePrincipals?`$filter=servicePrincipalType eq 'Application'&`$select=id,appId,displayName,createdByAppId,appOwnerOrganizationId&`$top=999"
        if ($null -ne $q.Value) { $servicePrincipals.AddRange($q.Value) }
        while ($null -ne $q.'@odata.nextlink') {
            $q = Invoke-GraphRequest -Method GET -Uri "$($q.'@odata.nextlink')"
            if ($null -ne $q.Value) { $servicePrincipals.AddRange($q.Value) }
        }

        foreach ($sp in $servicePrincipals) {
            if ($microsoftOwnerTenants -contains $sp.appOwnerOrganizationId) { continue }

            $creatorAppId = $sp.createdByAppId
            if ([string]::IsNullOrEmpty($creatorAppId)) { continue }

            $creatorName = Resolve-CreatorName $creatorAppId

            $rows.Add([PSCustomObject]@{
                    Name  = $sp.displayName
                    Prop  = [PSCustomObject]@{
                        'ObjectType'      = 'ServicePrincipal'
                        'AppId'           = $sp.appId
                        'CreatedByAppId'  = $creatorAppId
                        'CreatorName'     = $creatorName
                        'AppOwnerTenant'  = if ([string]::IsNullOrEmpty($sp.appOwnerOrganizationId)) { 'Unknown' } else { $sp.appOwnerOrganizationId }
                        'Recommendation'  = 'Confirm the creating application is an authorized provisioner.'
                    }
                    State = ''
                })
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows

            # Supplemental flat CSV export.
            $rows | ForEach-Object {
                [PSCustomObject]@{
                    Name            = $_.Name
                    ObjectType      = $_.Prop.ObjectType
                    AppId           = $_.Prop.AppId
                    CreatedByAppId  = $_.Prop.CreatedByAppId
                    CreatorName     = $_.Prop.CreatorName
                }
            } | Export-Csv (Join-Path $path 'App_Creator_Provenance.csv') -NoTypeInformation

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

Return Inspect-AppCreatorProvenance
