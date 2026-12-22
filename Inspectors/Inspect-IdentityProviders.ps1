$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-IdentityProviders {
    Try {
        $providers = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/identityProviders").Value | Where-Object { $_.'@odata.type' -ne '#microsoft.graph.builtInIdentityProvider' }

        $results = [System.Collections.Generic.List[Object]]::new()

        ForEach ($provider in $providers) {
            $props = [PSCustomObject]@{
                ProviderType = $provider.'@odata.type'
                ClientId     = if ([string]::IsNullOrWhiteSpace($provider.clientId)) { 'None' } else { $provider.clientId }
            }

            If ($null -ne $provider.issuerUri) {
                $props | Add-Member -MemberType NoteProperty -Name IssuerUri -Value $provider.issuerUri
            }
            If ($null -ne $provider.openIdConnectScopes) {
                $props | Add-Member -MemberType NoteProperty -Name OpenIdConnectScopes -Value $provider.openIdConnectScopes
            }
            If ($null -ne $provider.responseMode) {
                $props | Add-Member -MemberType NoteProperty -Name ResponseMode -Value $provider.responseMode
            }
            If ($null -ne $provider.responseType) {
                $props | Add-Member -MemberType NoteProperty -Name ResponseType -Value $provider.responseType
            }

            $result = [PSCustomObject]@{
                Name  = $provider.displayName
                Prop  = $props
                State = ''
            }

            $results.Add($result)
        }

        If ($results.Count -gt 0) {
            $finding.AffectedObjects = $results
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

Return Inspect-IdentityProviders
