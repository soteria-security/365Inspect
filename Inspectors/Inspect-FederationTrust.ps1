$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-FederationTrust {
    Try {
        $federationTrust = Get-FederationTrust

        $federationTrust | ConvertTo-Json -Depth 10 | Out-File (Join-Path $path 'FederationTrust_Configuration.json')

        $results = [System.Collections.Generic.List[Object]]::new()

        ForEach ($config in $federationTrust) {
            $result = [PSCustomObject]@{
                Name  = $config.Name
                Prop  = [PSCustomObject]@{
                    ApplicationUri       = $config.ApplicationUri
                    WhenCreated          = $config.WhenCreated
                    NamespaceProvisioner = $config.NamespaceProvisioner
                }
                State = ''
            }

            $results.Add($result)
        }

        $finding.AffectedObjects = $results

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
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
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $pscommandpath -stacktrace $strace
        Write-Verbose "Errors written to log"
        Return $null
    }
}

Inspect-FederationTrust

<#
INVESTIGATIVE TIPS:
    - Review existing Federations. Identify unauthorized or unrecognized Federations then revoke them.
    - Threat actors can create unauthorized federations and use them to log into your tenant and perform actions. The user accounts used to do this will not appear in your directory, thereby allowing the threat actor to persist longer.
    - NOTE: This is a known SUNBURST TTP." 
#> 
