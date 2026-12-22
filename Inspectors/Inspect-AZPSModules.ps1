$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-AZPSModules {
    Try {
        $applications = @{
            "d1ddf0e4-d672-4dae-b554-9d5bdfd93547" = "Microsoft Intune PowerShell";
            "1b730954-1685-4b74-9bfd-dac224a7b894" = "Azure Active Directory PowerShell";
            "1950a258-227b-4e31-a9cf-717495945fc2" = "Microsoft Azure PowerShell (Az PowerShell Module)";
            "de8bc8b5-d9f9-48b1-a8ad-b748da725064" = "Graph Explorer";
            "14d82eec-204b-4c2f-b7e8-296a70dab67e" = "Microsoft Graph PowerShell";
            "fb78d390-0c51-40cd-8e17-fdbfab77341b" = "Exchange PowerShell";
            "23d8f6bd-1eb0-4cc2-a08c-7bf525c67bcd" = "Power BI PowerShell"
        }

        $results = [System.Collections.Generic.List[Object]]::new()
        $svcPrincipals = [System.Collections.Generic.List[Object]]::new()
        $graphFlag = $false

        # Check for Service Principals
        foreach ($application in $applications.GetEnumerator()) {
            $errorMark = $Error.Count
            try {
                $svcPrincipal = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals?`$filter=appId eq '$($application.key)'" -ErrorAction Stop).Value

                if ($svcPrincipal) {
                    $svcPrincipals.Add($svcPrincipal)
                    if ($svcPrincipal.displayName -eq "Microsoft Graph Command Line Tools" -or $svcPrincipal.displayName -eq "Microsoft Graph PowerShell") {
                        $graphFlag = $true
                    }
                }
                else {
                    $results.Add([PSCustomObject]@{
                        Name  = $application.Value
                        Prop  = [PSCustomObject]@{
                            ServicePrincipal = "No Service Principal Found"
                        }
                        State = ''
                    })
                }
            }
            catch {
                $results.Add([PSCustomObject]@{
                    Name  = $application
                    Prop  = [PSCustomObject]@{
                        Error = $_.Exception.Message
                    }
                    State = ''
                })
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }
        }

        if ($graphFlag) {
            $results = $results | Where-Object { $_.Name -ne "Microsoft Graph Command Line Tools" -and $_.Name -ne "Microsoft Graph PowerShell" }
        }
        else {
        }

        $finding.AffectedObjects = $results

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

Return Inspect-AZPSModules
