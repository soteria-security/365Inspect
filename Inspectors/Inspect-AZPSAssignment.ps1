$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-AZPSAssignment {
    Try {
        #$applications = @("Microsoft Graph Command Line Tools", "Microsoft Graph PowerShell", "Azure Active Directory PowerShell")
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

        $graphFlag = $false

        #Check for Service Prinicpals
        Foreach ($application in $applications.GetEnumerator()) {
            #$app = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals?`$filter=displayName eq '$application'" -ErrorAction Stop).Value
            $app = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals?`$filter=appId eq '$($application.key)'" -ErrorAction Stop).Value

            If (($app.displayName -eq "Microsoft Graph Command Line Tools") -or ($app.displayName -eq "Microsoft Graph PowerShell")) {
                $graphFlag = $true
            }

            If ($app.AppRoleAssignmentRequired -eq $false) {
                $result = [PSCustomObject]@{
                    Name  = $app.displayName
                    Prop  = [PSCustomObject]@{
                        AssignmentRequired = $app.AppRoleAssignmentRequired
                    }
                    State = ''
                }

                $results.Add($result)
            }
            ElseIf (($graphFlag) -and ([string]::IsNullOrEmpty($app) -eq $true)) {
                $result = [PSCustomObject]@{
                    Name  = $application.Value
                    Prop  = [PSCustomObject]@{
                        AssignmentRequired = "Application $($application.Value) was not found!"
                    }
                    State = ''
                }

                $results.Add($result)
            }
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

Return Inspect-AZPSAssignment
