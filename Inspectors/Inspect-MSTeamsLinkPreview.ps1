$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-MSTeamsLinkPreview {
    Try {
        Try {
            $users = Get-CsOnlineUser

            $teamsPolicies = Get-CsTeamsMessagingPolicy | Where-Object { $_.AllowUrlPreviews -eq $true }

            $results = [System.Collections.Generic.List[Object]]::new()

            Foreach ($policy in $teamsPolicies) {
                $result = [PSCustomObject]@{
                    Name  = $policy.Identity
                    Prop  = [PSCustomObject]@{
                        LinkPreviewAllowed = $policy.AllowUrlPreviews
                        AffectedUsers      = (@()) -join ', '
                    }
                    State = ''
                }

                $Users | ForEach-Object {
                    If ($_.TeamsMessagingPolicy.Name -eq ($policy.Identity -split "Tag:")[1]) {
                        $result.Prop.AffectedUsers += $_.UserPrincipalName
                    }
                    ElseIf (($null -eq $_.TeamsMessagingPolicy) -and ($policy.Identity -eq 'Global')) {
                        $result.Prop.AffectedUsers += $_.UserPrincipalName
                    }
                }

                If (-NOT [string]::IsNullOrEmpty($result.Prop.AffectedUsers)) {
                    $results.Add($result)
                }
            }

            $finding.AffectedObjects = $results

            If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
            }
        }
        Catch {
            Write-Warning -Message "Error processing request. Manual verification required."
            Return $null
        }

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

Return Inspect-MSTeamsLinkPreview
