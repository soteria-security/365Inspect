$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-SharePointDefaultSharingLinkType {
    Try {
        $tenant = Get-PnPTenant
        $legacyLinkType = [string]$tenant.DefaultSharingLinkType

        Function Get-ScopeClass {
            Param([string]$Scope, [string]$LegacyValue)

            $value = $Scope
            If ([string]::IsNullOrWhiteSpace($value) -or ($value -eq 'Uninitialized')) { $value = $LegacyValue }

            Switch -Regex ($value) {
                '^(Anyone|AnonymousAccess)$'   { Return @{ Class = 'Anonymous'; Value = $value } }
                '^(Organization|Internal)$'    { Return @{ Class = 'Organization'; Value = $value } }
                '^(SpecificPeople|Direct)$'    { Return @{ Class = 'SpecificPeople'; Value = $value } }
                Default                        { Return @{ Class = 'Unset'; Value = $(If ([string]::IsNullOrWhiteSpace($value)) { 'Uninitialized' } Else { $value }) } }
            }
        }

        $scopes = @(
            @{ Name = 'SharePoint sites'; Scope = [string]$tenant.CoreDefaultShareLinkScope; ExistingAccess = $tenant.CoreDefaultLinkToExistingAccess }
            @{ Name = 'OneDrive';         Scope = [string]$tenant.OneDriveDefaultShareLinkScope; ExistingAccess = $tenant.OneDriveDefaultLinkToExistingAccess }
        )

        $rows = [System.Collections.Generic.List[Object]]::new()
        $anonymousFound = $false

        ForEach ($s in $scopes) {
            If ($s.ExistingAccess -eq $true) { Continue }

            $resolved = Get-ScopeClass -Scope $s.Scope -LegacyValue $legacyLinkType
            If (($resolved.Class -eq 'Organization') -or ($resolved.Class -eq 'SpecificPeople')) { Continue }

            If ($resolved.Class -eq 'Anonymous') { $anonymousFound = $true }

            $rows.Add([PSCustomObject]@{
                    Name  = $s.Name
                    Prop  = [PSCustomObject]@{
                        'Default Link Scope'      = $resolved.Value
                        'Resolved From'           = If ([string]::IsNullOrWhiteSpace($s.Scope) -or ($s.Scope -eq 'Uninitialized')) { 'DefaultSharingLinkType (legacy fallback)' } Else { 'Scoped setting' }
                        'Link To Existing Access' = [string]$s.ExistingAccess
                    }
                    State = ''
                })
        }

        If ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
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

return Inspect-SharePointDefaultSharingLinkType
