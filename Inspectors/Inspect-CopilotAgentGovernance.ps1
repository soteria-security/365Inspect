$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Write-AgentGovernanceLog {
    param (
        [Parameter(Mandatory = $true)]
        [string] $Message,
        [Parameter(Mandatory = $false)]
        [System.Management.Automation.ErrorRecord] $ErrorRecord
    )

    If ($ErrorRecord) {
        Write-ErrorLog -message $Message `
            -exception $ErrorRecord.Exception `
            -scriptname $ErrorRecord.InvocationInfo.ScriptName `
            -failinglinenumber $ErrorRecord.InvocationInfo.ScriptLineNumber `
            -failingline $ErrorRecord.InvocationInfo.Line `
            -pscommandpath $ErrorRecord.InvocationInfo.PSCommandPath `
            -positionmsg $ErrorRecord.InvocationInfo.PositionMessage `
            -stacktrace $ErrorRecord.ScriptStackTrace
    }
    Else {
        Write-ErrorLog -message $Message -scriptname $PSCommandPath
    }
}

Function Get-AgentPackageValue {
    param (
        [Parameter(Mandatory = $false)]
        [object] $Package,
        [Parameter(Mandatory = $true)]
        [string] $Name
    )

    If ($null -eq $Package) { Return $null }

    If ($Package -is [System.Collections.IDictionary]) {
        If ($Package.Contains($Name)) { Return $Package[$Name] }
        Return $null
    }

    If (@($Package.PSObject.Properties.Name) -contains $Name) { Return $Package.$Name }
    Return $null
}

Function Inspect-CopilotAgentGovernance {
    Try {
        $graphHost = "$(@($global:graphURI))"

        If ($graphHost -ne 'graph.microsoft.com') {
            Write-AgentGovernanceLog -Message "Inspect-CopilotAgentGovernance was not assessed. The Agent and App Package Management API is published for the global service only; this tenant resolves to '$graphHost'. US Government L4, US Government L5 (DoD), and 21Vianet tenants cannot be enumerated."
            Return $null
        }

        $packages = [System.Collections.Generic.List[Object]]::new()
        $uri = "https://$graphHost/v1.0/copilot/admin/catalog/packages?`$filter=supportedHosts/any(h:h eq 'Copilot')"

        While (-NOT [string]::IsNullOrWhiteSpace($uri)) {
            Try {
                $response = Invoke-MgGraphRequest -Uri $uri -Method GET -ErrorAction Stop
            }
            Catch {
                Write-AgentGovernanceLog -Message "Inspect-CopilotAgentGovernance was not assessed. The Agent and App Package Management API did not return the tenant agent catalog. This API requires a Microsoft Agent 365 licence, the CopilotPackages.Read.All permission, and the AI Administrator or Global Administrator role." -ErrorRecord $_
                Return $null
            }

            ForEach ($package in @(Get-AgentPackageValue -Package $response -Name 'value')) {
                If ($null -ne $package) { $packages.Add($package) }
            }

            $uri = "$(Get-AgentPackageValue -Package $response -Name '@odata.nextLink')"
        }

        $ungoverned = [System.Collections.Generic.List[Object]]::new()

        ForEach ($package in $packages) {
            If ((Get-AgentPackageValue -Package $package -Name 'isBlocked') -eq $true) { Continue }
            If ("$(Get-AgentPackageValue -Package $package -Name 'availableTo')" -ne 'all') { Continue }
            $ungoverned.Add($package)
        }

        If ($ungoverned.Count -eq 0) { Return $null }

        $dataPolicyContext = 'Not assessed'

        Try {
            $defaultEnvironment = Get-AdminPowerAppEnvironment -Default -ErrorAction Stop
            $dataPolicies = @((Get-DlpPolicy -ErrorAction Stop).value)

            If ($dataPolicies.Count -eq 0) {
                $dataPolicyContext = "No data policy exists in this tenant, so the default environment '$($defaultEnvironment.DisplayName)' is ungoverned"
            }
            Else {
                $dataPolicyContext = "$($dataPolicies.Count) tenant data policy object(s) returned; per-environment scope is assessed by the Power Platform data policy inspector rather than here"
            }
        }
        Catch {
            Write-AgentGovernanceLog -Message 'Inspect-CopilotAgentGovernance could not read the Power Platform admin surface for supporting context. The agent catalog assessment is unaffected.' -ErrorRecord $_
        }

        $rows = [System.Collections.Generic.List[Object]]::new()

        ForEach ($package in $ungoverned) {
            $rows.Add([PSCustomObject]@{
                    Name  = "$(Get-AgentPackageValue -Package $package -Name 'displayName')"
                    Prop  = [PSCustomObject]@{
                        'Package Id'                 = "$(Get-AgentPackageValue -Package $package -Name 'id')"
                        'Package Type'               = "$(Get-AgentPackageValue -Package $package -Name 'type')"
                        'Publisher'                  = "$(Get-AgentPackageValue -Package $package -Name 'publisher')"
                        'Blocked'                    = 'False'
                        'Available To'               = "$(Get-AgentPackageValue -Package $package -Name 'availableTo')"
                        'Deployed To'                = "$(Get-AgentPackageValue -Package $package -Name 'deployedTo')"
                        'Supported Hosts'            = (@(Get-AgentPackageValue -Package $package -Name 'supportedHosts') -join ', ')
                        'Element Types'              = (@(Get-AgentPackageValue -Package $package -Name 'elementTypes') -join ', ')
                        'Platform'                   = "$(Get-AgentPackageValue -Package $package -Name 'platform')"
                        'Agent Identity Id'          = "$(Get-AgentPackageValue -Package $package -Name 'agentIdentityId')"
                        'Last Modified'              = "$(Get-AgentPackageValue -Package $package -Name 'lastModifiedDateTime')"
                        'Power Platform Data Policy' = $dataPolicyContext
                    }
                    State = ''
                })
        }

        If ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
            Return $finding
        }
    }
    Catch {
        Write-Warning "Error message: $($_.Exception.Message)"
        $message = $_.ToString(); $exception = $_.Exception; $strace = $_.ScriptStackTrace
        $failingline = $_.InvocationInfo.Line; $positionmsg = $_.InvocationInfo.PositionMessage
        $pscommandpath = $_.InvocationInfo.PSCommandPath; $failinglinenumber = $_.InvocationInfo.ScriptLineNumber
        $scriptname = $_.InvocationInfo.ScriptName
        Write-Verbose "Write to log"
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $pscommandpath -stacktrace $strace
        Write-Verbose "Errors written to log"
        Return $null
    }
}

return Inspect-CopilotAgentGovernance
