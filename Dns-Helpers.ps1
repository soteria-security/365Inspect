Function Resolve-DnsRecordValue {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string] $Name,
        [Parameter(Mandatory = $true)]
        [ValidateSet('TXT', 'CNAME', 'MX')]
        [string] $Type,
        [Parameter(Mandatory = $false)]
        [string] $Server = '8.8.8.8'
    )

    $missingPattern = 'does not exist|Non-Existent|NXDOMAIN'
    $useWindowsResolver = $IsWindows -or ($PSVersionTable.PSEdition -eq 'Desktop') -or ($PSVersionTable.Platform -eq 'Win32NT')

    If ($useWindowsResolver) {
        Try {
            $records = Resolve-DnsName -Name $Name -Type $Type -Server $Server -ErrorAction Stop
        }
        Catch {
            If ($_.Exception.Message -match $missingPattern) { Throw "Non-existent domain: $Name" }
            Throw
        }

        $values = switch ($Type) {
            'TXT' { @($records | Where-Object { "$($_.Type)" -eq 'TXT' } | ForEach-Object { $_.Strings }) }
            'CNAME' { @($records | Where-Object { "$($_.Type)" -eq 'CNAME' } | ForEach-Object { $_.NameHost }) }
            'MX' { @($records | Where-Object { "$($_.Type)" -eq 'MX' } | ForEach-Object { $_.NameExchange }) }
        }
    }
    Else {
        $response = Resolve-Dns -Query $Name -QueryType $Type -QueryClass IN -NameServer $Server -Recursion

        If ($response.HasError) {
            If ("$($response.ErrorMessage)" -match $missingPattern) { Throw "Non-existent domain: $Name" }
            Throw "DNS query for $Name failed: $($response.ErrorMessage)"
        }

        $values = switch ($Type) {
            'TXT' { @($response.Answers | Where-Object { "$($_.RecordType)" -eq 'TXT' } | ForEach-Object { $_.Text }) }
            'CNAME' { @($response.Answers | Where-Object { "$($_.RecordType)" -eq 'CNAME' } | ForEach-Object { "$($_.CanonicalName)".TrimEnd('.') }) }
            'MX' { @($response.Answers | Where-Object { "$($_.RecordType)" -eq 'MX' } | ForEach-Object { "$($_.Exchange)".TrimEnd('.') }) }
        }
    }

    Return [string[]]@($values | Where-Object { -NOT [string]::IsNullOrWhiteSpace($_) })
}
