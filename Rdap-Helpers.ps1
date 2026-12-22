$script:RdapBootstrapUri = 'https://data.iana.org/rdap/dns.json'
$script:RdapRequestTimeoutSec = 20
$script:RdapMaxAttempts = 3
$script:RdapMaxBackoffSec = 30

$script:WhoisIanaServer = 'whois.iana.org'
$script:WhoisPort = 43
$script:WhoisConnectTimeoutMs = 8000
$script:WhoisReadTimeoutMs = 10000
$script:WhoisMaxResponseChars = 262144

$script:WhoisExpiryKeys = @(
    'registryexpirydate',
    'registrarregistrationexpirationdate',
    'expirationdate',
    'expirationtime',
    'expirydate',
    'expiredate',
    'expiresat',
    'expireson',
    'domainexpires',
    'domainexpirationdate',
    'paidtill',
    'renewaldate',
    'expires',
    'expire'
)

$script:RegistrationStatusRank = @{
    'Found'                 = 5
    'NoExpirationPublished' = 4
    'NotRegistered'         = 3
    'NoRegistryService'     = 2
    'LookupFailed'          = 1
}

Function Get-RdapMemoStamp {
    [CmdletBinding()]
    param ()
    return "$($global:SoteriaRunId)|rdap-bootstrap-v1"
}

Function Get-WhoisMemoStamp {
    [CmdletBinding()]
    param ()
    return "$($global:SoteriaRunId)|whois-servers-v1"
}

Function New-DomainRegistrationResult {
    [CmdletBinding()]
    param ([string] $QueriedName)

    Return [PSCustomObject]@{
        QueriedName      = $QueriedName
        RegisteredDomain = $null
        ExpirationDate   = $null
        DaysRemaining    = $null
        Status           = 'LookupFailed'
        Source           = ''
        Detail           = ''
    }
}

Function Get-RdapErrorStatus {
    [CmdletBinding()]
    param ($ErrorRecord)

    $status = $null

    Try { $status = [int]$ErrorRecord.Exception.Response.StatusCode }
    Catch { $status = $null }

    If (-not $status) {
        $text = "$($ErrorRecord.Exception.Message) $($ErrorRecord.ErrorDetails.Message)"
        If ($text -match 'HTTP/\d\.\d\s+(\d{3})') { $status = [int]$Matches[1] }
    }

    Return $status
}

Function Get-RdapRetryAfterSeconds {
    [CmdletBinding()]
    param ($ErrorRecord, [int] $Attempt)

    $delay = [Math]::Min($script:RdapMaxBackoffSec, [Math]::Pow(2, $Attempt))

    Try {
        $header = $ErrorRecord.Exception.Response.Headers.RetryAfter.Delta.TotalSeconds
        If ($header) { Return [int][Math]::Ceiling($header) }
    }
    Catch { }

    Try {
        $raw = $ErrorRecord.Exception.Response.Headers['Retry-After']
        If ($raw -and ("$raw" -match '^\d+$')) { Return [int]$raw }
    }
    Catch { }

    Return [int]$delay
}

Function Invoke-RdapRequest {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string] $Uri
    )

    $headers = @{
        'Accept'     = 'application/rdap+json'
        'User-Agent' = '365Inspect'
    }

    For ($attempt = 1; $attempt -le $script:RdapMaxAttempts; $attempt++) {
        Try {
            $response = Invoke-RestMethod -Method GET -Uri $Uri -Headers $headers -TimeoutSec $script:RdapRequestTimeoutSec -ErrorAction Stop
            Return [PSCustomObject]@{ Ok = $true; Data = $response; StatusCode = 200; Error = '' }
        }
        Catch {
            $status = Get-RdapErrorStatus -ErrorRecord $_
            $message = "$($_.Exception.Message)"

            If (($status -eq 404) -or ($status -eq 400) -or ($status -eq 422)) {
                Return [PSCustomObject]@{ Ok = $false; Data = $null; StatusCode = $status; Error = $message }
            }

            $transient = ($status -eq 429) -or ($status -eq 503) -or ($status -eq 504) -or ($null -eq $status)

            If ($transient -and ($attempt -lt $script:RdapMaxAttempts)) {
                Start-Sleep -Seconds (Get-RdapRetryAfterSeconds -ErrorRecord $_ -Attempt $attempt)
                Continue
            }

            Return [PSCustomObject]@{ Ok = $false; Data = $null; StatusCode = $status; Error = $message }
        }
    }

    Return [PSCustomObject]@{ Ok = $false; Data = $null; StatusCode = $null; Error = 'Retry attempts exhausted.' }
}

Function Get-RdapBootstrapCached {
    [CmdletBinding()]
    param ()

    $stamp = Get-RdapMemoStamp
    $memo = $global:SoteriaRdapBootstrap

    If (($null -ne $memo) -and ("$($memo.Stamp)" -eq $stamp)) { Return $memo }

    $result = Invoke-RdapRequest -Uri $script:RdapBootstrapUri

    If (-not $result.Ok) {
        $memo = [PSCustomObject]@{
            Stamp    = $stamp
            Loaded   = $false
            Services = @()
            Error    = "The IANA RDAP bootstrap registry at $($script:RdapBootstrapUri) could not be read: $($result.Error)"
        }
        $global:SoteriaRdapBootstrap = $memo
        Return $memo
    }

    $entries = [System.Collections.Generic.List[Object]]::new()

    ForEach ($service in @($result.Data.services)) {
        $labels = @($service[0])
        $urls = @($service[1] | Where-Object { "$_" -like 'https://*' })

        If (-not $urls.Count) { Continue }

        ForEach ($label in $labels) {
            $normalized = ("$label").Trim().Trim('.').ToLowerInvariant()
            If ([string]::IsNullOrWhiteSpace($normalized)) { Continue }

            $entries.Add([PSCustomObject]@{
                    Entry      = $normalized
                    LabelCount = @($normalized.Split('.')).Count
                    BaseUrl    = "$($urls[0])"
                })
        }
    }

    $memo = [PSCustomObject]@{
        Stamp    = $stamp
        Loaded   = ($entries.Count -gt 0)
        Services = $entries
        Error    = $(If ($entries.Count -gt 0) { '' } Else { 'The IANA RDAP bootstrap registry returned no usable service entries.' })
    }

    $global:SoteriaRdapBootstrap = $memo
    Return $memo
}

Function Resolve-RdapServiceUrl {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string] $Name
    )

    $bootstrap = Get-RdapBootstrapCached

    If (-not $bootstrap.Loaded) {
        Return [PSCustomObject]@{ BaseUrl = $null; MatchedLabelCount = 0; Error = $bootstrap.Error }
    }

    $labels = @(("$Name").Trim().Trim('.').ToLowerInvariant().Split('.'))
    $best = $null

    ForEach ($entry in $bootstrap.Services) {
        If ($entry.LabelCount -gt $labels.Count) { Continue }

        $tail = ($labels[($labels.Count - $entry.LabelCount)..($labels.Count - 1)]) -join '.'

        If ($tail -ne $entry.Entry) { Continue }
        If (($null -ne $best) -and ($entry.LabelCount -le $best.LabelCount)) { Continue }

        $best = $entry
    }

    If ($null -eq $best) {
        Return [PSCustomObject]@{ BaseUrl = $null; MatchedLabelCount = 0; Error = '' }
    }

    Return [PSCustomObject]@{ BaseUrl = $best.BaseUrl; MatchedLabelCount = $best.LabelCount; Error = '' }
}

Function ConvertTo-RdapDate {
    [CmdletBinding()]
    param ($Value)

    If ($null -eq $Value) { Return $null }
    If ($Value -is [datetime]) { Return ([datetime]$Value).ToUniversalTime() }

    $parsed = [datetime]::MinValue

    If ([datetime]::TryParse("$Value", [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind, [ref] $parsed)) {
        If ($parsed.Kind -eq [System.DateTimeKind]::Unspecified) {
            $parsed = [datetime]::SpecifyKind($parsed, [System.DateTimeKind]::Utc)
        }
        Return $parsed.ToUniversalTime()
    }

    Return $null
}

Function ConvertTo-WhoisDate {
    [CmdletBinding()]
    param ($Value)

    $text = ("$Value").Trim()
    If ([string]::IsNullOrWhiteSpace($text)) { Return $null }

    If ($text -match '^(?<head>[^(]+?)\s*\(.*\)\s*$') { $text = $Matches['head'].Trim() }

    $parsed = [datetime]::MinValue

    If ($text -match '^\d{1,2}\.\d{1,2}\.\d{4}$') {
        $dotted = [string[]]@('d.M.yyyy', 'dd.MM.yyyy')
        If ([datetime]::TryParseExact($text, $dotted, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref] $parsed)) {
            Return ([datetime]::SpecifyKind($parsed, [System.DateTimeKind]::Utc))
        }
        Return $null
    }

    $iso = ConvertTo-RdapDate -Value $text
    If ($null -ne $iso) { Return $iso }

    $formats = [string[]]@('dd-MMM-yyyy', 'd-MMM-yyyy', 'dd-MMM-yyyy HH:mm:ss', 'yyyy.MM.dd', 'yyyy/MM/dd', 'yyyyMMdd', 'dd-MM-yyyy')

    If ([datetime]::TryParseExact($text, $formats, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref] $parsed)) {
        Return ([datetime]::SpecifyKind($parsed, [System.DateTimeKind]::Utc))
    }

    Return $null
}

Function Get-WhoisExpirationDate {
    [CmdletBinding()]
    param ([string] $Text)

    $seen = @{}

    ForEach ($line in (("$Text") -split "`n")) {
        $trimmed = ("$line").Trim()
        If ($trimmed -notmatch '^(?<k>[A-Za-z][A-Za-z0-9 ._/\-]*?)\s*[:=]\s*(?<v>\S.*)$') { Continue }

        $key = (($Matches['k']) -replace '[^A-Za-z]', '').ToLowerInvariant()
        If ($script:WhoisExpiryKeys -notcontains $key) { Continue }
        If ($seen.ContainsKey($key)) { Continue }

        $seen[$key] = ("$($Matches['v'])").Trim()
    }

    ForEach ($key in $script:WhoisExpiryKeys) {
        If (-not $seen.ContainsKey($key)) { Continue }
        $date = ConvertTo-WhoisDate -Value $seen[$key]
        If ($null -ne $date) { Return $date }
    }

    Return $null
}

Function Test-WhoisNotFound {
    [CmdletBinding()]
    param ([string] $Text)

    $text = "$Text"

    If ($text -match '(?im)^\s*Status:\s*free\s*$') { Return $true }
    If ($text -match '(?im)^\s*(No match|NOT FOUND|No Data Found|No entries found|No object found|Domain not found|No such domain|Not found)') { Return $true }
    If ($text -match '(?i)(no match for|not found in (the )?database|is available for registration|no data found|no entries found|domain name not known)') { Return $true }

    Return $false
}

Function Invoke-WhoisQuery {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string] $Server,
        [Parameter(Mandatory = $true)]
        [string] $Query
    )

    If ($null -ne $global:SoteriaWhoisTransport) {
        Return (& $global:SoteriaWhoisTransport $Server $Query)
    }

    $client = $null

    Try {
        $client = [System.Net.Sockets.TcpClient]::new()
        $async = $client.BeginConnect($Server, $script:WhoisPort, $null, $null)

        If (-not $async.AsyncWaitHandle.WaitOne($script:WhoisConnectTimeoutMs)) {
            Return [PSCustomObject]@{ Ok = $false; Text = ''; Error = "Timed out connecting to $Server on port $($script:WhoisPort)." }
        }

        $client.EndConnect($async)

        $stream = $client.GetStream()
        $stream.ReadTimeout = $script:WhoisReadTimeoutMs

        $request = [System.Text.Encoding]::ASCII.GetBytes("$Query`r`n")
        $stream.Write($request, 0, $request.Length)
        $stream.Flush()

        $builder = [System.Text.StringBuilder]::new()
        $buffer = New-Object byte[] 4096

        Try {
            While ($true) {
                $read = $stream.Read($buffer, 0, $buffer.Length)
                If ($read -le 0) { Break }
                [void]$builder.Append([System.Text.Encoding]::UTF8.GetString($buffer, 0, $read))
                If ($builder.Length -ge $script:WhoisMaxResponseChars) { Break }
            }
        }
        Catch { }

        If ($builder.Length -eq 0) {
            Return [PSCustomObject]@{ Ok = $false; Text = ''; Error = "$Server returned no data on port $($script:WhoisPort)." }
        }

        Return [PSCustomObject]@{ Ok = $true; Text = $builder.ToString(); Error = '' }
    }
    Catch {
        Return [PSCustomObject]@{ Ok = $false; Text = ''; Error = "$($_.Exception.Message)" }
    }
    Finally {
        If ($null -ne $client) { Try { $client.Close() } Catch { } }
    }
}

Function Get-WhoisServerCached {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string] $Tld
    )

    $stamp = Get-WhoisMemoStamp
    $memo = $global:SoteriaWhoisServers

    If (($null -eq $memo) -or ("$($memo.Stamp)" -ne $stamp)) {
        $memo = [PSCustomObject]@{ Stamp = $stamp; Map = @{} }
        $global:SoteriaWhoisServers = $memo
    }

    $key = ("$Tld").Trim().Trim('.').ToLowerInvariant()
    If ($memo.Map.ContainsKey($key)) { Return $memo.Map[$key] }

    $entry = [PSCustomObject]@{ Server = $null; Error = '' }
    $response = Invoke-WhoisQuery -Server $script:WhoisIanaServer -Query $key

    If (-not $response.Ok) {
        $entry.Error = "The IANA WHOIS service at $($script:WhoisIanaServer) could not be reached on port $($script:WhoisPort): $($response.Error)"
    }
    Else {
        ForEach ($line in (("$($response.Text)") -split "`n")) {
            If (("$line").Trim() -match '^whois:\s*(\S+)\s*$') {
                $entry.Server = $Matches[1]
                Break
            }
        }
    }

    $memo.Map[$key] = $entry
    Return $entry
}

Function Get-RdapRegistrationInfo {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string] $Name
    )

    $queried = ("$Name").Trim().Trim('.').ToLowerInvariant()
    $result = New-DomainRegistrationResult -QueriedName $queried

    If ([string]::IsNullOrWhiteSpace($queried)) {
        $result.Detail = 'The domain name was empty.'
        Return $result
    }

    $service = Resolve-RdapServiceUrl -Name $queried

    If (-not $service.BaseUrl) {
        If ($service.Error) {
            $result.Status = 'LookupFailed'
            $result.Detail = $service.Error
        }
        Else {
            $result.Status = 'NoRegistryService'
            $result.Detail = 'The registry for this top-level domain publishes no RDAP service in the IANA bootstrap registry.'
        }
        Return $result
    }

    $labels = @($queried.Split('.'))
    $floor = $service.MatchedLabelCount + 1
    $base = ("$($service.BaseUrl)").TrimEnd('/')
    $lastStatus = $null
    $lastError = ''

    For ($take = $labels.Count; $take -ge $floor; $take--) {
        $candidate = ($labels[($labels.Count - $take)..($labels.Count - 1)]) -join '.'
        $response = Invoke-RdapRequest -Uri "$base/domain/$candidate"

        If ($response.Ok) {
            $result.RegisteredDomain = $candidate

            $expiry = @($response.Data.events | Where-Object { "$($_.eventAction)" -eq 'expiration' })

            If (-not $expiry.Count) {
                $result.Status = 'NoExpirationPublished'
                $result.Detail = "The registry responded for $candidate over RDAP but publishes no expiration event for it."
                Return $result
            }

            $date = ConvertTo-RdapDate -Value $expiry[0].eventDate

            If ($null -eq $date) {
                $result.Status = 'NoExpirationPublished'
                $result.Detail = "The registry returned an RDAP expiration value for $candidate that could not be parsed as a date: $($expiry[0].eventDate)"
                Return $result
            }

            $result.ExpirationDate = $date
            $result.DaysRemaining = [int][Math]::Floor(($date - [datetime]::UtcNow).TotalDays)
            $result.Status = 'Found'
            $result.Source = 'RDAP'
            Return $result
        }

        $lastStatus = $response.StatusCode
        $lastError = $response.Error

        If (($response.StatusCode -ne 404) -and ($response.StatusCode -ne 400) -and ($response.StatusCode -ne 422)) {
            $result.Status = 'LookupFailed'
            $result.Detail = "The RDAP query for $candidate failed$(If ($response.StatusCode) { " with status $($response.StatusCode)" }): $($response.Error)"
            Return $result
        }
    }

    $result.Status = 'NotRegistered'
    $result.Detail = "No RDAP registration record was returned for $queried or any parent name down to the registry delegation point$(If ($lastStatus) { " (last status $lastStatus)" })."

    If ($lastError -and -not $lastStatus) { $result.Detail = "$($result.Detail) $lastError" }

    Return $result
}

Function Get-WhoisRegistrationInfo {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string] $Name
    )

    $queried = ("$Name").Trim().Trim('.').ToLowerInvariant()
    $result = New-DomainRegistrationResult -QueriedName $queried

    If ([string]::IsNullOrWhiteSpace($queried)) {
        $result.Detail = 'The domain name was empty.'
        Return $result
    }

    $labels = @($queried.Split('.'))

    If ($labels.Count -lt 2) {
        $result.Status = 'NoRegistryService'
        $result.Detail = "$queried is not a registrable domain name."
        Return $result
    }

    $tld = $labels[$labels.Count - 1]
    $service = Get-WhoisServerCached -Tld $tld

    If ($service.Error) {
        $result.Status = 'LookupFailed'
        $result.Detail = $service.Error
        Return $result
    }

    If (-not $service.Server) {
        $result.Status = 'NoRegistryService'
        $result.Detail = "IANA publishes no WHOIS server for the .$tld registry, so there is no keyless public source for its registration expiration dates."
        Return $result
    }

    For ($take = $labels.Count; $take -ge 2; $take--) {
        $candidate = ($labels[($labels.Count - $take)..($labels.Count - 1)]) -join '.'
        $response = Invoke-WhoisQuery -Server $service.Server -Query $candidate

        If (-not $response.Ok) {
            $result.Status = 'LookupFailed'
            $result.Detail = "The WHOIS query for $candidate against $($service.Server) failed: $($response.Error)"
            Return $result
        }

        $date = Get-WhoisExpirationDate -Text $response.Text

        If ($null -ne $date) {
            $result.RegisteredDomain = $candidate
            $result.ExpirationDate = $date
            $result.DaysRemaining = [int][Math]::Floor(($date - [datetime]::UtcNow).TotalDays)
            $result.Status = 'Found'
            $result.Source = 'WHOIS'
            Return $result
        }

        If (-not (Test-WhoisNotFound -Text $response.Text)) {
            $result.RegisteredDomain = $candidate
            $result.Status = 'NoExpirationPublished'
            $result.Detail = "The .$tld registry responded for $candidate over WHOIS but publishes no registration expiration date."
            Return $result
        }
    }

    $result.Status = 'NotRegistered'
    $result.Detail = "The .$tld registry returned no WHOIS registration record for $queried or any parent name."

    Return $result
}

Function Get-DomainRegistrationInfo {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string] $Name
    )

    $rdap = Get-RdapRegistrationInfo -Name $Name

    If (($rdap.Status -eq 'Found') -or ($rdap.Status -eq 'NotRegistered')) { Return $rdap }

    $whois = Get-WhoisRegistrationInfo -Name $Name

    If ($whois.Status -eq 'Found') { Return $whois }

    $rdapRank = [int]$script:RegistrationStatusRank["$($rdap.Status)"]
    $whoisRank = [int]$script:RegistrationStatusRank["$($whois.Status)"]

    $best = If ($whoisRank -gt $rdapRank) { $whois } Else { $rdap }

    $best.Detail = (@("$($rdap.Detail)", "$($whois.Detail)") | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) -join ' '

    Return $best
}
