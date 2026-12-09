param(
    [ValidateRange(1, 8760)]
    [int]$Hours = 24,
    [ValidateNotNullOrEmpty()]
    [string]$Output = "security-events.csv",
    [switch]$IncludeMessage
)

# Collect only from systems you are authorized to inspect.
# Event messages may contain sensitive account and process information.
# Export metadata by default; opt in to message content only when necessary.
$start = (Get-Date).AddHours(-$Hours)
$ids = 4624,4625,4634,4648,4672,4688,4720,4722,4723,4724,4725,4726,4732,4733,4740,4768,4769,4771,4776

try {
    $events = @(Get-WinEvent -FilterHashtable @{LogName='Security'; StartTime=$start; Id=$ids} -ErrorAction Stop)
}
catch {
    if ($_.FullyQualifiedErrorId -eq 'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand') {
        $events = @()
    }
    else {
        Write-Error "Security event query failed: $($_.Exception.Message)" -ErrorAction Continue
        exit 2
    }
}

if ($events.Count -eq 0) {
    Write-Host "No matching security events found. No export written."
    exit 0
}

try {
    $columns = @('TimeCreated', 'Id', 'LevelDisplayName', 'MachineName', 'RecordId', 'ProviderName')
    if ($IncludeMessage) {
        $columns += 'Message'
    }
    # CSV fields may contain attacker-controlled text. Neutralize spreadsheet formulas.
    # This changes the exported representation, not the original event log.
    $events | Select-Object -Property $columns | ForEach-Object {
        foreach ($column in $columns) {
            $value = $_.$column
            if ($value -is [string] -and $value -match '^(?:[\s\p{Cc}\p{Cf}]*[=+@-]|[\t\r\n])') {
                $_.$column = "'" + $value
            }
        }
        $_
    } |
        Export-Csv -LiteralPath $Output -NoTypeInformation -Encoding UTF8 -NoClobber -ErrorAction Stop
}
catch {
    Write-Error "Security event export failed: $($_.Exception.Message)" -ErrorAction Continue
    exit 2
}

Write-Host "Exported $($events.Count) security events to $Output"
exit 0
