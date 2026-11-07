"""Fixed Windows read queries. No discovered executable or task is ever run."""

EVENT_LABELS = {
    1000: "Scan started", 1001: "Scan finished", 1002: "Scan stopped",
    1005: "Scan failed", 1116: "Threat detected", 1117: "Threat action recorded",
    1118: "Threat action failed", 1119: "Critical threat action failure",
    2000: "Security intelligence updated", 2001: "Security intelligence update failed",
    3002: "Real-time protection failure", 3007: "Real-time protection recovered",
    5000: "Real-time protection enabled", 5001: "Real-time protection disabled",
}

SCRIPTS = {
    "defender_activity": r'''
$since=[DateTime]::Now.AddDays(-7)
$events=@()
try {
    $events=@(Microsoft.PowerShell.Diagnostics\Get-WinEvent -FilterHashtable @{
        LogName='Microsoft-Windows-Windows Defender/Operational';
        Id=1000,1001,1002,1005,1116,1117,1118,1119,2000,2001,3002,3007,5000,5001;
        StartTime=$since} -MaxEvents 501 -ErrorAction Stop)
} catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
}
$rows=@($events | Microsoft.PowerShell.Utility\Select-Object -First 500 | Microsoft.PowerShell.Core\ForEach-Object {
    $event=$_; $xml=[xml]$event.ToXml(); $fields=@{}
    foreach($d in $xml.Event.EventData.Data) { $fields[[string]$d.Name]=[string]$d.'#text' }
    [PSCustomObject]@{Id=$event.Id; Provider=$event.ProviderName; RecordId=$event.RecordId;
        Time=$event.TimeCreated.ToUniversalTime().ToString('o'); Fields=$fields}
})
@{Rows=$rows; Truncated=($events.Count -gt 500); Since=$since.ToUniversalTime().ToString('o')} |
    Microsoft.PowerShell.Utility\ConvertTo-Json -Depth 7 -Compress
''',
    "firewall_rules": r'''
$rules=@(NetSecurity\Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop |
    Microsoft.PowerShell.Utility\Select-Object -First 2001)
$rows=@($rules | Microsoft.PowerShell.Utility\Select-Object -First 2000 | Microsoft.PowerShell.Core\ForEach-Object {
    $rule=$_
    $app=$rule | NetSecurity\Get-NetFirewallApplicationFilter -ErrorAction Stop
    $port=$rule | NetSecurity\Get-NetFirewallPortFilter -ErrorAction Stop
    $address=$rule | NetSecurity\Get-NetFirewallAddressFilter -ErrorAction Stop
    $service=$rule | NetSecurity\Get-NetFirewallServiceFilter -ErrorAction Stop
    [PSCustomObject]@{Name=$rule.Name; DisplayName=$rule.DisplayName; Enabled=[string]$rule.Enabled;
        Direction=[string]$rule.Direction; Action=[string]$rule.Action; Profile=[string]$rule.Profile;
        Program=$app.Program; Service=$service.Service; Protocol=[string]$port.Protocol;
        LocalPort=@($port.LocalPort); RemotePort=@($port.RemotePort);
        LocalAddress=@($address.LocalAddress); RemoteAddress=@($address.RemoteAddress);
        PolicySource=$rule.PolicyStoreSource; PolicySourceType=[string]$rule.PolicyStoreSourceType}
})
@{Rows=$rows; Truncated=($rules.Count -gt 2000)} | Microsoft.PowerShell.Utility\ConvertTo-Json -Depth 6 -Compress
''',
    "scheduled_tasks": r'''
$tasks=@(ScheduledTasks\Get-ScheduledTask -ErrorAction Stop | Microsoft.PowerShell.Utility\Select-Object -First 2001)
$rows=@($tasks | Microsoft.PowerShell.Utility\Select-Object -First 2000 | Microsoft.PowerShell.Core\ForEach-Object {
    [PSCustomObject]@{Name=($_.TaskPath+$_.TaskName); State=[string]$_.State; Enabled=$_.Settings.Enabled;
        User=$_.Principal.UserId; RunLevel=[string]$_.Principal.RunLevel;
        Actions=@($_.Actions | Microsoft.PowerShell.Core\ForEach-Object {
            @{Type=$_.CimClass.CimClassName; Execute=$_.Execute; Arguments=$_.Arguments;
              WorkingDirectory=$_.WorkingDirectory; ClassId=$_.ClassId}});
        Triggers=@($_.Triggers | Microsoft.PowerShell.Core\ForEach-Object {
            @{Type=$_.CimClass.CimClassName; Enabled=$_.Enabled; StartBoundary=$_.StartBoundary}})}
})
@{Rows=$rows; Truncated=($tasks.Count -gt 2000)} | Microsoft.PowerShell.Utility\ConvertTo-Json -Depth 8 -Compress
''',
    "services": r'''
$services=@(CimCmdlets\Get-CimInstance -ClassName Win32_Service -ErrorAction Stop |
    Microsoft.PowerShell.Utility\Select-Object -First 2001)
$rows=@($services | Microsoft.PowerShell.Utility\Select-Object -First 2000 Name,DisplayName,PathName,StartMode,State,StartName,ProcessId)
@{Rows=$rows; Truncated=($services.Count -gt 2000)} | Microsoft.PowerShell.Utility\ConvertTo-Json -Depth 5 -Compress
''',
    "lsa_boot": r'''
$boot=(CimCmdlets\Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
if ($null -eq $boot) { throw 'Boot time unavailable.' }
$events=@()
try {
    $events=@(Microsoft.PowerShell.Diagnostics\Get-WinEvent -FilterHashtable @{
        LogName='System'; ProviderName='Microsoft-Windows-Wininit'; Id=12; StartTime=$boot
    } -MaxEvents 10 -ErrorAction Stop)
} catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
$rows=@($events | Microsoft.PowerShell.Core\ForEach-Object {
    $e=$_; $xml=[xml]$e.ToXml(); $level=$null
    foreach($d in $xml.Event.EventData.Data) { if ($d.Name -eq 'Level') { $level=[string]$d.'#text' } }
    @{Provider=$e.ProviderName; Id=$e.Id; Level=$level; RecordId=$e.RecordId;
      Time=$e.TimeCreated.ToUniversalTime().ToString('o')}
})
@{BootTime=$boot.ToUniversalTime().ToString('o'); ObservedAt=[DateTime]::UtcNow.ToString('o'); Rows=$rows} |
    Microsoft.PowerShell.Utility\ConvertTo-Json -Depth 5 -Compress
''',
}
