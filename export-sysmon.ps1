param([int]$Limit=5000,[string]$OutputFile="argus-events.jsonl")
$ErrorActionPreference="Stop"
$fields=@('UtcTime','ProcessGuid','ProcessId','Image','ParentImage','ParentProcessGuid','DestinationIp','DestinationPort','Protocol','QueryName','TargetFilename')
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1,3,5,11,22} -MaxEvents $Limit | ForEach-Object {
  $row=@{Computer=$_.MachineName; EventID=$_.Id}
  $xml=[xml]$_.ToXml()
  foreach ($item in $xml.Event.EventData.Data) {
    if ($fields -contains $item.Name) { $row[$item.Name]=$item.InnerText }
  }
  $row | ConvertTo-Json -Compress
} | Set-Content -Encoding UTF8 -LiteralPath $OutputFile
