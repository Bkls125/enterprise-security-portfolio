param(
    [Parameter(Mandatory)]
    [guid]$WorkspaceId,
    [Parameter(Mandatory)]
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$')]
    [string]$Computer,
    [Parameter(Mandatory)]
    [string]$OutputCsv
)

$ErrorActionPreference = 'Stop'
$query = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'security-event-export.kql') -Raw
$query = $query.Replace('// | where Computer =~ "your-dc.example.test"', ('| where Computer =~ "{0}"' -f $Computer))
$body = @{ query = $query } | ConvertTo-Json -Compress
$requestFile = [System.IO.Path]::GetTempFileName()

try {
    [System.IO.File]::WriteAllText($requestFile, $body)
    $url = "https://api.loganalytics.azure.com/v1/workspaces/$WorkspaceId/query"
    $responseJson = az rest --method post --url $url --resource https://api.loganalytics.io `
        --headers 'Content-Type=application/json' --body "@$requestFile" --only-show-errors --output json
    if ($LASTEXITCODE -ne 0) {
        throw 'Azure Log Analytics query failed. Check the Azure CLI login and workspace access.'
    }
    $response = ($responseJson -join "`n") | ConvertFrom-Json
    if ($response.error) {
        throw "Log Analytics returned $($response.error.code)."
    }
    $table = $response.tables[0]
    if ($null -eq $table -or $table.rows.Count -eq 0) {
        throw 'No matches in the export window. Check the computer name and the Sentinel health query.'
    }

    $events = foreach ($row in $table.rows) {
        $event = [ordered]@{}
        for ($index = 0; $index -lt $table.columns.Count; $index++) {
            $value = $row[$index]
            if ($value -is [datetime] -or $value -is [datetimeoffset]) {
                $value = $value.ToUniversalTime().ToString('o')
            }
            $event[$table.columns[$index].name] = $value
        }
        [pscustomobject]$event
    }
    $events | Export-Csv -LiteralPath $OutputCsv -NoTypeInformation -NoClobber -Encoding UTF8
    Write-Output "Exported $($events.Count) Windows Security events."
}
finally {
    Remove-Item -LiteralPath $requestFile
}
