param(
    [string]$BaseUrl = "http://127.0.0.1:8000",
    [string]$ApiKey = "replace-with-your-key"
)

$uri = "$BaseUrl/honeypot"
$bodyPath = Join-Path $PSScriptRoot "..\\sample_payload.json"
$body = Get-Content $bodyPath -Raw

Write-Host "POST $uri"
$response = Invoke-RestMethod -Method Post -Uri $uri -Headers @{ "x-api-key" = $ApiKey } -ContentType "application/json" -Body $body
$response | ConvertTo-Json -Depth 10
