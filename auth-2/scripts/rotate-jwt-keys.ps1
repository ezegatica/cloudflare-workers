[CmdletBinding()]
param(
	[ValidateSet('prod', 'local')]
	[string]$Target = 'prod',

	[switch]$InitEncryptionKey,

	[switch]$DryRun
)

$ErrorActionPreference = 'Stop'

$AuthDir = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path (Join-Path $AuthDir 'wrangler.toml'))) {
	throw "Could not find wrangler.toml in $AuthDir"
}

$nodeScript = @'
const { generateKeyPairSync, createHash } = require('crypto');
const { publicKey, privateKey } = generateKeyPairSync('ec', {
  namedCurve: 'prime256v1',
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});
const kid = createHash('sha256')
  .update(publicKey.trim())
  .digest('base64')
  .replace(/\+/g, '-')
  .replace(/\//g, '_')
  .replace(/=+$/, '')
  .slice(0, 16);
console.log(JSON.stringify({ publicKey: publicKey.trim(), privateKey: privateKey.trim(), kid }));
'@

$keysJson = node -e $nodeScript
if ($LASTEXITCODE -ne 0) {
	throw 'Failed to generate P-256 keypair with Node.js'
}
$keys = $keysJson | ConvertFrom-Json

$encKey = $null
if ($InitEncryptionKey) {
	$encKey = (node -e "console.log(require('crypto').randomBytes(32).toString('hex'))").Trim()
	if ($LASTEXITCODE -ne 0 -or -not $encKey) {
		throw 'Failed to generate ENCRYPTION_KEY'
	}
}

Write-Host "Generated ECDSA P-256 (ES256) keypair" -ForegroundColor Cyan
Write-Host "  Target : $Target"
Write-Host "  kid    : $($keys.kid)"
Write-Host "  PubKey :`n$($keys.publicKey)"
if ($InitEncryptionKey) {
	Write-Host "  ENCRYPTION_KEY : generated (64-char hex, hidden)"
}

if ($DryRun) {
	Write-Host "`n[DryRun] No secrets or files were modified." -ForegroundColor Yellow
	exit 0
}

if ($Target -eq 'prod') {
	Push-Location $AuthDir
	try {
		Write-Host "`nUploading PRIVATE_KEY_SECRET to Cloudflare..." -ForegroundColor Cyan
		$keys.privateKey | npx wrangler secret put PRIVATE_KEY_SECRET
		if ($LASTEXITCODE -ne 0) { throw 'wrangler secret put PRIVATE_KEY_SECRET failed' }

		Write-Host "Uploading PUBLIC_KEY to Cloudflare..." -ForegroundColor Cyan
		$keys.publicKey | npx wrangler secret put PUBLIC_KEY
		if ($LASTEXITCODE -ne 0) { throw 'wrangler secret put PUBLIC_KEY failed' }

		if ($InitEncryptionKey) {
			Write-Host "Uploading ENCRYPTION_KEY to Cloudflare..." -ForegroundColor Cyan
			$encKey | npx wrangler secret put ENCRYPTION_KEY
			if ($LASTEXITCODE -ne 0) { throw 'wrangler secret put ENCRYPTION_KEY failed' }
		}
	} finally {
		Pop-Location
	}

	Write-Host "`nVerifying live JWKS at https://sso.eze.net.ar/.well-known/jwks.json ..." -ForegroundColor Cyan
	Start-Sleep -Seconds 2
	$jwks = Invoke-RestMethod -Uri "https://sso.eze.net.ar/.well-known/jwks.json?t=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
	$jwks.keys | Select-Object kty, crv, alg, kid, use | Format-Table -AutoSize
	exit 0
}

# Target = local (.dev.vars)
$devVarsPath = Join-Path $AuthDir '.dev.vars'
$existingLines = @()
if (Test-Path $devVarsPath) {
	$existingLines = Get-Content -Path $devVarsPath
}

$pubEscaped = ($keys.publicKey -replace "`r?`n", '\n')
$privEscaped = ($keys.privateKey -replace "`r?`n", '\n')

$updates = [ordered]@{
	'PUBLIC_KEY'         = "`"$pubEscaped`""
	'PRIVATE_KEY_SECRET' = "`"$privEscaped`""
}
if ($InitEncryptionKey) {
	$updates['ENCRYPTION_KEY'] = $encKey
}

$updatedLines = New-Object System.Collections.Generic.List[string]
$seen = @{}
foreach ($line in $existingLines) {
	$matchedKey = $null
	foreach ($k in $updates.Keys) {
		if ($line -match "^\s*$k\s*=") {
			$matchedKey = $k
			break
		}
	}
	if ($matchedKey) {
		$updatedLines.Add("$matchedKey=$($updates[$matchedKey])")
		$seen[$matchedKey] = $true
	} else {
		$updatedLines.Add($line)
	}
}
foreach ($k in $updates.Keys) {
	if (-not $seen.ContainsKey($k)) {
		$updatedLines.Add("$k=$($updates[$k])")
	}
}

Set-Content -Path $devVarsPath -Value $updatedLines -Encoding UTF8
Write-Host "`nUpdated $devVarsPath successfully." -ForegroundColor Green
