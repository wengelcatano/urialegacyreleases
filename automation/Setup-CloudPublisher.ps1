# One-time migration of Uria Legacy's publisher from the original Windows key
# to GitHub Actions. Requires the original Windows account and an authorized
# token restricted to wengelcatano/urialegacyreleases with Contents and Secrets write.
$ErrorActionPreference = 'Stop'
$Repo = 'wengelcatano/urialegacyreleases'
$Local = Join-Path $env:LOCALAPPDATA 'Uria Legacy'
$Pin = Join-Path $Local 'publisher-public.bin'
$NewPin = Join-Path $Local 'cloud-publisher-public.bin'
$InitialHash = 'ced9d45ab97c28afcef178f35e10a869ddaeefc79a0f0a62f07434478d9e1a62'
$NewHash = '92c7629d0404deb3c63a9433cb267691eb2cab8f05d0070338e048b46cc8f452'
$Temp = Join-Path ([IO.Path]::GetTempPath()) ('UriaCloud-' + [Guid]::NewGuid().ToString('N'))
$Utf8 = [Text.UTF8Encoding]::new($false)
$CloudKey = $null
$OldKey = $null
$OwnedToken = $false
function Call-Gh {
    & gh @args
    if ($LASTEXITCODE -ne 0) { throw 'GitHub command failed. Check the error above; the current launcher trust pin is unchanged.' }
}
function PublisherKey([string]$Name,[bool]$Existing) {
    $Params=[Security.Cryptography.CspParameters]::new(24)
    $Params.KeyContainerName=$Name
    if ($Existing) { $Params.Flags=[Security.Cryptography.CspProviderFlags]::UseExistingKey }
    $Rsa=[Security.Cryptography.RSACryptoServiceProvider]::new(3072,$Params)
    $Rsa.PersistKeyInCsp=$true
    return $Rsa
}
function PublicBlob($Key) {
    $P=$Key.ExportParameters($false)
    $Memory=[IO.MemoryStream]::new()
    $W=[IO.BinaryWriter]::new($Memory)
    try {
        $W.Write([uint32]0x31415352)
        $W.Write([uint32]($P.Modulus.Length*8))
        $W.Write([uint32]$P.Exponent.Length)
        $W.Write([uint32]$P.Modulus.Length)
        $W.Write([uint32]0);$W.Write([uint32]0)
        $W.Write([byte[]]$P.Exponent);$W.Write([byte[]]$P.Modulus);$W.Flush()
        return ,$Memory.ToArray()
    } finally { $W.Dispose();$Memory.Dispose() }
}
function EqualBytes([byte[]]$A,[byte[]]$B) {
    return [Convert]::ToBase64String($A) -ceq [Convert]::ToBase64String($B)
}
function LatestTag {
    return (Call-Gh release view --repo $Repo --json tagName --jq .tagName | Out-String).Trim()
}
function Download-Catalog([string]$Tag) {
    if ($Tag -notmatch '^catalog-[0-9]{6}$') { throw 'Unexpected catalog tag.' }
    $Folder=Join-Path $Temp ([Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $Folder | Out-Null
    Call-Gh release download $Tag --repo $Repo --dir $Folder --pattern catalog.json --pattern catalog.sig | Out-Null
    return [pscustomobject]@{Data=[IO.File]::ReadAllBytes((Join-Path $Folder 'catalog.json')); Signature=[IO.File]::ReadAllBytes((Join-Path $Folder 'catalog.sig')); Path=(Join-Path $Folder 'catalog.json')}
}
function Check-Catalog($Release,$Key,[string]$Tag) {
    $Oid=[Security.Cryptography.CryptoConfig]::MapNameToOID('SHA256')
    if (-not $Key.VerifyData([byte[]]$Release.Data,$Oid,[byte[]]$Release.Signature)) { throw "Catalog signature verification failed ($Tag)." }
    $Catalog=$Utf8.GetString($Release.Data) | ConvertFrom-Json
    if ($Catalog.schema -ne 1 -or $Catalog.repository -cne $Repo -or $Catalog.tag -cne $Tag -or [int]$Catalog.sequence -ne [int]$Tag.Substring(8)) {
        throw 'Catalog identity mismatch.'
    }
    return $Catalog
}
try {
    if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { throw 'GitHub CLI is required.' }
    if (-not (Test-Path -LiteralPath $Pin)) { throw 'Run this on the same Windows account where Uria Legacy was originally configured.' }
    if (Get-Process UriaLegacy -ErrorAction SilentlyContinue) { throw 'Close Uria Legacy before this one-time migration. FL Studio and installed plugins are not modified.' }
    if ((Test-Path -LiteralPath $NewPin) -and (EqualBytes ([IO.File]::ReadAllBytes($Pin)) ([IO.File]::ReadAllBytes($NewPin)))) {
        Write-Host 'Cloud publishing is already activated. Open Uria Legacy and use Check updates.' -ForegroundColor Green
        exit 0
    }
    # Never use a token value as a command-line argument or print it.
    if (-not $env:GH_TOKEN) {
        $env:GH_TOKEN=[Net.NetworkCredential]::new('',(Read-Host 'Enter your GitHub repository token (hidden)' -AsSecureString)).Password
        $OwnedToken=$true
    }
    $Account=(Call-Gh api user --jq .login | Out-String).Trim()
    if ($Account -cne 'wengelcatano') { throw 'Wrong GitHub account.' }
    New-Item -ItemType Directory -Path $Temp | Out-Null
    $OldKey=PublisherKey 'Uria.Legacy.Publisher.wengelcatano.urialegacyreleases.v1' $true
    if (-not (EqualBytes (PublicBlob $OldKey) ([IO.File]::ReadAllBytes($Pin)))) { throw 'Original Windows signing key does not match the launcher pin.' }
    $Tag=LatestTag
    if ($Tag -eq 'catalog-000001') {
        $OldRelease=Download-Catalog $Tag
        $null=Check-Catalog $OldRelease $OldKey $Tag
        if ((Get-FileHash -LiteralPath $OldRelease.Path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $InitialHash) {
            throw 'The original catalog changed. Stop and contact the developer.'
        }
    } elseif ($Tag -ne 'catalog-000002') { throw 'Unexpected latest release. Stop and contact the developer.' }

    Write-Host 'One-time setup: GitHub Actions will automatically sign and publish future approved packages.' -ForegroundColor Cyan
    Write-Host 'A new signing key will be stored as an encrypted GitHub Actions secret, not in the public repository.'
    Write-Host 'PULSIX 1.1.0 will be the first automatic publication. Installed VST3 files will not be touched.'
    if ((Read-Host 'Type ENABLE to authorize cloud publishing').Trim() -ine 'ENABLE') { Write-Host 'Cancelled.'; exit 0 }

    # A named key makes an interrupted setup resumable. It is exportable only
    # so that gh can encrypt and deliver its XML to GitHub's Actions secret.
    $CloudKey=PublisherKey 'Uria.Legacy.CloudPublisher.wengelcatano.urialegacyreleases.v1' $false
    $Blob=PublicBlob $CloudKey
    if (Test-Path -LiteralPath $NewPin) {
        if (-not (EqualBytes $Blob ([IO.File]::ReadAllBytes($NewPin)))) { throw 'Pending cloud signing key mismatch.' }
    } else { [IO.File]::WriteAllBytes($NewPin,[byte[]]$Blob) }

    if ($Tag -eq 'catalog-000001') {
        Write-Host 'Registering encrypted signing key in GitHub Actions ...'
        $Secret=$CloudKey.ToXmlString($true)
        try {
            $Secret | & gh secret set URIA_PUBLISHER_RSA_XML --repo $Repo
            if ($LASTEXITCODE -ne 0) { throw 'Could not set Actions secret. Give the existing fine-grained token repository permission Secrets: Read and write, then retry.' }
        } finally { Remove-Variable Secret -ErrorAction SilentlyContinue }
        # Trigger only the known bootstrap request. The release job runs on the
        # remote GitHub-hosted runner and signs the catalog with the new key.
        $Req=@'
{
  "schema": 1,
  "repository": "wengelcatano/urialegacyreleases",
  "base_sequence": 1,
  "packages": [{"path":"staged/pulsix-1.1.0.ulpk.gz","size":795382,"sha256":"92c7629d0404deb3c63a9433cb267691eb2cab8f05d0070338e048b46cc8f452"}]
}
'@
        $Content=[Convert]::ToBase64String($Utf8.GetBytes($Req))
        # Read known request file if a previous attempt already triggered the workflow.
        $Tree=(Call-Gh api "repos/$Repo/git/trees/main?recursive=1" | Out-String | ConvertFrom-Json)
        if ($Tree.truncated) { throw 'Repository tree is unexpectedly large; cannot safely inspect the request.' }
        $Existing=@($Tree.tree | Where-Object { $_.path -ceq 'publish/request.json' })
        if ($Existing.Count -eq 0) {
            Call-Gh api --method PUT "repos/$Repo/contents/publish/request.json" -f 'message=Authorize first automatic release: PULSIX 1.1.0' -f "content=$Content" --silent
        } else {
            Write-Host 'A request already exists; waiting for its GitHub Actions run.'
        }
        Write-Host 'Waiting for the remote signed catalog...'
        for ($i=0;$i -lt 48;$i++) {
            Start-Sleep -Seconds 5
            $Tag=LatestTag
            if ($Tag -eq 'catalog-000002') { break }
            if ($Tag -ne 'catalog-000001') { throw 'Unexpected catalog sequence while waiting.' }
            if ($i%6 -eq 5) { Write-Host 'Still waiting for GitHub Actions...' }
        }
        if ($Tag -ne 'catalog-000002') { throw 'Automatic release did not complete in time. Check the Actions run; the original launcher pin remains unchanged.' }
    }
    $Release=Download-Catalog $Tag
    $New=Check-Catalog $Release $CloudKey $Tag
    $Product=@($New.products | Where-Object { $_.id -ceq 'pulsix' -and $_.version -ceq '1.1.0' -and $_.sha256 -ceq $NewHash })
    if ($Product.Count -ne 1) { throw 'The expected PULSIX update is missing from the signed catalog.' }

    # Preserve the original key and old verified cache. Existing launcher v1.1
    # verifies only one pin, so the old-key cache must be archived before changing it.
    $Backup=Join-Path $Local ('CloudMigrationBackup-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $Backup | Out-Null
    Copy-Item -LiteralPath $Pin -Destination (Join-Path $Backup 'publisher-public.bin')
    $Online=Join-Path $Local 'Online'
    $ArchivedOnline=Join-Path $Backup 'Online'
    $TmpPin=Join-Path $Local ('publisher-' + [Guid]::NewGuid().ToString('N') + '.tmp')
    [IO.File]::WriteAllBytes($TmpPin,[byte[]]$Blob)
    try {
        if (Test-Path -LiteralPath $Online) { Move-Item -LiteralPath $Online -Destination $ArchivedOnline }
        [IO.File]::Replace($TmpPin,$Pin,(Join-Path $Backup 'publisher-public-replaced.bin'))
    } catch {
        if ((Test-Path -LiteralPath $ArchivedOnline) -and -not (Test-Path -LiteralPath $Online)) { Move-Item -LiteralPath $ArchivedOnline -Destination $Online }
        throw
    } finally {
        if(Test-Path -LiteralPath $TmpPin){Remove-Item -LiteralPath $TmpPin -Force}
    }
    Write-Host ''
    Write-Host 'SUCCESS: Automatic cloud publishing enabled. PULSIX 1.1.0 is published.' -ForegroundColor Green
    Write-Host 'Open Uria Legacy and click Check updates. Future releases will no longer need this script.'
    Write-Host "Original trust pin and cache backup: $Backup"
    Write-Host 'Keep the local recovery signing key in this Windows profile; never export or share it.'
} catch {
    Write-Host ''
    Write-Host $_.Exception.Message -ForegroundColor Red
    exit 1
} finally {
    if ($OldKey) { $OldKey.Dispose() }
    if ($CloudKey) { $CloudKey.Dispose() }
    if (Test-Path -LiteralPath $Temp) { Remove-Item -LiteralPath $Temp -Recurse -Force }
    if ($OwnedToken) { Remove-Item Env:GH_TOKEN -ErrorAction SilentlyContinue }
}
