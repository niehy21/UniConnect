#requires -Version 7.1
# Windows staging helper for local, ad-hoc, single-architecture macOS builds.
# No signing identity, Apple account, timestamp server or notarization is used.
# For Zig/ld64, pass -Wl,-headerpad,0x1000 when linking each executable to
# leave room for LC_CODE_SIGNATURE on targets that do not emit it by default.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$App,
    [switch]$VerifyOnly
)
$ErrorActionPreference = 'Stop'
$bundle = Get-Item -LiteralPath $App
if (!$bundle.PSIsContainer -or $bundle.Name -cne 'UniConnect.app') { throw 'Expected UniConnect.app.' }
$contents = Join-Path $bundle.FullName 'Contents'
$main = Join-Path $contents 'MacOS/UniConnect'
$helper = Join-Path $contents 'MacOS/UniConnectTunnel'
$plist = Join-Path $contents 'Info.plist'
$resources = Join-Path $contents '_CodeSignature/CodeResources'
$hasHelper = Test-Path -LiteralPath $helper -PathType Leaf

# Release assets from https://github.com/indygreg/apple-platform-rs/releases/tag/apple-codesign/0.29.0
# Verify the published Windows x64 ZIP and pin the extracted program on every invocation.
function Get-SigningTool {
    $cache = Join-Path (Split-Path -Parent $PSScriptRoot) '.cpp-build/signtools'
    $exe = Join-Path $cache 'rcodesign.exe'
    if (!(Test-Path -LiteralPath $exe)) {
        New-Item -ItemType Directory -Path $cache -Force | Out-Null
        $archive = Join-Path $cache 'apple-codesign-0.29.0-x86_64-pc-windows-msvc.zip'
        $url = 'https://api.github.com/repos/indygreg/apple-platform-rs/releases/assets/209933459'
        curl.exe --fail -LsS --header 'Accept: application/octet-stream' --max-time 180 --retry 2 $url -o $archive
        if ($LASTEXITCODE -or (Get-FileHash -LiteralPath $archive).Hash -ne
            '54BB500E2DA7A8DE02FCAE0F331D1CAC6E6D7173B4281042FF9C528BA3159AAA') {
            throw 'rcodesign download or archive verification failed.'
        }
        $zip = [IO.Compression.ZipFile]::OpenRead($archive)
        try {
            $file = $zip.GetEntry('apple-codesign-0.29.0-x86_64-pc-windows-msvc/rcodesign.exe')
            [IO.Compression.ZipFileExtensions]::ExtractToFile($file,$exe,$false)
        } finally { $zip.Dispose() }
    }
    if ((Get-FileHash -LiteralPath $exe).Hash -ne '4763D9E8A66A01A5CFF91AD77071EC8A7032F2EBD103BA78FCCDDAB397BB5DEA') {
        throw 'rcodesign.exe failed its SHA-256 check.'
    }
    return $exe
}

# The upstream verifier expects a CMS signature. An ad-hoc signature has an
# empty CMS wrapper. Validate the embedded SHA-256 CodeDirectory directly,
# including each signed page, the requirements, Info.plist and CodeResources.
function Read-BigEndian32([byte[]]$Bytes,[int]$Offset) {
    [Net.IPAddress]::NetworkToHostOrder([BitConverter]::ToInt32($Bytes,$Offset))
}

function Test-CodeDirectory([string]$Path,[string]$Identifier,[bool]$IsMain) {
    $data = [IO.File]::ReadAllBytes($Path)
    if ([BitConverter]::ToInt32($data,0) -ne 0xfeedfacf -or [BitConverter]::ToInt32($data,12) -ne 2) {
        throw "Expected a 64-bit Mach-O executable at $Path."
    }
    $arch = switch ([BitConverter]::ToInt32($data,4)) {
        0x0100000c { 'arm64' }
        0x01000007 { 'x86_64' }
        default { throw 'Unrecognized CPU type.' }
    }
    $command = 32
    $limit = 32 + [BitConverter]::ToInt32($data,20)
    $sig = 0
    while ($command -lt $limit) {
        $length = [BitConverter]::ToInt32($data,$command+4)
        if ($length -lt 8 -or $command+$length -gt $limit) { throw 'Invalid Mach-O command.' }
        if ([BitConverter]::ToInt32($data,$command) -eq 0x1d) {
            $sig = [BitConverter]::ToInt32($data,$command+8)
            $capacity = [BitConverter]::ToInt32($data,$command+12)
        }
        $command += $length
    }
    if ($sig -lt $limit -or $sig+$capacity -ne $data.Length -or
        (Read-BigEndian32 $data $sig) -ne 0xfade0cc0) { throw 'Invalid signature location.' }
    $end = $sig + (Read-BigEndian32 $data ($sig+4))
    $count = Read-BigEndian32 $data ($sig+8)
    if ($end -gt $data.Length -or $count -lt 2 -or $count -gt 3) { throw 'Unexpected signature structure.' }
    $slots = @{}
    for ($i=0; $i -lt $count; $i++) {
        $index = $sig + 12 + 8*$i
        $slot = Read-BigEndian32 $data $index
        $offset = $sig + (Read-BigEndian32 $data ($index+4))
        $size = Read-BigEndian32 $data ($offset+4)
        if ($offset -lt $sig+12+8*$count -or $size -lt 8 -or $offset+$size -gt $end -or
            $slots.ContainsKey($slot) -or $slot -notin 0,2,65536) { throw 'Unexpected signature slot.' }
        $slots[$slot] = $offset
    }
    $cd = $slots[0]
    $req = $slots[2]
    if (!$cd -or !$req -or (Read-BigEndian32 $data $cd) -ne 0xfade0c02 -or
        (Read-BigEndian32 $data $req) -ne 0xfade0c01 -or
        !((Read-BigEndian32 $data ($cd+12)) -band 2) -or
        $data[$cd+36] -ne 32 -or $data[$cd+37] -ne 2) { throw 'Expected an ad-hoc SHA-256 signature.' }
    $cdSize = Read-BigEndian32 $data ($cd+4)
    $hash = $cd + (Read-BigEndian32 $data ($cd+16))
    $id = $cd + (Read-BigEndian32 $data ($cd+20))
    $special = Read-BigEndian32 $data ($cd+24)
    $pages = Read-BigEndian32 $data ($cd+28)
    $pageSize = 1 -shl $data[$cd+39]
    if ((Read-BigEndian32 $data ($cd+32)) -ne $sig -or $pages -ne [Math]::Ceiling($sig/$pageSize) -or
        $hash+32*$pages -ne $cd+$cdSize -or $special -ne $(if ($IsMain) {3} else {2}) -or
        $id -lt $cd+44 -or $id+$Identifier.Length -ge $hash-32*$special -or
        [Text.Encoding]::UTF8.GetString($data,$id,$Identifier.Length) -cne $Identifier -or
        $data[$id+$Identifier.Length] -ne 0) { throw "Invalid code directory for $Identifier." }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $cdhash = [Convert]::ToHexString($sha.ComputeHash($data,$cd,$cdSize))
        for ($i=0; $i -lt $pages; $i++) {
            $pos = $i*$pageSize
            $size = [Math]::Min($sig-$pos,$pageSize)
            $page = [Convert]::ToHexString($sha.ComputeHash($data,$pos,$size))
            if ($page -ne [Convert]::ToHexString($data,$hash+32*$i,32)) { throw "Bad page $i in $Identifier." }
        }
        $requirements = [Convert]::ToHexString($sha.ComputeHash($data,$req,(Read-BigEndian32 $data ($req+4))))
        if ($requirements -ne [Convert]::ToHexString($data,$hash-64,32)) { throw 'Requirements hash mismatch.' }
        if ($IsMain -and ((Get-FileHash -LiteralPath $plist).Hash -ne [Convert]::ToHexString($data,$hash-32,32) -or
            (Get-FileHash -LiteralPath $resources).Hash -ne [Convert]::ToHexString($data,$hash-96,32))) {
            throw 'The bundle metadata or resource envelope changed after signing.'
        }
    } finally { $sha.Dispose() }
    [pscustomobject]@{
        Identifier = $Identifier
        Architecture = $arch
        Mode = '0755'
        CDHash = $cdhash.Substring(0,40)
        CodeDirectorySHA256 = $cdhash
    }
}

function Read-Dict([string]$Path) {
    $document = [xml]::new()
    $document.XmlResolver = $null
    $document.Load($Path)
    $document.SelectSingleNode('/plist/dict')
}
$files = @(Get-ChildItem -LiteralPath $bundle.FullName -Recurse -Force)
if (($bundle.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    ($files | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint })) {
    throw 'Use a staging bundle without links.'
}
$info = Read-Dict $plist
if ($info.SelectSingleNode("key[.='CFBundleIdentifier']/following-sibling::*[1]").InnerText -cne 'org.uniconnect.client' -or
    $info.SelectSingleNode("key[.='CFBundleExecutable']/following-sibling::*[1]").InnerText -cne 'UniConnect' -or
    $info.SelectSingleNode("key[.='CFBundleShortVersionString']/following-sibling::*[1]").InnerText -cne '1.0.0') {
    throw 'Bundle identity or version mismatch.'
}
if (!$VerifyOnly) {
    $rc = Get-SigningTool
    $options = @('-C','/dev/null','sign','--digest','sha256','--timestamp-url','none','--code-signature-flags','runtime')
    if ($hasHelper) {
        # rcodesign on Windows matches bundle-relative settings with backslashes.
        $options += @('--binary-identifier','Contents\MacOS\UniConnectTunnel:org.uniconnect.client.tunnel',
                      '--code-signature-flags','Contents\MacOS\UniConnectTunnel:runtime')
    }
    & $rc @options $bundle.FullName
    if ($LASTEXITCODE) { throw 'Ad-hoc signing failed.' }
}
$client = Test-CodeDirectory $main 'org.uniconnect.client' $true
if ($hasHelper) {
    $service = Test-CodeDirectory $helper 'org.uniconnect.client.tunnel' $false
    if ($service.Architecture -ne $client.Architecture) { throw 'Mixed binary architectures.' }
}

$envelope = (Read-Dict $resources).SelectSingleNode("key[.='files2']/following-sibling::*[1]")
$sealed = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
foreach ($key in $envelope.SelectNodes('key')) {
    $name = $key.InnerText
    $type = if ($name -ceq 'MacOS/UniConnectTunnel') { 'cdhash' } else { 'hash2' }
    $seal = $key.NextSibling.SelectSingleNode("key[.='$type']/following-sibling::*[1]")
    if (!$seal) { throw "Missing resource seal for $name." }
    $sealed.Add($name,[Convert]::ToHexString([Convert]::FromBase64String($seal.InnerText)))
}
foreach ($item in (Get-ChildItem -LiteralPath $bundle.FullName -Force -Recurse -File)) {
    $name = [IO.Path]::GetRelativePath($contents,$item.FullName).Replace('\','/')
    if ($name -cin 'MacOS/UniConnect','Info.plist','_CodeSignature/CodeResources') { continue }
    $actual = if ($name -ceq 'MacOS/UniConnectTunnel') { $service.CDHash } else {
        (Get-FileHash -LiteralPath $item.FullName).Hash
    }
    if (!$sealed.ContainsKey($name) -or $actual -ne $sealed[$name]) { throw "Resource mismatch for $name." }
    [void]$sealed.Remove($name)
}
if ($sealed.Count) { throw 'A signed resource is missing from the bundle.' }

# HFS+/ZIP staging applies 0755 to the executables and directories and 0644
# to the resource files. Never add a manifest to the signed .app afterwards.
$client
if ($hasHelper) { $service }
