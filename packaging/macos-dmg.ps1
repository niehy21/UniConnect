#requires -Version 7.4
# Cross-package an existing, signed app on Windows. Only the app and a
# /Applications link go into the read-only image. This script never signs code.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$App,
    [Parameter(Mandatory)][string]$Output,
    [string]$SevenZip = "$env:ProgramFiles\7-Zip\7z.exe"
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path $root '.cpp-build\dmgtools'
$bundle = Get-Item -LiteralPath $App -Force
$outputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
if (!$bundle.PSIsContainer -or $bundle.Name -cne 'UniConnect.app' -or
    ($bundle.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Expected an ordinary UniConnect.app directory.' }
if ([IO.Path]::GetExtension($outputPath) -ne '.dmg' -or
    $outputPath.StartsWith($bundle.FullName + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Choose a .dmg output outside the signed app.'
}
if (Test-Path -LiteralPath $outputPath) {
    $target = Get-Item -LiteralPath $outputPath -Force
    if ($target.PSIsContainer -or ($target.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The DMG output must be an ordinary file.'
    }
}
$SevenZip = (Get-Item -LiteralPath $SevenZip).FullName
$executables = 'Contents\MacOS\UniConnect','Contents\MacOS\UniConnectTunnel'
$required = $executables + @('Contents\Info.plist','Contents\_CodeSignature\CodeResources')
$prefix = 'UniConnect\UniConnect.app'
$modes = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
$modes['UniConnect'] = 'drwxr-xr-x'
$modes['UniConnect\Applications'] = 'lrwxrwxrwx'
$modes[$prefix] = 'drwxr-xr-x'
$hashes = @{}
foreach ($item in Get-ChildItem -LiteralPath $bundle.FullName -Force -Recurse) {
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Unexpected link in bundle: $item" }
    $part = [IO.Path]::GetRelativePath($bundle.FullName, $item.FullName)
    $key = "$prefix\$part"
    if ($item.PSIsContainer) {
        $modes[$key] = 'drwxr-xr-x'
    } else {
        $modes[$key] = if ($part -cin $executables) { '-rwxr-xr-x' } else { '-rw-r--r--' }
        $hashes[$key] = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
    }
}
foreach ($part in $required) {
    if (!$modes.ContainsKey("$prefix\$part") -or !$hashes.ContainsKey("$prefix\$part")) { throw "Missing $part" }
}

# Pin the Windows host toolchain and the two dependency-free packages from
# https://github.com/leaanthony/dmg/tree/3d3581c3dfa3 (MIT). No module downloads.
function Get-ToolArchive([string]$Name, [string]$Url, [string]$Digest) {
    $path = Join-Path $work $Name
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) {
        & curl.exe --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --retry 2 --max-time 300 --output "$path.part" $Url
        if ($LASTEXITCODE -or (Get-FileHash -LiteralPath "$path.part").Hash -ne $Digest) {
            throw "Download or verification failed for $Name"
        }
        Move-Item -LiteralPath "$path.part" -Destination $path
    }
    if ((Get-FileHash -LiteralPath $path).Hash -ne $Digest) { throw "Cached archive does not match $Name" }
    return $path
}

[void][IO.Directory]::CreateDirectory($work)
$goZip = Get-ToolArchive 'go1.26.12.windows-amd64.zip' 'https://go.dev/dl/go1.26.12.windows-amd64.zip' '9C7CCEFACCC9865CC5493FB02F6EDDC053D45ACBC6E86F30AB6C400613D7FCF4'
$libZip = Get-ToolArchive 'dmg-3d3581c3dfa3.zip' 'https://codeload.github.com/leaanthony/dmg/zip/3d3581c3dfa3' '595E937C70BD9EDDBB5997D70763CB0CBE638D3A1AC28AA0C199F7D05CECA66F'
$compiler = Join-Path $work 'go\bin\go.exe'
if (!(Test-Path -LiteralPath $compiler -PathType Leaf)) {
    & tar.exe -xf $goZip -C $work
    if ($LASTEXITCODE) { throw 'Could not extract the host toolchain.' }
}
if ((Get-FileHash -LiteralPath $compiler).Hash -ne 'A8FAD7A4F4D426B19D6B2E6DEF4F2B244F1829AABFC68C80EA315E59F6210665') {
    throw 'Unexpected host compiler.'
}
# Use a unique scratch directory. Never mix code or files from prior images.
$job = Join-Path $work ([guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($job)
$src = Join-Path $job 'dmg-3d3581c3dfa3'
$tool = Join-Path $job 'makedmg.exe'
$staged = Join-Path $job 'UniConnect.dmg'
$check = Join-Path $job 'extracted'
& tar.exe -xf $libZip -C $job 'dmg-3d3581c3dfa3/hfsplus' 'dmg-3d3581c3dfa3/udif' 'dmg-3d3581c3dfa3/LICENSE'
if ($LASTEXITCODE) { throw 'Could not extract the pinned DMG writer.' }
[IO.File]::WriteAllText("$src\go.mod", "module github.com/leaanthony/dmg" + [Environment]::NewLine + "go 1.24.0" + [Environment]::NewLine)
[IO.File]::WriteAllText("$src\package.go", @'
// Host-only bridge to the pinned HFS+ and UDIF writer packages.
package main

import (
    "log"
    "os"
    "path/filepath"

    "github.com/leaanthony/dmg/hfsplus"
    "github.com/leaanthony/dmg/udif"
)

func readTree(root, path string) *hfsplus.Entry {
    src := filepath.Join(root, path)
    info, err := os.Lstat(src)
    if err != nil { log.Fatal(err) }
    e := &hfsplus.Entry{Name: info.Name()}
    switch {
    case info.IsDir():
        e.Kind, e.Mode = hfsplus.KindDir, 0755
        items, err := os.ReadDir(src)
        if err != nil { log.Fatal(err) }
        for _, item := range items {
            e.Children = append(e.Children, readTree(root, filepath.Join(path, item.Name())))
        }
    case info.Mode().IsRegular():
        e.Kind, e.Mode = hfsplus.KindFile, 0644
        switch filepath.ToSlash(path) {
        case "Contents/MacOS/UniConnect", "Contents/MacOS/UniConnectTunnel":
            e.Mode = 0755
        }
        e.Data, err = os.ReadFile(src)
        if err != nil { log.Fatal(err) }
    default:
        log.Fatalf("unexpected file in app bundle: %s", src)
    }
    return e
}

func main() {
    if len(os.Args) != 3 { log.Fatal("expected app and output paths") }
    app := readTree(os.Args[1], "")
    if app.Name != "UniConnect.app" { log.Fatal("unexpected app name") }
    stamp, err := os.Stat(filepath.Join(os.Args[1], "Contents", "Info.plist"))
    if err != nil { log.Fatal(err) }
    volume := &hfsplus.Volume{
        Name: "UniConnect", CreatedAt: stamp.ModTime(),
        Children: []*hfsplus.Entry{
            app,
            {Name: "Applications", Kind: hfsplus.KindSymlink, Target: "/Applications", Mode: 0777},
        },
    }
    image, err := hfsplus.Build(volume)
    if err != nil { log.Fatal(err) }
    file, err := os.Create(os.Args[2])
    if err != nil { log.Fatal(err) }
    if err := udif.Build(file, image, "whole disk (Apple_HFS : 0)"); err != nil { log.Fatal(err) }
    if err := file.Close(); err != nil { log.Fatal(err) }
}
'@)

# Scope compiler paths, caches and options to this child process.
$build = [Diagnostics.ProcessStartInfo]::new($compiler, 'build -trimpath -buildvcs=false -o ..\makedmg.exe package.go')
$build.UseShellExecute = $false
$build.CreateNoWindow = $true
$build.WorkingDirectory = $src
$settings = @{
    TEMP=$work; TMP=$work; GOTMPDIR=$work; GOPATH="$work\gopath"; GOCACHE="$work\cache"
    GOENV='off'; GOWORK='off'; GOTOOLCHAIN='local'; GOPROXY='off'; CGO_ENABLED='0'
    GOFLAGS=''; GOOS='windows'; GOARCH='amd64'; GOROOT="$work\go"; GOTELEMETRY='off'
}
foreach ($key in $settings.Keys) { $build.Environment[$key] = $settings[$key] }
$process = [Diagnostics.Process]::Start($build)
try {
    $process.WaitForExit()
    if ($process.ExitCode) { throw 'The host DMG writer did not build.' }
} finally { $process.Dispose() }
& $tool $bundle.FullName $staged
if ($LASTEXITCODE) { throw 'Cannot build the UDIF image.' }

# Check the outer CRCs, Unix metadata, symlink and every signed file with
# an independent reader before replacing an existing image.
& $SevenZip t -tDmg $staged | Out-Null
if ($LASTEXITCODE) { throw 'UDIF checksum test failed.' }
& $SevenZip t $staged | Out-Null
if ($LASTEXITCODE) { throw 'HFS+ integrity test failed.' }
$listing = & $SevenZip l -slt $staged
if ($LASTEXITCODE -or 'Type = Dmg' -notin $listing -or 'Method = HFS+' -notin $listing) { throw 'Expected HFS+ in a UDIF image.' }
$entry = ''
foreach ($line in $listing) {
    if ($line -match '^Path = (.+)$') { $entry = $Matches[1] }
    if ($line -match '^Mode = (.+)$') {
        if (!$modes.ContainsKey($entry) -or $modes[$entry] -cne $Matches[1]) { throw "Unexpected path or mode: $entry" }
        [void]$modes.Remove($entry)
    }
}
if ($modes.Count) { throw "Missing HFS+ entries: $($modes.Keys -join ', ')" }
$link = & $SevenZip x -so $staged 'UniConnect\Applications'
if ($LASTEXITCODE -or $link -cne '/Applications') { throw 'Applications symlink test failed.' }
& $SevenZip x -y "-o$check" $staged "$prefix\*" | Out-Null
if ($LASTEXITCODE) { throw 'Cannot extract the app for verification.' }
foreach ($entry in $hashes.Keys) {
    if ((Get-FileHash -LiteralPath (Join-Path $check $entry)).Hash -ne $hashes[$entry]) { throw "DMG changed $entry" }
}
[void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($outputPath))
Copy-Item -LiteralPath $staged -Destination $outputPath -Force
if ((Get-FileHash -LiteralPath $staged).Hash -ne (Get-FileHash -LiteralPath $outputPath).Hash) { throw 'Published DMG mismatch.' }
Write-Host "UDIF and HFS+ verified, $($hashes.Count) files match the app, modes and /Applications symlink verified."
Get-Item -LiteralPath $outputPath | Select-Object FullName,Length
