#requires -Version 7.4
# Windows cross build, for use with an existing Zig toolchain, the macOS
# headers and link stubs, and the dependencies unpacked by build-windows.ps1.
[CmdletBinding()]
param(
    [string]$ZigExecutable = "$PSScriptRoot/.cpp-build/zig-x86_64-windows-0.14.1/zig.exe",
    [string]$SdkRoot = "$PSScriptRoot/.cpp-build/mac-sdk/MacOSX15.5.sdk",
    [string]$OutputDirectory = "$PSScriptRoot/build/macos"
)
$ErrorActionPreference='Stop'
$zig=(Resolve-Path -LiteralPath $ZigExecutable).ProviderPath
$sdk=(Resolve-Path -LiteralPath $SdkRoot).ProviderPath
$dist=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$oldGlobal=$env:ZIG_GLOBAL_CACHE_DIR
$oldLocal=$env:ZIG_LOCAL_CACHE_DIR
Push-Location -LiteralPath $PSScriptRoot
try {
    $root=$PSScriptRoot
    $env:ZIG_GLOBAL_CACHE_DIR=Join-Path $root '.cpp-build/zig-cache'
    $env:ZIG_LOCAL_CACHE_DIR=Join-Path $root '.cpp-build/zig-cache-local'
    # Stage a fresh app. Never pick up an old signature or a stray file inside a previous bundle.
    $dir=Join-Path $root ('.cpp-build/mac-dist-'+[guid]::NewGuid().ToString('N'))
    $cpp='src/cpp'
    $mb='build/.cpp/mbedtls-2.28.10'
    $lw='build/.cpp/lwip-STABLE-2_2_1_RELEASE/src'
    foreach($file in "$mb/library/ssl_tls.c","$lw/core/tcp.c","$sdk/System/Library/Frameworks/AppKit.framework/AppKit.tbd","$sdk/usr/include/dns_sd.h"){
        if(!(Test-Path -LiteralPath $file -PathType Leaf)){ throw "Missing macOS build dependency: $file" }
    }
    $inc=@('-isysroot',$sdk,'-isystem',"$sdk/usr/include",'-isystem',"$sdk/usr/include/libxml2",'-iframework',"$sdk/System/Library/Frameworks")
    $cppargs=@('-std=c++17','-Oz','-fno-exceptions','-fno-rtti','-fblocks','-fvisibility=hidden','-Wall','-Wextra',"-I$cpp","-I$mb/include","-I$lw/include")
    foreach($arch in 'aarch64','x86_64'){New-Item -Path "$dir/$arch" -ItemType Directory -Force|Out-Null}
    $batch=@()
    foreach($arch in 'aarch64','x86_64') {
      foreach($name in 'init def inet_chksum ip mem memp netif pbuf stats sys tcp tcp_in tcp_out timeouts ipv4/ip4 ipv4/ip4_addr ipv4/icmp'.Split(' ')) {
          $batch += [pscustomobject]@{arch=$arch; file="$lw/core/$name.c"; type="lw";obj="$dir/$arch/lw_$($name.Replace('/','_')).o"}
      }
      foreach($name in 'platform ctr_drbg aes arc4 asn1parse asn1write bignum cipher_wrap cipher constant_time ecdh ecdsa ecp_curves ecp gcm md md5 oid pk_wrap pk pkparse platform_util rsa_internal rsa sha1 sha256 sha512 ssl_ciphersuites ssl_cli ssl_msg ssl_tls x509_crt x509'.Split(' ')){
          $batch += [pscustomobject]@{arch=$arch;file="$mb/library/$name.c"; type="mb";obj="$dir/$arch/tls_$name.o"}
      }
      foreach($name in 'cswm','login','resources','proxy','session','transport','univpn'){
          $batch += [pscustomobject]@{arch=$arch;file="$cpp/$name.cpp";type="cpp";obj="$dir/$arch/$name.o"}
      }
    }
    $done=$batch|ForEach-Object -Parallel {
        $ErrorActionPreference='Stop'
        $zig=$using:zig
        $incs=$using:inc
        $opt=$using:cppargs
        if ($_.type -eq 'cpp'){
            & $zig c++ -target "$($_.arch)-macos.13.0" @incs @opt -c $_.file -o $_.obj
        } else {
            $tls=if($_.type -eq 'mb'){@('-include','src/cpp/tls_config.h')}else{@()}
            & $zig cc -target "$($_.arch)-macos.13.0" @incs -std=c11 -Oz -fvisibility=hidden -Isrc/cpp "-I$using:mb/include" "-I$using:lw/include" @tls -c $_.file -o $_.obj
        }
        if($LASTEXITCODE){throw "Failed to compile $($_.file)"}
        $_.obj
    } -ThrottleLimit 4
    if($done.Count -ne $batch.Count){throw 'Compilation failed'}
    "Generated $($done.Count) native objects"

    foreach ($arch in 'aarch64','x86_64'){
        $out="$dir/$arch"
        $bin="$out/UniConnect.app/Contents/MacOS"
        New-Item -Type Directory -Path $bin -Force |Out-Null
        & $zig c++ -target "$arch-macos.13.0" @inc @cppargs -s '-Wl,-headerpad,0x1000' src/macos/helper.cpp -o "$bin/UniConnectTunnel"
        if($LASTEXITCODE){throw 'Cannot link helper'}
        & $zig c++ -target "$arch-macos.13.0" @inc @cppargs -c src/macos/tun.cpp -o "$out/tun.o"
        if($LASTEXITCODE){throw "Cannot build tunnel object"}
        foreach($f in "ui","service"){
            & $zig c++ -target "$arch-macos.13.0" @inc @cppargs -fobjc-arc -c "src/macos/$f.mm" -o "$out/$f.o"
            if($LASTEXITCODE){throw "Cannot build $f"}
        }
        $objs=@(($batch | Where-Object arch -eq $arch).obj) + @("$out/ui.o","$out/service.o","$out/tun.o")
        $objs=$objs | Sort-Object
        & $zig c++ -target "$arch-macos.13.0" -s '-Wl,-headerpad,0x1000' '-Wl,-dead_strip' -isysroot "$sdk" "-F$sdk/System/Library/Frameworks" "-L$sdk/usr/lib" @objs -lobjc -lz -lxml2 -framework Foundation -framework AppKit -framework CoreFoundation -framework Security -framework ServiceManagement -o "$bin/UniConnect"
        if($LASTEXITCODE){throw 'Cannot link application'}
        Get-Item -LiteralPath "$bin/UniConnect"|Select-Object Name,Length
    }

    $ico=[IO.File]::ReadAllBytes((Resolve-Path 'src/assets/app.ico').Path)
    $blocks=[Collections.Generic.List[byte]]::new()
    function Add-IconBigEndian([int]$n) { $blocks.AddRange([BitConverter]::GetBytes([Net.IPAddress]::HostToNetworkOrder($n))) }
    $blocks.AddRange([Text.Encoding]::ASCII.GetBytes('icns'))
    Add-IconBigEndian 0
    $types=@{16='icp4';32='icp5';64='icp6';0='ic08'}
    for($i=0;$i -lt [BitConverter]::ToUInt16($ico,4);$i++){
        $off=6+16*$i; $n=[int]$ico[$off]
        if(!$types.ContainsKey($n)){continue}
        $size=[BitConverter]::ToUInt32($ico,$off+8);$start=[BitConverter]::ToUInt32($ico,$off+12)
        if([BitConverter]::ToString($ico,$start,8) -ne '89-50-4E-47-0D-0A-1A-0A'){throw 'Missing PNG'}
        $blocks.AddRange([Text.Encoding]::ASCII.GetBytes($types[$n]))
        Add-IconBigEndian ($size+8)
        $blocks.AddRange([byte[]]$ico[$start..($start+$size-1)])
    }
    $icns=$blocks.ToArray()
    [BitConverter]::GetBytes([Net.IPAddress]::HostToNetworkOrder($icns.Length)).CopyTo($icns,4)
    if($icns.Length -ne 49395){throw "Invalid icon: $($icns.Length)"}
    foreach($a in 'aarch64','x86_64'){
        $label=if ($a -eq 'aarch64'){'arm64'}else{'x86_64'}
        $app="$dir/$a/UniConnect.app"
        $resources="$app/Contents/Resources"
        New-Item -ItemType Directory -Path $resources -Force | Out-Null
        [IO.File]::WriteAllBytes("$resources/UniConnect.icns",$icns)
        Copy-Item -LiteralPath 'src/macos/Info.plist' -Destination "$app/Contents/Info.plist" -Force
        Copy-Item -LiteralPath 'build/.cpp/mbedtls-2.28.10/LICENSE' -Destination "$resources/MbedTLS-LICENSE.txt" -Force
        Copy-Item -LiteralPath 'build/.cpp/lwip-STABLE-2_2_1_RELEASE/COPYING' -Destination "$resources/lwIP-LICENSE.txt" -Force
        Copy-Item -LiteralPath 'src/licenses/UniVPN-LICENSE.txt' -Destination $resources -Force
        & .\packaging\macos-sign.ps1 -App $app | Format-List
        & .\packaging\macos-dmg.ps1 -App $app -Output "$dist/UniConnect-v1.0.0-macOS-$label.dmg"
    }
} finally {
    $env:ZIG_GLOBAL_CACHE_DIR=$oldGlobal
    $env:ZIG_LOCAL_CACHE_DIR=$oldLocal
    Pop-Location
}
