# Windows x64 C++ client and MSI. Run from PowerShell 7.
[CmdletBinding()]
param(
    [switch]$Test,
    [switch]$TestUI,
    [switch]$SkipInstaller,
    [switch]$VersionedExe,
    [string]$WintunZip,
    [string]$Archives = (Join-Path $PSScriptRoot 'build/.cpp/archives')
)
$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath $PSScriptRoot
try {
    $target = g++.exe -dumpmachine
    if ($LASTEXITCODE -or $target -ne 'x86_64-w64-mingw32') { throw 'Use x64 MinGW-w64 GCC.' }
    $stage = Join-Path $PSScriptRoot 'build/.cpp'
    $obj = Join-Path $stage 'obj'
    $cpp = Join-Path $PSScriptRoot 'src/cpp'
    $mb = Join-Path $stage 'mbedtls-2.28.10'
    $lw = Join-Path $stage 'lwip-STABLE-2_2_1_RELEASE/src'
    $zl = Join-Path $stage 'zlib-1.3.1'
    New-Item -ItemType Directory -Path $obj,$Archives -Force | Out-Null

    function Expand-ECSource([string]$Name,[string]$Url,[string]$Digest) {
        $file = Join-Path $Archives $Name
        if ($Name -eq 'wintun.zip' -and $WintunZip) {
            $file = (Resolve-Path -LiteralPath $WintunZip).ProviderPath
        } elseif (!(Test-Path -LiteralPath $file)) {
            curl.exe --fail --location --silent --show-error --retry 2 --max-time 180 $Url --output "$file.part"
            if ($LASTEXITCODE) { throw "Download failed: $Name" }
            if ((Get-FileHash -LiteralPath "$file.part").Hash -ne $Digest) { throw "Unexpected archive: $Name" }
            Move-Item -LiteralPath "$file.part" -Destination $file
        }
        if ((Get-FileHash -LiteralPath $file).Hash -ne $Digest) { throw "Unexpected archive: $Name" }
        tar.exe -xf $file -C $stage
        if ($LASTEXITCODE) { throw "Extraction failed: $Name" }
    }
    Expand-ECSource 'lwip.tar.gz' 'https://codeload.github.com/lwip-tcpip/lwip/tar.gz/refs/tags/STABLE-2_2_1_RELEASE' 'CE0B7461C0AD9602C376F0BF07C5EB7253B48C7BF66F011C6BF3E2A96731C539'
    Expand-ECSource 'zlib.tar.gz' 'https://zlib.net/fossils/zlib-1.3.1.tar.gz' '9A93B2B7DFDAC77CEBA5A558A580E74667DD6FEDE4585B91EEFB60F03B72DF23'
    Expand-ECSource 'mbedtls.tar.gz' 'https://codeload.github.com/Mbed-TLS/mbedtls/tar.gz/refs/tags/v2.28.10' '0F2E0525903A89AE1D39CE439D858BE66933BDA54C5B6102B72A29ED8FE7C088'
    Expand-ECSource 'wintun.zip' 'https://www.wintun.net/builds/wintun-0.14.1.zip' '07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51'

    $dll = Join-Path $stage 'wintun/bin/amd64/wintun.dll'
    if ((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash -ne 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE') {throw 'Incorrect Wintun DLL'}
    $dest = [IO.File]::Create("$obj\wintun.dll.gz")
    try {
        $zip = [IO.Compression.GZipStream]::new($dest, [IO.Compression.CompressionLevel]::Optimal)
        try {
            $payload = [IO.File]::ReadAllBytes($dll)
            $zip.Write($payload,0,$payload.Length)
        } finally { $zip.Dispose() }
    } finally { $dest.Dispose() }
    windres.exe -F pe-x86-64 -I src/assets -I "$obj" -I "$stage\wintun" -i src/assets/app.rc -O coff -o "$obj\assets.o"
    if ($LASTEXITCODE){ throw 'Windows resources failed to build.' }

    $flags = @('-Oz','-flto','-fno-ident','-ffunction-sections','-fdata-sections',
        '-D_WIN32_WINNT=0x0A00','-DNOMINMAX','-DUNICODE','-D_UNICODE',
        "-I$cpp","-I$lw/include","-I$zl","-I$mb/include")
    $cxxFlags = $flags + @('-std=c++17','-fno-exceptions','-fno-rtti','-Wall','-Wextra',
                           '-flto-partition=none')
    $libs = @('-static','-s','-Wl,--gc-sections','-lws2_32','-lxmllite','-lshlwapi','-liphlpapi',
              '-luser32','-lcomctl32','-lgdi32','-ladvapi32','-lshell32','-lole32','-loleaut32','-lbcrypt','-lcrypt32')
    $tlsSources = 'platform ctr_drbg aes arc4 asn1parse asn1write bignum cipher_wrap cipher constant_time ecdh ecdsa ecp_curves ecp gcm md md5 oid pk_wrap pk pkparse platform_util rsa_internal rsa sha1 sha256 sha512 ssl_ciphersuites ssl_cli ssl_msg ssl_tls x509_crt x509'.Split(' ')
    $sources = [ordered]@{
        lwip = @("$lw/core", 'init def inet_chksum ip mem memp netif pbuf stats sys tcp tcp_in tcp_out timeouts ipv4/ip4 ipv4/ip4_addr ipv4/icmp'.Split(' '))
        zlib = @($zl, 'inflate inftrees inffast zutil adler32 crc32'.Split(' '))
        tls  = @("$mb/library", $tlsSources)
    }
    $objects = @()
    foreach ($key in $sources.Keys) {
        $folder, $files = $sources[$key]
        $extra = @()
        if ($key -eq 'tls') { $extra = @('-include',"$cpp/tls_config.h") }
        foreach ($name in $files) {
            $out = Join-Path $obj ($key+'_'+$name.Replace('/','_')+'.o')
            gcc.exe @flags @extra -std=c11 -c "$folder/$name.c" -o $out
            if ($LASTEXITCODE) { throw "Compilation failed: $name" }
            $objects += $out
        }
    }

    $client = ('driver login resources proxy transport session univpn cswm'.Split(' ') |
        ForEach-Object { "src/cpp/$_.cpp" })
    if ($Test) {
        # Test executables neither need nor request administrative privileges.
        windres.exe -F pe-x86-64 -D EC_TEST -I src/assets -I "$obj" -I "$stage\wintun" -i src/assets/app.rc -O coff -o "$obj/test-assets.o"
        if ($LASTEXITCODE) { throw 'Failed to compile test resources.' }
        $tests = @("$cpp/tests/main.cpp") + (Get-ChildItem -LiteralPath $cpp -Filter '*_test.cpp').FullName
        g++.exe @cxxFlags -DEC_TEST @tests @client "$obj/test-assets.o" @objects @libs -o "$stage/tests.exe"
        if ($LASTEXITCODE) { throw 'Failed to build tests.' }
        & "$stage/tests.exe"
        if ($LASTEXITCODE) { throw 'Native tests failed.' }
        # Build a separate loopback-only fixture. Its upstream test keys and
        # server modules are never linked into the client.
        $testFlags=@('-Os','-D_WIN32_WINNT=0x0A00','-DNOMINMAX','-DMBEDTLS_SSL_SRV_C',
                     '-DMBEDTLS_CERTS_C','-include',"$cpp/tls_config.h","-I$mb/include")
        $fixture = @()
        foreach ($name in ($tlsSources + @('ssl_srv','certs'))) {
            $out = "$obj/gateway_$name.o"
            gcc.exe @testFlags -std=c11 -c "$mb/library/$name.c" -o $out
            if ($LASTEXITCODE) { throw "Building gateway fixture failed: $name" }
            $fixture += $out
        }
        g++.exe @testFlags -std=c++17 -fno-exceptions -fno-rtti -static "$cpp/tests/gateway.cpp" @fixture -lws2_32 -lbcrypt -o "$stage/gateway.exe"
        if ($LASTEXITCODE) { throw 'Failed to link test gateway.' }
        $paired = @('uni-multi','uni-overlap','uni-mixed')
        $modes = @('socks','tun','partial','timeout')
        $modes += @('uni-tun','uni-socks','uni-reject','uni-retry') + $paired
        $modes += @('uni-legacy','uni-legacy-reject','uni-auto','uni-auto-empty')
        foreach ($mode in $modes) {
            Write-Output "Testing loopback session: $mode"
            $srv=Start-Process -FilePath "$stage/gateway.exe" -ArgumentList $mode -WindowStyle Hidden -PassThru -RedirectStandardOutput "$stage/gateway.port" -RedirectStandardError "$stage/gateway.err"
            try {
                for($i=0;$i -lt 100;$i++) {
                    Start-Sleep -Milliseconds 50
                    $port = Get-Content -LiteralPath "$stage/gateway.port" -TotalCount 1
                    if ($port -or $srv.HasExited) { break }
                }
                $pattern = if ($mode -in $paired) { '^\d+,\d+$' } else { '^\d+$' }
                if ($port -notmatch $pattern) { throw 'No port from test gateway' }
                & "$stage/tests.exe" $port $mode
                if ($LASTEXITCODE -or !$srv.WaitForExit(15000) -or $srv.ExitCode -ne 0) { throw 'Loopback gateway test failed.' }
            } finally {
                if (!$srv.HasExited) { $srv.Kill(); $srv.WaitForExit() }
                Get-Content -LiteralPath "$stage/gateway.err"
            }
        }
    }

    if ($TestUI) {
        # A separate hidden test window uses only dummy credentials and a
        # unique temporary INI file. No real VPN or saved settings.
        g++.exe @cxxFlags "$cpp/tests/settings.cpp" @libs -o "$stage/test-ui.exe"
        if ($LASTEXITCODE) { throw 'Failed to build UI tests.' }
        & "$stage/test-ui.exe"
        if ($LASTEXITCODE) { throw 'UI tests failed.' }
    }

    g++.exe @cxxFlags -mwindows src/ui_windows.cpp src/tun_windows.cpp src/cpp/startup.cpp @client "$obj/assets.o" @objects @libs -o "$stage/UniConnect.exe"
    if ($LASTEXITCODE) { throw 'Failed to build GUI.' }

    $dist = 'build'
    $base = 'UniConnect'
    $exe = "$dist/$base.exe"
    $packageDir = $dist
    if ($VersionedExe) {
        # Leave an active portable connection alone. Keep the original
        # executable name inside the ZIP and the MSI.
        $version = (Get-Item -LiteralPath "$stage/UniConnect.exe").VersionInfo.ProductVersion
        $exe = "$dist/$base-v$version.exe"
        $packageDir = Join-Path $stage 'release'
        New-Item -ItemType Directory -Path $packageDir -Force | Out-Null
    }
    Copy-Item -LiteralPath "$stage/UniConnect.exe" -Destination $exe -Force
    $files = @($exe)
    $notices = [ordered]@{
        Wintun = "$stage/wintun/LICENSE.txt"
        lwIP = "$lw/../COPYING"
        zlib = "$zl/LICENSE"
        UniVPN = "$PSScriptRoot/src/licenses/UniVPN-LICENSE.txt"
        MbedTLS = "$mb/LICENSE"
    }
    foreach ($name in $notices.Keys) {
        $dest = "$dist/$name-LICENSE.txt"
        Copy-Item -LiteralPath $notices[$name] -Destination $dest -Force
        if ($packageDir -ne $dist) { Copy-Item -LiteralPath $dest -Destination $packageDir -Force }
        $files += $dest
    }
    if ($packageDir -ne $dist) {
        Copy-Item -LiteralPath $exe -Destination "$packageDir/$base.exe" -Force
        $files[0] = "$packageDir/$base.exe"
    }
    $zipFile = "$dist/$base-Windows-x64.zip"
    Compress-Archive -LiteralPath $files -DestinationPath $zipFile -CompressionLevel Optimal -Force
    Get-Item -LiteralPath $exe,$zipFile | Select-Object FullName,Length
    if (!$SkipInstaller) {
        & "$PSScriptRoot/packaging/build-msi.ps1" -BuildDirectory $packageDir
        if ($packageDir -ne $dist) {
            Copy-Item -LiteralPath "$packageDir/UniConnect-Setup-x64.msi" -Destination $dist -Force
        }
    }
} finally {
    Pop-Location
}
