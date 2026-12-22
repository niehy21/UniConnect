#!/bin/bash
# Usage: bash build-macos.sh [--test] [--arch arm64|x86_64]
# Both local ad-hoc builds and Developer ID builds use the temporary utun helper.
set -eo pipefail
cd "$(dirname "$0")"
root=$PWD
if [[ $(uname -s) != Darwin ]]; then
    echo "Run this build on macOS 13 or later with Xcode Command Line Tools." >&2
    exit 1
fi
arch=$(uname -m)
testBuild=0
while (( $# )); do
    case $1 in
        --test) testBuild=1 ;;
        --arch) shift; arch=$1 ;;
        *) echo "Unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done
[[ $arch == arm64 || $arch == x86_64 ]] || exit 2
if ((testBuild)) && [[ $arch != "$(uname -m)" ]]; then
    echo "--test runs the selected architecture. Use the native CPU." >&2
    exit 2
fi

sdk=$(xcrun --sdk macosx --show-sdk-path)
cc=$(xcrun --sdk macosx --find clang)
cxx=$(xcrun --sdk macosx --find clang++)
export MACOSX_DEPLOYMENT_TARGET=13.0
dest="$root/build/macos"
cache="$root/build/.mac/archives"
mkdir -p "$dest" "$cache"
work=$(mktemp -d "$root/build/.mac/build.$arch.XXXXXXXX")
cleanup() {
    if [[ -n $gatewayPID ]]; then kill "$gatewayPID" 2>/dev/null || true; fi
    if [[ $work == "$root/build/.mac/build.$arch."* && -d $work && ! -L $work ]]; then
        rm -rf -- "$work"
    fi
}
trap cleanup EXIT
gatewayPID=
mac="$root/src/macos"
cpp="$root/src/cpp"
app="$work/bundle/UniConnect.app"
bin="$app/Contents/MacOS"
res="$app/Contents/Resources"
mkdir -p "$bin" "$res" "$work/obj" "$work/server"
version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$mac/Info.plist")
[[ $version == 1.0.0 ]]

unpack() {
    local path="$cache/$1"
    if [[ ! -f $path ]]; then
        curl -fsSL --retry 2 --connect-timeout 15 --max-time 180 "$2" -o "$work/$1"
        [[ $(shasum -a 256 "$work/$1" | awk '{print $1}') == "$3" ]] || exit 1
        mv "$work/$1" "$path"
    fi
    if [[ $(shasum -a 256 "$path" | awk '{print $1}') != "$3" ]]; then
        echo "Invalid dependency digest: $1" >&2; exit 1
    fi
    tar -xzf "$path" -C "$work"
}
unpack lwip.tar.gz https://codeload.github.com/lwip-tcpip/lwip/tar.gz/refs/tags/STABLE-2_2_1_RELEASE ce0b7461c0ad9602c376f0bf07c5eb7253b48c7bf66f011c6bf3e2a96731c539
unpack mbedtls.tar.gz https://codeload.github.com/Mbed-TLS/mbedtls/tar.gz/refs/tags/v2.28.10 0f2e0525903a89ae1d39ce439d858be66933bda54c5b6102b72a29ed8fe7c088
mb="$work/mbedtls-2.28.10"
lw="$work/lwip-STABLE-2_2_1_RELEASE/src"
common=(-arch "$arch" -isysroot "$sdk" -Oz -fvisibility=hidden -fno-common -flto=thin
        -I"$cpp" -I"$mb/include" -I"$lw/include" -I"$sdk/usr/include/libxml2")
cflags=(-std=c11)
cxxflags=(-std=c++17 -UNDEBUG -fno-exceptions -fno-rtti -Wall -Wextra -fblocks)
link=(-Wl,-dead_strip -Wl,-x)
libs=(-framework CoreFoundation -framework Security -lxml2 -lz)
objc=(-fobjc-arc -framework AppKit -framework ServiceManagement)
tls=(platform ctr_drbg aes arc4 asn1parse asn1write bignum cipher_wrap cipher constant_time
     ecdh ecdsa ecp_curves ecp gcm md md5 oid pk_wrap pk pkparse platform_util rsa_internal
     rsa sha1 sha256 sha512 ssl_ciphersuites ssl_cli ssl_msg ssl_tls x509_crt x509)
lwip=(init def inet_chksum ip mem memp netif pbuf stats sys tcp tcp_in tcp_out timeouts ipv4/ip4 ipv4/ip4_addr ipv4/icmp)
core=(login resources proxy transport univpn cswm)
identity=${UC_SIGN_IDENTITY:--}
identityArgs=(--force --sign "$identity" --options runtime)
if [[ $identity == - ]]; then identityArgs+=(--timestamp=none); fi
echo "Building UniConnect v$version ($arch)"
for name in "${lwip[@]}"; do
    "$cc" "${common[@]}" "${cflags[@]}" -c "$lw/core/$name.c" -o "$work/obj/lw_${name//\//_}.o"
done
for name in "${tls[@]}"; do
    "$cc" "${common[@]}" "${cflags[@]}" -include "$cpp/tls_config.h" -c "$mb/library/$name.c" -o "$work/obj/tls_$name.o"
done
for name in "${core[@]}"; do
    "$cxx" "${common[@]}" "${cxxflags[@]}" -c "$cpp/$name.cpp" -o "$work/obj/$name.o"
done
# Keep the helper independent of AppKit. Only the GUI uses Objective-C ARC.
"$cxx" "${common[@]}" "${cxxflags[@]}" "${link[@]}" "$mac/helper.cpp" -o "$work/UniConnectTunnel"
"$cxx" "${common[@]}" "${cxxflags[@]}" -c "$mac/tun.cpp" -o "$work/tun.o"
"$cxx" "${common[@]}" "${cxxflags[@]}" -c "$cpp/session.cpp" -o "$work/session.o"
"$cxx" "${common[@]}" "${cxxflags[@]}" "${link[@]}" "${objc[@]}" \
    "$mac/ui.mm" "$mac/service.mm" "$work/tun.o" "$work/session.o" "$work"/obj/*.o "${libs[@]}" -o "$bin/UniConnect"

if ((testBuild)); then
    echo "Running configuration, protocol and loopback tests"
    "$cxx" "${common[@]}" "${cxxflags[@]}" -fobjc-arc -framework Foundation \
        -framework Security "$mac/ui_test.mm" -o "$work/ui-test"
    "$work/ui-test"
    # Only the loopback fixture uses accelerated heartbeat intervals.
    for name in univpn cswm; do
        "$cxx" "${common[@]}" "${cxxflags[@]}" -DEC_TEST -c "$cpp/$name.cpp" -o "$work/obj/$name.o"
    done
    serverFlags=(-DMBEDTLS_SSL_SRV_C -DMBEDTLS_CERTS_C -include "$cpp/tls_config.h")
    for name in "${tls[@]}" ssl_srv certs; do
        "$cc" "${common[@]}" "${cflags[@]}" "${serverFlags[@]}" -c "$mb/library/$name.c" -o "$work/server/$name.o"
    done
    "$cxx" "${common[@]}" "${cxxflags[@]}" "${serverFlags[@]}" "$cpp/tests/gateway.cpp" "$work"/server/*.o -o "$work/gateway"
    "$cxx" "${common[@]}" "${cxxflags[@]}" -DEC_TEST "$cpp/tests/main.cpp" "$cpp/session.cpp" \
        "$cpp"/{login,resources,univpn,proxy}_test.cpp "$work"/obj/*.o "$work/server/certs.o" "${libs[@]}" -o "$work/tests"
    "$work/tests"
    for mode in socks tun partial timeout uni-tun uni-socks uni-reject uni-retry uni-multi uni-overlap uni-mixed \
                uni-legacy uni-legacy-reject uni-auto uni-auto-empty; do
        echo "Loopback: $mode"
        : > "$work/port"
        "$work/gateway" "$mode" > "$work/port" &
        gatewayPID=$!
        for ((i=0;i<200;i++)); do
            if [[ -s "$work/port" ]]; then break; fi
            sleep 0.05
        done
        port=$(head -n 1 "$work/port")
        [[ $port =~ ^[0-9]+(,[0-9]+)?$ ]] || { echo "No fixture endpoint" >&2; exit 1; }
        "$work/tests" "$port" "$mode"
        wait "$gatewayPID"
        gatewayPID=
    done
fi

cp "$mac/Info.plist" "$app/Contents/Info.plist"
plutil -lint "$app/Contents/Info.plist"
bash "$mac/icon.sh" src/assets/app.ico "$res/UniConnect.icns"
cp "$mb/LICENSE" "$res/MbedTLS-LICENSE.txt"
cp "$lw/../COPYING" "$res/lwIP-LICENSE.txt"
cp src/licenses/UniVPN-LICENSE.txt "$res/"
cp "$work/UniConnectTunnel" "$bin/"
strip -x "$bin/UniConnectTunnel" "$bin/UniConnect"
codesign "${identityArgs[@]}" --identifier org.uniconnect.client.tunnel "$bin/UniConnectTunnel"
codesign "${identityArgs[@]}" --identifier org.uniconnect.client "$app"
codesign --verify --strict --deep --verbose=2 "$app"
name="UniConnect-v$version-macOS-$arch"
ln -s /Applications "$work/bundle/Applications"
hdiutil create -quiet -volname UniConnect -fs HFS+ -format UDZO -srcfolder "$work/bundle" "$work/$name.dmg"
hdiutil verify "$work/$name.dmg"
mv -f "$work/$name.dmg" "$dest/$name.dmg"
du -sh "$app" "$dest/$name.dmg"
