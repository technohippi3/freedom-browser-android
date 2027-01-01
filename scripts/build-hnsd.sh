#!/usr/bin/env bash
# Build libhnsd.so — hnsd, the Handshake light node (#1478 in
# solardev-xyz/freedom-browser) — for every ABI the app ships.
#
#   scripts/build-hnsd.sh <work dir> [out dir]
#
# The default output dir is swarmnode/src/main/jniLibs, where the
# swarmnode CMake step links libfreedom_hnsd.so (the JNI shim,
# swarmnode/src/main/cpp/hnsd_jni.c) against it and Gradle packages it.
# Without it the app still builds and runs: Handshake names are then looked
# up at the resolvers the user saved.
#
# hnsd keeps the chain of block headers and checks what its peers say about
# a name against it. From there libunbound does the recursive lookup and
# checks the signatures, with OpenSSL. All three are fetched at the pinned
# versions below and linked into the one library, which exports hnsd's
# main() as hnsd_main() and nothing else.
#
# The licence texts come out of the same sources. They go to
# app/licences/bundled/hnsd, which bundled.json refers to and git ignores.
#
# Needs git, curl, make, perl, autoconf, automake, libtool, bison, flex and
# the headers of libexpat, which Unbound's configure asks for and the
# library doesn't use. ANDROID_NDK_ROOT overrides the NDK below.
set -euo pipefail

HNSD_REF=0cb70e565b1b659bf85484e1a445825be306fda1
UNBOUND=1.26.3
UNBOUND_REF=23ce5c3b5d2e28160abe81a5cb9cc2741ca4f5f6
OPENSSL=3.5.10
OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03

work="${1:?usage: $0 <work dir> [out dir]}"
repo="$(cd "$(dirname "$0")/.." && pwd)"
out="${2:-$repo/swarmnode/src/main/jniLibs}"
mkdir -p "$work" "$out"
work="$(cd "$work" && pwd)"
out="$(cd "$out" && pwd)"
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/android-sdk}}"
# The NDK swarmnode pins (ndkVersion in swarmnode/build.gradle.kts).
ndk="${ANDROID_NDK_ROOT:-$sdk/ndk/27.0.12077973}"
bin="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
size="-Os -ffunction-sections -fdata-sections -fPIC"

# The app's licence list names what is built here.
for version in "${HNSD_REF:0:8}" "$UNBOUND" "$OPENSSL"; do
  grep -qF "\"version\": \"$version\"" "$repo/app/licences/bundled.json" ||
    { echo "app/licences/bundled.json has no version $version" >&2; exit 1; }
done

fetch() { # <dir> <repository> <commit>
  [[ -d "$1" ]] && return
  git init -q "$1"
  git -C "$1" fetch -q --depth 1 "$2" "$3"
  git -C "$1" -c advice.detachedHead=false checkout -q FETCH_HEAD
}

# Run a step with its output in a log, which is shown only if it fails.
logged() { # <log> <function>
  (set -e; "$2") > "$1" 2>&1 || { tail -60 "$1" >&2; exit 1; }
}

# The notices in files that a project took from elsewhere: its comments on copyright, but for those that name <own>.
notices() { # <own> <file>...
  local own="$1"
  shift
  awk -v own="$own" '
    FNR == 1 { inside = 0 }
    !inside && /\/\*/ { inside = 1; text = "" }
    inside { text = text $0 "\n" }
    inside && /\*\// {
      inside = 0
      if (tolower(text) ~ /copyright|public domain|license/ && text !~ own) print "\n\n" FILENAME "\n\n" text
    }' "$@"
}

openssl() {
  mkdir -p "$build/openssl" && cd "$build/openssl"
  ANDROID_NDK_ROOT="$ndk" PATH="$bin:$PATH" "$work/openssl-$OPENSSL/Configure" "$openssl_target" \
    -D__ANDROID_API__=30 $size --prefix="$prefix" --libdir=lib \
    no-shared no-tests no-apps no-docs no-dso no-engine no-legacy no-comp no-quic no-dtls no-srp no-psk no-cms \
    no-ts no-ct no-ocsp no-rc2 no-rc4 no-des no-idea no-seed no-camellia no-aria no-bf no-cast no-md4 no-mdc2 \
    no-sm2 no-sm3 no-sm4 no-whirlpool no-rmd160 no-ml-dsa no-ml-kem no-slh-dsa
  ANDROID_NDK_ROOT="$ndk" PATH="$bin:$PATH" make -s -j"$(nproc)" build_libs
  ANDROID_NDK_ROOT="$ndk" PATH="$bin:$PATH" make -s install_dev
  # Android's libc has threads and timers itself.
  for l in pthread rt; do "$AR" rc "$prefix/lib/lib$l.a"; done
}

unbound() {
  cp -r "$work/unbound" "$build/unbound" && cd "$build/unbound"
  CFLAGS="$size" LDFLAGS="-L$prefix/lib" ./configure --host="$host" --prefix="$prefix" \
    --with-libunbound-only --with-ssl="$prefix" --with-libexpat=/usr --enable-static --disable-shared --with-pic \
    --without-libevent --without-pyunbound --without-pythonmodule --disable-flto --disable-gost --disable-dsa --with-pthreads
  make -s -j"$(nproc)"
  make -s install
}

hnsd() {
  cp -r "$work/hnsd" "$build/hnsd" && cd "$build/hnsd"
  ./autogen.sh
  # configure can't run Android code to see that malloc(0) works.
  export ac_cv_func_malloc_0_nonnull=yes ac_cv_func_realloc_0_nonnull=yes
  CFLAGS="$size" LDFLAGS="-L$prefix/lib" LIBS="-lssl -lcrypto" \
    ./configure --host="$host" --with-unbound="$prefix" --disable-shared --with-pic
  # Android ends an x86_64 app that calls epoll_wait(). arm64 has no such call, so there libuv uses epoll_pwait().
  if [[ "$abi" == x86_64 ]]; then
    sed -i 's/static int no_epoll_wait;/static int no_epoll_wait = 1;/' uv/src/unix/linux-core.c
    [[ "$(grep -c 'static int no_epoll_wait = 1;' uv/src/unix/linux-core.c)" == 1 ]]
  fi
  make -s -C uv -j"$(nproc)" CFLAGS="$size -std=gnu89" libuv.la
  make -s -j"$(nproc)" CFLAGS="$size -std=gnu11" libhsk.la
  mkdir program
  for f in cache daemon ns rs rs_worker signals; do
    "$CC" $size -std=gnu11 -DHSK_BUILD -Dmain=hnsd_main -I. -Isrc -Isrc/chacha20 -Isrc/poly1305 -Isrc/secp256k1 \
      -Iuv/include -I"$prefix/include" -c "src/$f.c" -o "program/$f.o"
  done
  echo '{ global: hnsd_main; local: *; };' > exports
  "$CC" -shared -Wl,-soname,libhnsd.so -Wl,--version-script=exports -Wl,--gc-sections -Wl,--no-undefined \
    -Wl,-z,max-page-size=16384 -o libhnsd.so program/*.o .libs/libhsk.a uv/.libs/libuv.a \
    "$prefix/lib/libunbound.a" "$prefix/lib/libssl.a" "$prefix/lib/libcrypto.a"
}

cd "$work"
if [[ ! -d "openssl-$OPENSSL" ]]; then
  curl -fsSL -o openssl.tar.gz "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL/openssl-$OPENSSL.tar.gz"
  echo "$OPENSSL_SHA256  openssl.tar.gz" | sha256sum -c --quiet -
  tar xf openssl.tar.gz
fi
fetch unbound https://github.com/NLnetLabs/unbound.git "$UNBOUND_REF"
fetch hnsd https://github.com/handshake-org/hnsd.git "$HNSD_REF"

for abi in arm64-v8a x86_64; do
  case "$abi" in
    arm64-v8a) host=aarch64-linux-android openssl_target=android-arm64 ;;
    x86_64) host=x86_64-linux-android openssl_target=android-x86_64 ;;
  esac
  build="$work/$abi"
  prefix="$build/prefix"
  rm -rf "$build"
  mkdir -p "$prefix/lib"
  export CC="$bin/${host}30-clang" AR="$bin/llvm-ar" RANLIB="$bin/llvm-ranlib" STRIP="$bin/llvm-strip"
  export NM="$bin/llvm-nm" LD="$bin/ld.lld"
  for step in openssl unbound hnsd; do logged "$work/$abi-$step.log" "$step"; done
  mkdir -p "$out/$abi"
  "$STRIP" -o "$out/$abi/libhnsd.so" "$build/hnsd/libhnsd.so"
  echo "built $out/$abi/libhnsd.so (hnsd ${HNSD_REF:0:8})"
done

texts="$repo/app/licences/bundled/hnsd"
mkdir -p "$texts"
{
  cat hnsd/LICENSE
  notices Handshake hnsd/src/*.c hnsd/src/chacha20/*.c hnsd/src/poly1305/*.c
} > "$texts/hnsd.txt"
{
  cat hnsd/uv/LICENSE
  notices 'Joyent|libuv' hnsd/uv/include/*.h hnsd/uv/src/*.[ch] hnsd/uv/src/unix/*.[ch]
} > "$texts/libuv.txt"
cp hnsd/src/secp256k1/COPYING "$texts/secp256k1.txt"
{
  cat unbound/LICENSE
  notices 'NLnet Labs' unbound/{cachedb,dns64,iterator,libunbound,respip,services,services/cache,sldns,util,util/data,util/storage,validator}/*.c
} > "$texts/unbound.txt"
