# cross.sh: how Mesa is compiled for HarmonyOS, as meson wants to be told ($W/cross.ini). Sourced by mesa.sh and by drivers/mali/mali.sh, with R the repository, S the headers, W the folder to build in, LLD and OC the tools.
# PKG and PKGDIR name pkg-config and the libraries built for HarmonyOS that it may find; without them it finds none
CXXDIR=$(ls -d "$S"/include/c++/* | head -1); CXXARCH=$(dirname "$(ls -d "$CXXDIR"/*/bits/c++config.h | head -1)"); CXXARCH=$(dirname "$CXXARCH")
C="'-nostdinc','-isystem','$S/cl','-isystem','$S/include','-mno-outline-atomics','-D_GNU_SOURCE','-Wno-everything','-DMSH_OHOS','-DVK_USE_PLATFORM_OHOS'"; X="'-nostdinc','-nostdinc++','-isystem','$CXXDIR','-isystem','$CXXARCH','-isystem','$S/cl','-isystem','$S/include','-mno-outline-atomics','-D_GNU_SOURCE','-Wno-everything','-DMSH_OHOS','-DVK_USE_PLATFORM_OHOS'"
L="'-nostdlib','--ld-path=$W/bin/ld.lld','-L$W/lib','-L$S/lib','-lcxxshim','-lcxxgl','-lc','-Wl,-z,max-page-size=16384','-Wl,--undefined-version','-Wl,--build-id=sha1','-Wl,--error-limit=0'"
cat > "$W/cross.ini" <<I
[binaries]
c = ['/usr/bin/clang','-target','aarch64-linux-musl']
cpp = ['/usr/bin/clang++','-target','aarch64-linux-musl']
ar = '$W/bin/gnuar'
strip = '$OC'
pkg-config = '${PKG:-false}'
[properties]
pkg_config_libdir = ['${PKGDIR:-/nonexistent}']
[built-in options]
c_args = [$C]
cpp_args = [$X]
c_link_args = [$L]
cpp_link_args = [$L]
[host_machine]
system = 'linux'
cpu_family = 'aarch64'
cpu = 'armv8'
endian = 'little'
I
# the few functions of the C++ library the driver needs, so that it depends on nothing but HarmonyOS' C library
for x in cxx:cxxshim cxx_gl:cxxgl; do clang++ -target aarch64-linux-musl -nostdinc -nostdinc++ -isystem "$CXXDIR" -isystem "$CXXARCH" -isystem "$S/cl" -isystem "$S/include" -mno-outline-atomics -O2 -fPIC -fno-exceptions -fno-rtti -fvisibility=hidden -std=c++20 -Wno-everything -D_GNU_SOURCE -c "$R/drivers/mesa/${x%:*}.cc" -o "$W/lib/${x%:*}.o"; "$W/bin/gnuar" csr "$W/lib/lib${x#*:}.a" "$W/lib/${x%:*}.o"; done
