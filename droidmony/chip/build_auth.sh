#!/bin/sh
# Runs inside the container (chip/build.sh): PIN storage and user authentication as software (OpenHarmony drivers_peripheral), in place of the vendor libraries that call the secure world.
# usage: build_auth.sh user_auth|pin_auth
cd /src; T=build/chip/src; P=$T/drivers_peripheral/$1/hdi_service; O=/tmp/$1; mkdir -p $O; rm -f $O/*.o $O/*.err
CF="--target=aarch64-linux-ohos -march=armv8-a -mno-outline-atomics -O2 -fPIC -fno-stack-protector -ffunction-sections -fdata-sections -w -Wno-c++11-narrowing -include chip/inc/hdf_types.h -DOPENSSL_SUPPRESS_DEPRECATED"
INC="-Ichip/inc -I$T/third_party_bounds_checking_function/include -I$T/hiviewdfx_hilog/interfaces/native/innerkits/include -I$T/commonlibrary_c_utils/base/include -I$T/drivers_hdf_core/interfaces/inner_api/hdi -I$T/drivers_hdf_core/interfaces/inner_api/utils -I$T/drivers_hdf_core/interfaces/inner_api/osal/shared -Ibuild/chip/gen -Ibuild/chip/gen/$1"
for d in $(find $P $T/drivers_peripheral/$1/common -name '*.h' | xargs -n1 dirname | sort -u); do INC="$INC -I$d"; done
CXX="-nostdinc++ -isystem build/chip/libcxx-inc -isystem $T/libcxx/include -std=c++17 -D_LIBCPP_HAS_NO_VENDOR_AVAILABILITY_ANNOTATIONS -D_LIBCPP_DISABLE_AVAILABILITY"
S="$(find $P -name '*.c' -o -name '*.cpp' | grep -v 'driver.cpp\|token_key.c') $(ls chip/$1_*.c 2>/dev/null)"
export CF INC O CXX; echo $S | tr ' ' '\n' | xargs -P 12 -I{} sh -c 'b=$(basename {} | tr . _); case {} in *.cpp) X="$CXX"; C=clang++;; *) X=; C=clang;; esac; $C $CF $X -isystem /usr/include $INC -c {} -o $O/$b.o 2>$O/$b.err || { echo "FAIL {}"; grep -m3 error $O/$b.err; }'
printf 'static const char n[]="N4OHOS7RefBaseE"; extern void*_ZTVN10__cxxabiv117__class_type_infoE[]; __attribute__((visibility("hidden"))) const void*_ZTIN4OHOS7RefBaseE[2]={(void*)(_ZTVN10__cxxabiv117__class_type_infoE+2),n};\n' > $O/ti.c; clang $CF -c $O/ti.c -o $O/ti.o # the system's libutils has no type information
L=/firmware; D=build/chip; case $1 in user_auth) N=libuser_auth_interface_service_4.1.z.so; G=UserAuthInterfaceImplGetInstance;; *) N=libpin_auth_interface_service_3.0.z.so; G=PinAuthInterfaceImplGetInstance;; esac
echo "{ global: $G; local: *; };" > $O/ver
ld.lld -shared -soname $N --version-script $O/ver --gc-sections --eh-frame-hdr --no-undefined --allow-shlib-undefined -z max-page-size=4096 $O/*.o $X $L/libcrypto_openssl.z.so $L/libsec_shared.z.so $L/libutils.z.so $L/libc++.so $L/libbegetutil.z.so $L/libhilog.so $L/ld-musl-aarch64.so.1 -o $O/$N 2>&1 | grep -E 'error|undefined' | sort | uniq -c | sort -rn | head -30; ls -la $O/$N && cp $O/$N $D/$N
