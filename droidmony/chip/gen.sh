#!/bin/sh
# Runs inside the container (chip/build.sh): builds OpenHarmony's hdi-gen and generates the C++ headers of the two interfaces from their public .idl files.
cd /src/build/chip/src; G=drivers_hdf_core/framework/tools/hdi-gen; O=/src/build/chip/gen; mkdir -p $O /tmp/hg; set -e
if [ ! -x /tmp/hdi-gen ]; then for f in third_party_bounds_checking_function/src/*.c; do echo $f; done | xargs -P 12 -I{} sh -c 'gcc -O1 -w -Ithird_party_bounds_checking_function/include -c {} -o /tmp/hg/$(basename {}).o'
  find $G -name '*.cpp' -not -path '*/test/*' | xargs -P 20 -I{} sh -c 'g++ -O1 -std=c++17 -w -include cstdint -include cstring -I'$G' -Ithird_party_bounds_checking_function/include -c {} -o /tmp/hg/$(echo {} | tr / _).o'; g++ /tmp/hg/*.o -o /tmp/hdi-gen; fi

cd /src/build/chip/src/drivers_interface; for p in user_auth/v4_1 user_auth/v4_0 pin_auth/v3_0; do for i in $p/*.idl; do /tmp/hdi-gen -c $i -d $O -r ohos.hdi:. -m passthrough -l cpp || /tmp/hdi-gen -c $i -d $O -r ohos.hdi:./ ; done; done; find $O -name '*.h' | wc -l
