#!/bin/bash
# fetch.sh: the public OpenHarmony sources (the commits in chip/sources.txt; REF=master takes the newest instead, and the patch may then need care) the software security chip is built from, into build/chip/src, with the changes of chip/msh.patch; LLVM's C++ headers beside them. What is there already stays.
set -e; cd "$(dirname "$0")/.."; P=$PWD/chip/msh.patch P2=$PWD/chip/sources.txt; mkdir -p build/chip/src build/chip/libcxx-inc; cp chip/inc/__config_site build/chip/libcxx-inc/; cd build/chip/src; N=
for r in security_huks drivers_peripheral drivers_interface drivers_hdf_core commonlibrary_c_utils hiviewdfx_hilog third_party_bounds_checking_function useriam_user_auth_framework; do [ -d $r ] || { N="$N $r"; ( curl -fsSL https://codeload.github.com/openharmony/$r/tar.gz/${REF:-$(awk -v r=$r '$1 == r { print $2 }' "$P2")} | tar xz && mv $r-* $r ) & }; done
[ -d libcxx ] || { curl -fsSL https://github.com/llvm/llvm-project/releases/download/llvmorg-15.0.7/libcxx-15.0.7.src.tar.xz | tar xJ && mv libcxx-15.0.7.src libcxx; } & wait
grep '^+++ b/' "$P" | cut -c7- | while read -r f; do case " $N " in *" ${f%%/*} "*) LC_ALL=C sed -i.crlf $'s/\r$//' "$f"; rm "$f.crlf";; esac; done
for r in $N; do case $r in security_huks|drivers_peripheral) awk -v r="$r/" '/^--- a\//{on=index($0,"--- a/" r)==1} on' "$P" | patch -p1;; esac; done; echo "sources ready:${N:- nothing new}"
