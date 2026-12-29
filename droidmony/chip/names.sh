#!/bin/sh
# names.sh DIR: empty libraries with the names of HarmonyOS' own, for linking the security chip against (chip/build.sh). They hold names only, nothing of a firmware
set -e; cd "$(dirname "$0")/.."; . tools/env.sh; mkdir -p "$1" build/o/names; T=build/o/names
for l in $(grep -v '^#' chip/names.txt | cut -d' ' -f1 | sort -u); do
  awk -v l="$l" 'BEGIN { print ".text" } $1 == l && $2 == "f" { printf ".globl %s\n.type %s,%%function\n%s: ret\n", $3, $3, $3 } $1 == l && $2 == "o" { printf ".data\n.globl %s\n.type %s,%%object\n.size %s,64\n%s: .zero 64\n.text\n", $3, $3, $3, $3 }' chip/names.txt > $T/$l.s
  n=$l; [ $l != ld-musl-aarch64.so.1 ] || n=libc.so; clang -target aarch64-linux-musl -c $T/$l.s -o $T/$l.o; $LINK -shared -soname $n $T/$l.o -o "$1/$l"
done
