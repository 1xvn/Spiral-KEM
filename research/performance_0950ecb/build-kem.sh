#!/usr/bin/env bash
set -euo pipefail
kit=$(dirname "$(realpath "$0")")
src=$(realpath "${1:?candidate source checkout required}")
frodo=$(realpath "${2:?Frodo source checkout required}")
out=$(realpath "${3:?existing output directory required}")
cd "$out"
set -x
gcc -O2 -std=c11 -Wall -Wextra -Werror -fvisibility=hidden \
    -c "$src/native_research/spiral_native.c" -o opt2.o
gcc -O3 -std=gnu11 -fvisibility=hidden -DNIX -D_AMD64_ -D_REFERENCE_ -D_SHAKE128_FOR_A_ \
    -Drandombytes=perf_frodo_randombytes -c "$frodo/FrodoKEM/src/frodo1344.c" -o frodo.o
gcc -O3 -std=gnu11 -fvisibility=hidden -DNIX -D_AMD64_ -D_REFERENCE_ -D_SHAKE128_FOR_A_ \
    -c "$frodo/FrodoKEM/src/util.c" -o util.o
gcc -O3 -std=gnu11 -fvisibility=hidden -c "$frodo/common/sha3/fips202.c" -o fips202.o
gcc -O2 -std=c11 -Wall -Wextra -Werror -I"$src/native_research" -I"$frodo/FrodoKEM/src" \
    "$kit/kem.c" opt2.o frodo.o util.o fips202.o -lcrypto -o kem
