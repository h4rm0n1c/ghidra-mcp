#!/bin/sh
# Rebuild the committed fixtures. Requires gcc with x86-64 support.
set -eu
cd "$(dirname "$0")"
# Retpoline build (indirect calls through __x86_indirect_thunk_*), as in the Linux kernel.
gcc -O1 -fno-inline -fno-pic -mcmodel=kernel -mindirect-branch=thunk-extern -c fixture.c -o fixture_x86_64_retpoline.o
# Plain indirect calls (call [reg + disp]).
gcc -O1 -fno-inline -fno-pic -c fixture.c -o fixture_x86_64.o
sha256sum fixture_x86_64_retpoline.o fixture_x86_64.o > SHA256SUMS
