#!/usr/bin/env bash
#
# mayhem/build.sh — build Process-Dump's fuzz harnesses and its PE test suite on Linux.
#
# Process-Dump is a Windows-only MSVC project (pd.sln). Its PE parser and module reconstruction
# (pd/pe_header.cpp + export_list/pe_imports/hash/pe_hash_database/module_list/simple) are portable
# C++ over Win32 types, so they are compiled unchanged against mayhem/shim/ — a small windows.h
# shim with the PE structures at their Windows layout, CRT helpers, and failing stubs for the
# live-process APIs (OpenProcess, ReadProcessMemory, ...), which have nothing to attach to on Linux.
#   -fms-extensions  MSVC intrinsics (_rotl/_rotl64) and pointer-to-DWORD casts the code uses
#   -Wno-register    hash.cpp uses `register`, an error in C++17
#   -fno-sanitize=alignment  pd scans images with unaligned 4/8-byte loads (e.g. the import-address scan in
#                    get_imports_information), which fires on every input; x86 and MSVC allow them.
#                    ASan and every other UBSan check stay on and halting.
# Objects go to mayhem/build/ (gitignored); binaries to /mayhem.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
B="$SRC/mayhem/build"
mkdir -p "$B/fuzz" "$B/test"

PD_SRCS="pe_header export_list pe_imports hash pe_hash_database module_list simple"
COMMON="-std=c++17 -fms-extensions -Wno-register -w -I$SRC/mayhem/shim -I$SRC/pd -I$SRC/mayhem/harnesses -pthread"

# 1) The project, sanitized + DWARF-3 (fuzzing build).
FUZZ_FLAGS="-O1 $SANITIZER_FLAGS -fno-sanitize=alignment $DEBUG_FLAGS -fsanitize=fuzzer-no-link"
objs=()
for s in $PD_SRCS; do
	$CXX $COMMON $FUZZ_FLAGS -c "pd/$s.cpp" -o "$B/fuzz/$s.o" &
	objs+=("$B/fuzz/$s.o")
done
$CXX $COMMON $FUZZ_FLAGS -c mayhem/harnesses/nmd_impl.cpp -o "$B/fuzz/nmd_impl.o" &
objs+=("$B/fuzz/nmd_impl.o")
wait
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$B/fuzz/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/fuzz/standalone_main.o"

# 2) Each harness twice: libFuzzer binary + run-once standalone reproducer.
for h in fuzz_pe_header fuzz_pe_hash_database fuzz_pe_module_memory; do
	$CXX $COMMON $FUZZ_FLAGS -c "mayhem/harnesses/$h.cpp" -o "$B/fuzz/$h.o"
	$CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE -pthread \
		"$B/fuzz/$h.o" "${objs[@]}" "$B/fuzz/lsan_off.o" -o "$SRC/$h"
	$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -pthread \
		"$B/fuzz/$h.o" "${objs[@]}" "$B/fuzz/lsan_off.o" "$B/fuzz/standalone_main.o" -o "$SRC/$h-standalone"
done

# 3) Upstream's test suite (the suites that run on Linux, see mayhem/pd_tests_main.cpp), NORMAL flags (no sanitizers), for mayhem/test.sh.
TEST_FLAGS="-O1 $COVERAGE_FLAGS"
tobjs=()
for s in $PD_SRCS; do
	$CXX $COMMON $TEST_FLAGS -c "pd/$s.cpp" -o "$B/test/$s.o" &
	tobjs+=("$B/test/$s.o")
done
# nmd's implementation comes from tests/baseline_tests.cpp (NMD_ASSEMBLY_IMPLEMENTATION), included by
# pd_tests_main.cpp, so nmd_impl.o is not linked here.
for t in stream_tests pe_safety_tests output_tests reconstruction_tests performance_tests reexecution_tests scheduling_tests entrypoint_benchmark; do
	$CXX $COMMON $TEST_FLAGS -I"$SRC/tests" -c "tests/$t.cpp" -o "$B/test/$t.o" &
	tobjs+=("$B/test/$t.o")
done
wait
$CXX $COMMON $TEST_FLAGS -I"$SRC/tests" -c mayhem/pd_tests_main.cpp -o "$B/test/pd_tests_main.o"
$CXX $TEST_FLAGS -pthread "$B/test/pd_tests_main.o" "${tobjs[@]}" -o "$B/pd_tests"
