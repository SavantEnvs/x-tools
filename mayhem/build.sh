#!/usr/bin/env bash
#
# mayhem/build.sh — builds the x-tools fuzz targets, their -standalone reproducers and the
# known-answer self test.
#
# Upstream's top-level CMake builds the whole Qt GUI app and downloads a dozen third-party zips at
# configure time, so this compiles only the GUI-free x-tools sources the targets reach, against
# Debian's Qt6 (apt, uninstrumented), with the Linux configuration upstream uses:
#   X_ENABLE_ICONV=0      (cmake/x_3rd_libiconv.cmake forces this on Linux)
#   X_USING_QCRC_CALC=0   (x-tools' own CRC implementation in src/utilities/crc.cpp, the code we
#                          want under the fuzzer, rather than the downloaded QCRC_Calc library)
#   X_ENABLE_SERIALPORT=0 (QtSerialPort is only used by GUI helpers the targets never call)
# Project sources are compiled with $SANITIZER_FLAGS + SanCov; objects go to mayhem/build/
# (gitignored by upstream's `build*`), binaries to /mayhem/<target>[-standalone].
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
B="$SRC/mayhem/build"
MOC=/usr/lib/qt6/libexec/moc
[ -x "$MOC" ] || MOC="$(pkg-config --variable=libexecdir Qt6Core)/moc"
QT_CFLAGS="$(pkg-config --cflags Qt6Widgets Qt6Network Qt6Svg)"
QT_LIBS="$(pkg-config --libs Qt6Widgets Qt6Network Qt6Svg)"
DEFS="-DX_ENABLE_ICONV=0 -DX_USING_QCRC_CALC=0 -DX_ENABLE_SERIALPORT=0"
INC="-I$SRC/src -I$SRC/src/common"
CXXBASE="-std=c++17 -fPIC $DEFS $INC $QT_CFLAGS"

PROJECT_SRCS=(
  src/utilities/crc.cpp
  src/utilities/escape.cpp
  src/common/x.cpp
  src/tools/tftp/common/tftpcommon.cpp
  src/page/charts/common/chartdatahandler.cpp
)
MOC_HDRS=(src/utilities/crc.h src/page/charts/common/chartdatahandler.h)
TARGETS=(fuzz_crc fuzz_textitem fuzz_tftp fuzz_chart)

mkdir -p "$B/moc" "$B/fuzz" "$B/test"
for h in "${MOC_HDRS[@]}"; do
  "$MOC" $DEFS "$h" -o "$B/moc/moc_$(basename "${h%.h}").cpp"
done
MOC_SRCS=("$B"/moc/moc_*.cpp)

# compile <outdir> <flags...> -- <sources...>   (parallel, one object per source)
compile() {
  local out="$1"; shift
  local flags=()
  while [ "$1" != "--" ]; do flags+=("$1"); shift; done; shift
  local pids=() s
  for s in "$@"; do
    "$CXX" "${flags[@]}" -c "$s" -o "$out/$(echo "$s" | tr / _).o" &
    pids+=($!)
    if [ "${#pids[@]}" -ge "$MAYHEM_JOBS" ]; then wait "${pids[0]}"; pids=("${pids[@]:1}"); fi
  done
  for s in "${pids[@]}"; do wait "$s"; done
}

# 1) The project sources, sanitized + coverage-instrumented, DWARF 3.
FUZZ_FLAGS=($CXXBASE -O1 $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link)
rm -f "$B"/fuzz/*.o
compile "$B/fuzz" "${FUZZ_FLAGS[@]}" -- "${PROJECT_SRCS[@]}" "${MOC_SRCS[@]}"
"$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$B/lsan_off.o"
"$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"
PROJECT_OBJS=("$B"/fuzz/src_*.o "$B"/fuzz/*moc_*.o)

# 2) Each harness twice: libFuzzer binary and run-once -standalone reproducer.
for t in "${TARGETS[@]}"; do
  "$CXX" "${FUZZ_FLAGS[@]}" -c "mayhem/harnesses/$t.cpp" -o "$B/$t.o"
  "$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$B/$t.o" "${PROJECT_OBJS[@]}" \
    "$B/lsan_off.o" $QT_LIBS -o "$SRC/$t"
  "$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS "$B/standalone_main.o" "$B/$t.o" "${PROJECT_OBJS[@]}" \
    "$B/lsan_off.o" $QT_LIBS -o "$SRC/$t-standalone"
done

# 3) The known-answer self test, with normal flags (no sanitizers), for mayhem/test.sh.
rm -f "$B"/test/*.o
compile "$B/test" $CXXBASE -O2 $COVERAGE_FLAGS -- "${PROJECT_SRCS[@]}" "${MOC_SRCS[@]}" mayhem/selftest.cpp
"$CXX" $COVERAGE_FLAGS "$B"/test/*.o $QT_LIBS -o "$B/xtools_selftest"
echo "built: ${TARGETS[*]} (+ -standalone) and $B/xtools_selftest"
