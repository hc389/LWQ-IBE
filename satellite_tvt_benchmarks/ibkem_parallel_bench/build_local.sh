#!/usr/bin/env bash
# Native macOS/Linux build helper for both lwq_ibe_bench and ibkem_space_bench (OpenMP).
set -euo pipefail
project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
host_os="$(uname -s)"
benchmark_prefix="${FLINT_PREFIX:-}"
if [[ -z "$benchmark_prefix" && "$host_os" == Darwin && -d '/Applications/SageMath-10-9.app/Contents/Frameworks/Sage.framework/Versions/10.9/local' ]]; then
    benchmark_prefix='/Applications/SageMath-10-9.app/Contents/Frameworks/Sage.framework/Versions/10.9/local'
fi
if [[ "$host_os" == Darwin ]]; then
    benchmark_cxx="${CXX:-clang++}"
else
    benchmark_cxx="${CXX:-g++}"
fi
compile_flags=(-O3 -std=c++17 -Wall -Wextra -Wno-deprecated-literal-operator -DNDEBUG)
omp_cflags=()
omp_ldflags=()
if [[ "$host_os" == Darwin ]]; then
    benchmark_sdk="$(xcrun --show-sdk-path)"
    if [[ -f "$benchmark_sdk/usr/include/c++/v1/array" ]]; then
        compile_flags+=(-isystem "$benchmark_sdk/usr/include/c++/v1")
    fi
    if [[ -d "/opt/homebrew/opt/libomp" ]]; then
        omp_cflags=(-Xpreprocessor -fopenmp -I/opt/homebrew/opt/libomp/include)
        omp_ldflags=(-L/opt/homebrew/opt/libomp/lib -Wl,-rpath,/opt/homebrew/opt/libomp/lib -lomp)
    elif [[ -d "/usr/local/opt/libomp" ]]; then
        omp_cflags=(-Xpreprocessor -fopenmp -I/usr/local/opt/libomp/include)
        omp_ldflags=(-L/usr/local/opt/libomp/lib -Wl,-rpath,/usr/local/opt/libomp/lib -lomp)
    fi
else
    omp_cflags=(-fopenmp)
    omp_ldflags=(-fopenmp)
fi

if [[ -n "$benchmark_prefix" ]]; then
    for header in gmpxx.h flint/arb.h openssl/evp.h; do
        if [[ ! -f "$benchmark_prefix/include/$header" ]]; then
            printf 'Missing dependency header: %s/include/%s\n' "$benchmark_prefix" "$header" >&2
            exit 1
        fi
    done
    compile_flags+=(-I "$benchmark_prefix/include" -L "$benchmark_prefix/lib" "-Wl,-rpath,$benchmark_prefix/lib")
    link_flags=(-lflint -lmpfr -lgmpxx -lgmp -lcrypto)
else
    if ! command -v pkg-config >/dev/null || ! pkg-config --exists flint openssl; then
        printf '%s\n' 'Set FLINT_PREFIX to a native prefix containing FLINT 3, GMP/MPFR and OpenSSL, or install their pkg-config files.' >&2
        exit 1
    fi
    read -r -a dependency_cflags <<< "$(pkg-config --cflags flint openssl)"
    read -r -a dependency_libs <<< "$(pkg-config --libs flint openssl)"
    compile_flags+=("${dependency_cflags[@]}")
    link_flags=("${dependency_libs[@]}" -lgmpxx -lgmp -lmpfr)
fi

mkdir -p -- "$project_dir/build/local"
common_sources=(
    "$project_dir/src/core_arithmetic.cpp"
    "$project_dir/src/sampler.cpp"
    "$project_dir/src/platform.cpp"
)

"$benchmark_cxx" "${compile_flags[@]}" "${common_sources[@]}" "$project_dir/src/main.cpp" \
    -o "$project_dir/build/local/lwq_ibe_bench" "${link_flags[@]}"

if [[ -f "$project_dir/src/ibkem_space_bench.cpp" ]]; then
    "$benchmark_cxx" "${compile_flags[@]}" "${omp_cflags[@]}" "${common_sources[@]}" \
        "$project_dir/src/ibkem_space_bench.cpp" \
        -o "$project_dir/build/local/ibkem_space_bench" "${link_flags[@]}" "${omp_ldflags[@]}"
    printf 'Built OpenMP space IB-KEM executable: %s/build/local/ibkem_space_bench\n' "$project_dir"
fi

printf 'Built native %s executable: %s/build/local/lwq_ibe_bench\n' "$host_os" "$project_dir"
