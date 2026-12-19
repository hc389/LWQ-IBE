#!/usr/bin/env bash
# ==============================================================================
# One-Click 32/64-Core Linux Server Benchmark Runner for SPJ Ground-Station IB-KEM
# Usage on Ubuntu/Debian/RHEL multi-core Linux server:
#   1. Ensure dependencies: FLINT 3 (>=3.0 with arb), GMP, MPFR, OpenSSL, g++ (>=9) with OpenMP
#      (e.g., sudo apt-get install -y build-essential pkg-config libflint-dev libgmp-dev libmpfr-dev libssl-dev)
#   2. bash run_linux_server_32_64_cores.sh
#   3. Send back results/linux_server_scaling/encaps_scaling.csv & decaps_streaming.csv
# ==============================================================================
set -euo pipefail
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$script_dir"

bash build_local.sh
./build/local/ibkem_space_bench --selftest

nproc_avail="$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 8)"
echo "Detected logical CPUs: ${nproc_avail}"

if [[ "${nproc_avail}" -ge 64 ]]; then
    thread_grid="1,2,4,8,16,32,64"
elif [[ "${nproc_avail}" -ge 32 ]]; then
    thread_grid="1,2,4,8,16,32"
elif [[ "${nproc_avail}" -ge 16 ]]; then
    thread_grid="1,2,4,8,16"
else
    thread_grid="1,2,4,8"
fi

out_dir="results/linux_server_scaling"
mkdir -p "$out_dir"
uname -a > "$out_dir/host_info.txt"
lscpu >> "$out_dir/host_info.txt" 2>/dev/null || sysctl -a | grep machdep.cpu >> "$out_dir/host_info.txt" 2>/dev/null || true

./build/local/ibkem_space_bench \
    --data "$script_dir/data" \
    --output "$out_dir" \
    --profiles "ours_mpk,ours_ct" \
    --slots 256 \
    --threads "$thread_grid" \
    --dec-threads "1,4" \
    --repetitions 3

echo "Server benchmark completed! Results written to: $script_dir/$out_dir"
