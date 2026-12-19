# Satellite Uplink Benchmarks & Link Simulations (IEEE TVT Submission)

This directory contains the reproducible parallel-benchmark source code, recorded measurement logs, and analytical CCSDS link simulations accompanying the IEEE TVT manuscript:

> *Bandwidth-Efficient Post-Quantum Key Provisioning for Satellite Uplinks via Polar Lattices*

## Directory Layout

- `ibkem_parallel_bench/` — C++17 OpenMP parallel benchmark suite measuring 256-bit IB-KEM ground encapsulation and flash-streamed zero-`mpk` onboard decapsulation.
  - `src/`: Core arithmetic, polar-lattice sampler, and benchmark harness (`ibkem_space_bench.cpp`).
  - `data/`: Parameter profile configurations (`ours_ct.cfg`, `ours_mpk.cfg`, `ours_mid.cfg`, `jkn_*.cfg`, and provenance JSON).
  - `results/linux_server_scaling/`: 1–24 core Linux x86-64 scaling CSV/logs (note: local home directory path normalized to `<bench_root>/`).
  - `results/apple_m2_256bit/` & `results/apple_m2_256bit_cct_clean/`: Terrestrial ARM64 proxy benchmarks (memory-bounded decapsulation RSS and latency).
  - `build_local.sh` & `run_linux_server_32_64_cores.sh`: Build and scaling scripts.
- `leo_pass_simulation/` — Exact 256-bit parameter ledger audit and LEO pass-window CCSDS uplink capacity simulation (`leo_uplink_capacity.py`), configured to read directly from this repository's `project/` directory.
- `space_link_sim/` — Analytical CCSDS `LDPC(8160,7136)` and `COP-1` Go-Back-N frame-error-rate sensitivity script (`option_c_sensitivity.py`) and exported CSV tables (`fer_cop1_sensitivity.csv`, `orbit_pass_capacity.csv`).

## Quick Reproduction

```bash
# 1. Build and run local parallel benchmark
cd satellite_tvt_benchmarks/ibkem_parallel_bench
./build_local.sh

# 2. Reproduce LEO pass-window capacity ledger audit
cd ../leo_pass_simulation
python3 leo_uplink_capacity.py

# 3. Reproduce FER / COP-1 sensitivity tables
cd ../space_link_sim
python3 option_c_sensitivity.py
```

The original October 2026 release files and `SHA256SUMS.txt` at the repository root remain unmodified.
