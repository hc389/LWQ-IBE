#!/usr/bin/env python3
"""
Option C Sensitivity Analysis for Space: Science & Technology (SPJ) Manuscript:
1) Physics-grounded circular-orbit overhead pass duration & per-pass 256-bit
   IB-KEM provisioning capacity across LEO (500 km, 1000 km) and MEO (8000 km).
2) CCSDS COP-1 Go-Back-N (and Selective Repeat reference) FER sensitivity
   under CCSDS rate-7/8 LDPC(8160, 7136) uplink framing.
"""
from __future__ import annotations

import csv
import math
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent

# Orbital mechanics constants (WGS-84 / standard Earth gravitational parameter)
R_E_KM = 6371.0
GM_KM3_S2 = 398600.4418

# CCSDS LDPC(8160, 7136) + 64-bit ASM/CLTU framing constants (Eq. 1 in s02_methods.tex)
U_NET_BYTES = 868
SPACE_PACKET_HDR_BYTES = 6
L_PHY_BITS = 8224  # 8160 coded bits + 64-bit ASM = 1028 B
T_PASS_NOMINAL_S = 360.0

# Ciphertext sizes (bytes) from Table 4 of the manuscript
SCHEMES = [
    ("ours_cct", "Ours C-CT", 12_197_924),
    ("ours_cmpk", "Ours C-MPK", 13_026_733),
    ("uncomp_cmpk", "Uncomp. C-MPK", 25_881_134),
    ("abla24_ii", "Abla24 Type II (256-slot)", 44_715_500),
    ("jkn21", "JKN21 (wNCR)", 83_057_800),
]

ORBIT_CASES = [
    ("LEO-500", 500.0, [5.0, 10.0, 20.0]),
    ("LEO-1000", 1000.0, [5.0, 10.0, 20.0]),
    ("MEO-8000", 8000.0, [10.0, 20.0]),
]

FER_LIST = [1e-6, 1e-5, 1e-4, 3e-4, 1e-3, 3e-3, 1e-2, 2e-2, 5e-2]


def n_frames(ct_bytes: int) -> int:
    # Matches Eq. (1): ceil((B_ct + 6) / U_net); identical to ceil(B_ct / 868) for all 5 schemes.
    n_with_hdr = math.ceil((ct_bytes + SPACE_PACKET_HDR_BYTES) / U_NET_BYTES)
    n_no_hdr = math.ceil(ct_bytes / U_NET_BYTES)
    assert n_with_hdr == n_no_hdr, (ct_bytes, n_with_hdr, n_no_hdr)
    return n_with_hdr


def ideal_airtime_s(ct_bytes: int, rate_mbps: float) -> float:
    return (n_frames(ct_bytes) * L_PHY_BITS) / (rate_mbps * 1_000_000.0)


def overhead_pass_duration_s(h_km: float, eps_deg: float) -> tuple[float, float, float]:
    """Return (psi_deg, orbital_period_s, T_pass_s) for circular overhead pass."""
    r_km = R_E_KM + h_km
    eps_rad = math.radians(eps_deg)
    psi_rad = math.acos((R_E_KM / r_km) * math.cos(eps_rad)) - eps_rad
    period_s = 2.0 * math.pi * math.sqrt((r_km ** 3) / GM_KM3_S2)
    t_pass_s = period_s * (psi_rad / math.pi)
    return math.degrees(psi_rad), period_s, t_pass_s


def eta_gbn(fer: float, window_w: int) -> float:
    return (1.0 - fer) / (1.0 + (window_w - 1) * fer)


def eta_sr(fer: float) -> float:
    return 1.0 - fer


def compute_orbit_pass_capacity() -> list[dict]:
    rows = []
    for regime, h_km, eps_list in ORBIT_CASES:
        for eps_deg in eps_list:
            psi_deg, period_s, t_pass_s = overhead_pass_duration_s(h_km, eps_deg)
            row = {
                "regime": regime,
                "h_km": int(h_km),
                "eps_deg": int(eps_deg),
                "psi_deg": round(psi_deg, 4),
                "orbit_period_s": round(period_s, 3),
                "T_pass_s": round(t_pass_s, 2),
            }
            for key, _, ct_bytes in SCHEMES:
                t_air_4 = ideal_airtime_s(ct_bytes, 4.0)
                t_air_16 = ideal_airtime_s(ct_bytes, 16.0)
                row[f"{key}_keys_4mbps"] = math.floor(t_pass_s / t_air_4)
                row[f"{key}_keys_16mbps"] = math.floor(t_pass_s / t_air_16)
            rows.append(row)

    out_csv = OUT_DIR / "orbit_pass_capacity.csv"
    with out_csv.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    return rows


def compute_fer_cop1_sensitivity() -> list[dict]:
    rows = []
    for fer in FER_LIST:
        e_16_w32 = eta_gbn(fer, 32)
        e_16_w16 = eta_gbn(fer, 16)
        e_sr = eta_sr(fer)
        e_4_w8 = eta_gbn(fer, 8)
        row = {
            "FER": f"{fer:.0e}" if fer in (1e-6, 1e-5, 1e-4, 1e-3, 1e-2) else f"{fer:g}",
            "eta_GBN_16M": round(e_16_w32, 6),
            "eta_GBN_16M_W16": round(e_16_w16, 6),
            "eta_SR": round(e_sr, 6),
            "eta_GBN_4M_W8": round(e_4_w8, 6),
        }
        for key, _, ct_bytes in SCHEMES:
            t_air_16 = ideal_airtime_s(ct_bytes, 16.0)
            t_air_4 = ideal_airtime_s(ct_bytes, 4.0)

            t_eff_16_w32 = t_air_16 / e_16_w32
            t_eff_16_w16 = t_air_16 / e_16_w16
            t_eff_16_sr = t_air_16 / e_sr
            t_eff_4_w8 = t_air_4 / e_4_w8

            row[f"{key}_T_eff_16M_s"] = round(t_eff_16_w32, 4)
            row[f"{key}_keys_16M"] = math.floor(T_PASS_NOMINAL_S / t_eff_16_w32)
            row[f"{key}_T_eff_16M_W16_s"] = round(t_eff_16_w16, 4)
            row[f"{key}_keys_16M_W16"] = math.floor(T_PASS_NOMINAL_S / t_eff_16_w16)
            row[f"{key}_T_eff_16M_SR_s"] = round(t_eff_16_sr, 4)
            row[f"{key}_keys_16M_SR"] = math.floor(T_PASS_NOMINAL_S / t_eff_16_sr)
            row[f"{key}_T_eff_4M_W8_s"] = round(t_eff_4_w8, 4)
            row[f"{key}_keys_4M_W8"] = math.floor(T_PASS_NOMINAL_S / t_eff_4_w8)
        rows.append(row)

    out_csv = OUT_DIR / "fer_cop1_sensitivity.csv"
    with out_csv.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    return rows


def print_summary(orbit_rows: list[dict], fer_rows: list[dict]) -> None:
    print("=== Baseline CCSDS LDPC(8160, 7136) Framing (U_net=868 B, L_phy=8224 bits) ===")
    print(f"{'Scheme':<26} {'CT (B)':>12} {'MiB':>8} {'N_fr':>8} {'T_air@4M':>10} {'T_air@16M':>11}")
    for _, label, ct_bytes in SCHEMES:
        nf = n_frames(ct_bytes)
        t4 = ideal_airtime_s(ct_bytes, 4.0)
        t16 = ideal_airtime_s(ct_bytes, 16.0)
        print(f"{label:<26} {ct_bytes:>12,d} {ct_bytes / (1024**2):>8.3f} {nf:>8,d} {t4:>9.3f}s {t16:>10.3f}s")

    print("\n=== Table A: Circular-Orbit Overhead Pass Duration & Key Capacity ===")
    print(
        f"{'Orbit':<9} {'h(km)':>6} {'eps':>4} {'T_pass(s)':>10} | "
        f"{'4Mbps (C-CT/C-MPK/Raw/Abla/JKN)':<34} | {'16Mbps (C-CT/C-MPK/Raw/Abla/JKN)'}"
    )
    for r in orbit_rows:
        k4 = (
            f"{r['ours_cct_keys_4mbps']:>3d}/{r['ours_cmpk_keys_4mbps']:>3d}/"
            f"{r['uncomp_cmpk_keys_4mbps']:>3d}/{r['abla24_ii_keys_4mbps']:>3d}/{r['jkn21_keys_4mbps']:>3d}"
        )
        k16 = (
            f"{r['ours_cct_keys_16mbps']:>3d}/{r['ours_cmpk_keys_16mbps']:>3d}/"
            f"{r['uncomp_cmpk_keys_16mbps']:>3d}/{r['abla24_ii_keys_16mbps']:>3d}/{r['jkn21_keys_16mbps']:>3d}"
        )
        print(f"{r['regime']:<9} {r['h_km']:>6d} {r['eps_deg']:>3d}° {r['T_pass_s']:>10.2f} | {k4:<34} | {k16}")

    print("\n=== Table B1: CCSDS COP-1 Go-Back-N at 16 Mbps (W_gbn = 32, 360-s pass) ===")
    print(
        f"{'FER':>8} {'eta_GBN':>9} | "
        f"{'C-CT (T_eff / Keys)':>20} {'C-MPK (T_eff / Keys)':>21} "
        f"{'Uncomp (T_eff / Keys)':>22} {'Abla24 (T_eff / Keys)':>22} {'JKN21 (T_eff / Keys)':>21}"
    )
    for r in fer_rows:
        print(
            f"{r['FER']:>8} {r['eta_GBN_16M']:>9.6f} | "
            f"{r['ours_cct_T_eff_16M_s']:>8.2f}s / {r['ours_cct_keys_16M']:>3d}     "
            f"{r['ours_cmpk_T_eff_16M_s']:>8.2f}s / {r['ours_cmpk_keys_16M']:>3d}      "
            f"{r['uncomp_cmpk_T_eff_16M_s']:>8.2f}s / {r['uncomp_cmpk_keys_16M']:>3d}       "
            f"{r['abla24_ii_T_eff_16M_s']:>8.2f}s / {r['abla24_ii_keys_16M']:>3d}       "
            f"{r['jkn21_T_eff_16M_s']:>8.2f}s / {r['jkn21_keys_16M']:>3d}"
        )

    print("\n=== Table B2: Comparison at 16 Mbps (W_gbn=16 & SR) and 4 Mbps (W_gbn=8), 360-s pass ===")
    print(
        f"{'FER':>8} {'eta_W16':>8} {'eta_SR':>8} {'eta_4M_W8':>9} | "
        f"{'16M-W16 Keys (C-CT/C-MPK/Raw/Abla/JKN)':<40} | "
        f"{'4M-W8 Keys (C-CT/C-MPK/Raw/Abla/JKN)'}"
    )
    for r in fer_rows:
        kw16 = (
            f"{r['ours_cct_keys_16M_W16']:>2d}/{r['ours_cmpk_keys_16M_W16']:>2d}/"
            f"{r['uncomp_cmpk_keys_16M_W16']:>2d}/{r['abla24_ii_keys_16M_W16']:>2d}/{r['jkn21_keys_16M_W16']:>2d}"
        )
        k4w8 = (
            f"{r['ours_cct_keys_4M_W8']:>2d}/{r['ours_cmpk_keys_4M_W8']:>2d}/"
            f"{r['uncomp_cmpk_keys_4M_W8']:>2d}/{r['abla24_ii_keys_4M_W8']:>2d}/{r['jkn21_keys_4M_W8']:>2d}"
        )
        print(
            f"{r['FER']:>8} {r['eta_GBN_16M_W16']:>8.5f} {r['eta_SR']:>8.5f} {r['eta_GBN_4M_W8']:>9.5f} | "
            f"{kw16:<40} | {k4w8}"
        )


if __name__ == "__main__":
    orbit_rows = compute_orbit_pass_capacity()
    fer_rows = compute_fer_cop1_sensitivity()
    print_summary(orbit_rows, fer_rows)
