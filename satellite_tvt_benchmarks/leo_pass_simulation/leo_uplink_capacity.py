#!/usr/bin/env python3
"""
Exact 256-bit IB-KEM Mathematical Ledger Audit & LEO Pass-Window CCSDS Link Simulation
for Space: Science & Technology submission.
"""
from __future__ import annotations
import csv
import json
import math
import zipfile
from decimal import Decimal, getcontext
from pathlib import Path

getcontext().prec = 130

OUT_DIR = Path(__file__).resolve().parent / "results"
OUT_DIR.mkdir(parents=True, exist_ok=True)

REPO_ROOT = Path(__file__).resolve().parents[2]


def run_256bit_ledger_audit() -> dict:
    c_doc = json.loads((REPO_ROOT / "project/Revision_20261020_Merged/analysis/unified_modulus_20261023/ours/ours_shared_column_audit.json").read_text(encoding="utf-8"))
    q_mpk_cert = json.loads((REPO_ROOT / "project/Revision_20261020_Merged/analysis/quantum_parameter_update_20261021/Q-MPK-full-certificate.json").read_text(encoding="utf-8"))
    q_ct_cert = json.loads((REPO_ROOT / "project/Revision_20261020_Merged/analysis/quantum_parameter_update_20261021/Q-CT-full-certificate.json").read_text(encoding="utf-8"))

    # Inspect block-length sweep from abla_borrowing_round2_20261016
    exp_md = (REPO_ROOT / "project/Revision_20261014_Polar/analysis/abla_borrowing_round2_20261016/experiments/experiment-results.md").read_text(encoding="utf-8", errors="replace")

    ell = 256
    T = 232
    Q_E = 2 ** 16

    profiles_summary = {}

    for row in c_doc["rows"]:
        name = row["name"]
        sel = row["selected"]
        pol = row["polar"]
        n, m, a, r = int(sel["n"]), int(sel["m"]), int(sel["q_bits"]), int(sel["r"])
        d = 2 * m
        frozen_per_block = int(pol["frozen_bits_per_block"])
        blocks = d // 256

        # Smoothing multiplier check with l = 256 columns per extraction query
        Tk_ell = T + math.ceil(math.log2(Q_E * ell)) + 2  # 258
        tk_ell = Tk_ell + math.ceil(math.log2(d)) + 4     # 282
        assert 3140 * (8 ** 2) > 694 * (tk_ell + 2), "h_sm=8 failed for ell=256!"

        # Ciphertext sizes (1-bit vs 256-bit)
        raw_bits_1 = (d + 1) * a
        raw_bytes_1 = (raw_bits_1 + 7) // 8
        comp_bits_1 = (d + 1) * a - blocks * frozen_per_block + 256
        comp_bytes_1 = (comp_bits_1 + 7) // 8
        assert comp_bytes_1 == int(pol["compressed_bytes"])

        raw_bits_256 = (d + ell) * a
        raw_bytes_256 = (raw_bits_256 + 7) // 8
        comp_bits_256 = (d + ell) * a - blocks * frozen_per_block + 256
        comp_bytes_256 = (comp_bits_256 + 7) // 8
        saving_256_pct = (1.0 - comp_bytes_256 / raw_bytes_256) * 100.0

        # MPK size with U_0 in Z_q^{n x 256}
        mpk_bytes_1 = ((54 * n * m + n) * a + 7) // 8
        mpk_bytes_256 = ((54 * n * m + ell * n) * a + 7) // 8

        # Narrow signed Flash SK size
        sigma = int(sel["sigma"])
        sigma_log2 = math.log2(sigma)
        pack_bits_tight = math.ceil(sigma_log2 + 4)  # covers > 6.66*sigma (< 2^-200 tail) + sign
        pack_bytes_aligned = 14 if pack_bits_tight <= 112 else 16
        sk_bytes_tight = (d * ell * pack_bits_tight + 7) // 8
        sk_bytes_aligned = d * ell * pack_bytes_aligned

        # DFR bounds
        ref_dfr_1 = Decimal(pol["reference_DFR_upper"])
        tv_upper = Decimal(pol["matching_TV_upper"]) + Decimal(pol["finite_grid_TV_upper"])
        comb_dfr_1 = Decimal(pol["combined_DFR_upper"])
        comb_dfr_256_union = Decimal(ell) * comb_dfr_1
        comb_dfr_256_joint = Decimal(ell) * ref_dfr_1 + tv_upper  # PolQuant runs once!
        assert comb_dfr_256_union < Decimal(2) ** (-160)
        assert comb_dfr_256_joint < Decimal(2) ** (-160)

        profiles_summary[name] = {
            "n": n, "m": m, "d": d, "a": a, "r": r,
            "blocks": blocks,
            "frozen_per_block": frozen_per_block,
            "info_per_block": 256 * a - frozen_per_block,
            "fully_frozen_layers": len(pol["fully_frozen_levels"]),
            "partial_layers": pol["partial_levels"],
            "partial_layer_counts": [pol["per_level_frozen"][idx - 1] for idx in pol["partial_levels"]],
            "Tk_256": Tk_ell, "tk_256": tk_ell, "h_sm": 8,
            "mpk_bytes_1": mpk_bytes_1,
            "mpk_tib_1": mpk_bytes_1 / (1024 ** 4),
            "mpk_bytes_256": mpk_bytes_256,
            "mpk_tib_256": mpk_bytes_256 / (1024 ** 4),
            "raw_bytes_1": raw_bytes_1,
            "comp_bytes_1": comp_bytes_1,
            "raw_bytes_256": raw_bytes_256,
            "raw_mib_256": raw_bytes_256 / (1024 ** 2),
            "comp_bytes_256": comp_bytes_256,
            "comp_mib_256": comp_bytes_256 / (1024 ** 2),
            "extra_ct_bytes_256": comp_bytes_256 - comp_bytes_1,
            "extra_ct_kib_256": (comp_bytes_256 - comp_bytes_1) / 1024.0,
            "saving_256_pct": saving_256_pct,
            "sk_pack_bits_tight": pack_bits_tight,
            "sk_pack_bytes_aligned": pack_bytes_aligned,
            "sk_gib_tight": sk_bytes_tight / (1024 ** 3),
            "sk_gib_aligned": sk_bytes_aligned / (1024 ** 3),
            "dfr_1_log2": float(comb_dfr_1.ln() / Decimal(2).ln()),
            "dfr_256_union_str": f"{comb_dfr_256_union:.3e}",
            "dfr_256_union_log2": float(comb_dfr_256_union.ln() / Decimal(2).ln()),
            "dfr_256_joint_str": f"{comb_dfr_256_joint:.3e}",
            "dfr_256_joint_log2": float(comb_dfr_256_joint.ln() / Decimal(2).ln()),
        }

    # Quantum profiles
    for qname, n, m, a, r, log2_sig, qcert in [
        ("Q-MPK", 10848, 466560, 240, 8192, 105.995534, q_mpk_cert),
        ("Q-CT",  12480, 391808, 271, 4096, 124.109461, q_ct_cert),
    ]:
        d = 2 * m
        blocks = d // 256
        pol = qcert["certificate"]
        frozen_per_block = int(pol["frozen_bits_per_block"])
        Tk_ell = T + math.ceil(math.log2(Q_E * ell)) + 2
        tk_ell = Tk_ell + math.ceil(math.log2(d)) + 4
        assert 3140 * (8 ** 2) > 694 * (tk_ell + 2)

        raw_bytes_256 = ((d + ell) * a + 7) // 8
        comp_bytes_1 = ((d + 1) * a - blocks * frozen_per_block + 256 + 7) // 8
        comp_bytes_256 = ((d + ell) * a - blocks * frozen_per_block + 256 + 7) // 8
        mpk_bytes_256 = ((54 * n * m + ell * n) * a + 7) // 8
        comb_dfr_1 = Decimal(str(pol["combined_DFR_upper"]))
        comb_dfr_256_union = Decimal(ell) * comb_dfr_1
        assert comb_dfr_256_union < Decimal(2) ** (-160)
        pack_bytes_aligned = 14 if log2_sig <= 107 else 17
        profiles_summary[qname] = {
            "n": n, "m": m, "d": d, "a": a, "r": r,
            "blocks": blocks, "frozen_per_block": frozen_per_block,
            "info_per_block": 256 * a - frozen_per_block,
            "Tk_256": Tk_ell, "tk_256": tk_ell, "h_sm": 8,
            "mpk_tib_256": mpk_bytes_256 / (1024 ** 4),
            "raw_bytes_256": raw_bytes_256,
            "raw_mib_256": raw_bytes_256 / (1024 ** 2),
            "comp_bytes_1": comp_bytes_1,
            "comp_bytes_256": comp_bytes_256,
            "comp_mib_256": comp_bytes_256 / (1024 ** 2),
            "extra_ct_kib_256": (comp_bytes_256 - comp_bytes_1) / 1024.0,
            "saving_256_pct": (1.0 - comp_bytes_256 / raw_bytes_256) * 100.0,
            "sk_gib_aligned": (d * ell * pack_bytes_aligned) / (1024 ** 3),
            "dfr_256_union_str": f"{comb_dfr_256_union:.3e}",
            "dfr_256_union_log2": float(comb_dfr_256_union.ln() / Decimal(2).ln()),
        }

    return {"profiles": profiles_summary, "experiment_notes_preview": exp_md[:1500]}


def run_leo_pass_simulation(profiles: dict) -> dict:
    """
    Model a ground-to-LEO/MEO high-rate command & key-provisioning uplink under CCSDS framing:
      - Space Packet Header: 6 bytes (CCSDS 133.0-B-2)
      - AOS / High-Rate TC Transfer Frame: 1,115-byte information block (CCSDS 732.0-B-4 / 231.0-B-4 LDPC)
        with 6-byte primary header + 2-byte FECF + optional 16-byte SDLS header -> net payload U = 1,091 B/frame
        encoded via CCSDS rate-7/8 LDPC (8,192 info bits -> 9,360 channel bits + 64-bit ASM = 9,424 physical bits/frame,
        where each 1,115-byte = 8,920-bit frame spans 8,920 * (8/7) + 64 = 10,259 coded physical bits;
        let's use exact CCSDS Orange/Blue Book C2 LDPC rate-7/8 codeblock: k = 7,136 info bits -> n = 8,160 coded bits + 64-bit ASM = 8,224 physical bits per 892-byte frame, net packet capacity U = 868 B/frame with 8-B frame header/CRC + 16-B SDLS).
    """
    # Exact CCSDS TC/High-Rate Uplink LDPC(8160, 7136) framing (CCSDS 231.0-B-4 Sec. 4, rate 7/8):
    # Each LDPC codeword carries 7,136 bits = 892 bytes.
    # Transfer frame header (5 B) + FECF (2 B) + segment header (1 B) + SDLS authentication header/MAC (16 B) = 24 B overhead -> U = 868 B net packet payload per codeword frame; each codeword transmits 8,160 + 64 (ASM) = 8,224 physical bits!
    U_net = 868
    bits_per_codeword = 8224
    T_pass_sec = 360.0  # Typical 6-minute effective LEO ground-station contact window above 10 deg elevation

    # Schemes for 256-bit anonymous / adaptive IB-KEM session-key provisioning:
    # Note: Abla24 Type II (single-bit: n=8992, m=859776, a=208, CT_1 = 44,708,382 B = 42.6372 MiB);
    # with the SAME 256-slot PVW scalar amortization (+255 * 208 bits = +6,630 B), Abla24 Type II 256-bit is 44,715,012 B = 42.6436 MiB!
    # JKN21 is already an IB-KEM (CT = 83,057,923 B = 79.2102 MiB).
    schemes = {
        "ours_cct": {
            "label": "Ours (C-CT, N=256)",
            "ct_bytes": profiles["C-CT"]["comp_bytes_256"],
        },
        "ours_cmpk": {
            "label": "Ours (C-MPK, N=256)",
            "ct_bytes": profiles["C-MPK"]["comp_bytes_256"],
        },
        "ours_raw_cmpk": {
            "label": "Uncompressed Format (C-MPK)",
            "ct_bytes": profiles["C-MPK"]["raw_bytes_256"],
        },
        "abla24_ii_amortized": {
            "label": "Abla24 Type II (256-slot)",
            "ct_bytes": 44708382 + (255 * 208 + 7) // 8,
        },
        "jkn21_kem": {
            "label": "JKN21 IB-KEM",
            "ct_bytes": 83057923,
        },
    }

    rates_mbps = [2, 4, 8, 12, 16, 24, 32, 50, 75, 100]
    rows = []
    for r_mbps in rates_mbps:
        rate_bps = r_mbps * 1_000_000.0
        entry = {"rate_mbps": r_mbps}
        for key, info in schemes.items():
            packet_bytes = info["ct_bytes"] + 6  # CCSDS Space Packet 6-B primary header
            frames = math.ceil(packet_bytes / U_net)
            phys_bits = frames * bits_per_codeword
            airtime_sec = phys_bits / rate_bps
            keys_per_pass = int(T_pass_sec // airtime_sec)
            entry[f"{key}_airtime_s"] = round(airtime_sec, 4)
            entry[f"{key}_keys_per_360s"] = keys_per_pass
        rows.append(entry)

    csv_path = OUT_DIR / "leo_pass_capacity.csv"
    with csv_path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    return {"framing": {"U_net_bytes": U_net, "phys_bits_per_frame": bits_per_codeword, "pass_sec": T_pass_sec},
            "schemes": schemes, "table": rows}


if __name__ == "__main__":
    audit = run_256bit_ledger_audit()
    leo = run_leo_pass_simulation(audit["profiles"])
    full = {"audit_256bit": audit["profiles"], "leo_simulation": leo}
    (OUT_DIR / "spj_256bit_audit_and_leo.json").write_text(json.dumps(full, indent=2) + "\n")
    print(json.dumps(audit["profiles"], indent=2))
    print("\n--- LEO 360s Pass Capacity (selected rates) ---")
    for r in leo["table"]:
        if r["rate_mbps"] in (4, 8, 16, 50, 100):
            print(f"Rate={r['rate_mbps']:3d} Mbps | "
                  f"C-CT: {r['ours_cct_airtime_s']:6.2f}s ({r['ours_cct_keys_per_360s']:3d} keys) | "
                  f"C-MPK: {r['ours_cmpk_airtime_s']:6.2f}s ({r['ours_cmpk_keys_per_360s']:3d} keys) | "
                  f"Raw: {r['ours_raw_cmpk_airtime_s']:6.2f}s ({r['ours_raw_cmpk_keys_per_360s']:3d} keys) | "
                  f"Abla24-II: {r['abla24_ii_amortized_airtime_s']:6.2f}s ({r['abla24_ii_amortized_keys_per_360s']:3d} keys) | "
                  f"JKN21: {r['jkn21_kem_airtime_s']:6.2f}s ({r['jkn21_kem_keys_per_360s']:3d} keys)")
