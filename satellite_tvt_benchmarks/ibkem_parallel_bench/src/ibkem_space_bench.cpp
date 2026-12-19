#include "core.hpp"
#include "profile_hashes.hpp"
#include <flint/flint.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <mpfr.h>
#ifdef _OPENMP
#include <omp.h>
#endif
#ifdef __APPLE__
#include <CommonCrypto/CommonCryptor.h>
#endif

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <numeric>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace bench;

namespace {

int max_available_threads() {
#ifdef _OPENMP
    return omp_get_max_threads();
#else
    return 1;
#endif
}

double wall_now() {
    return std::chrono::duration<double>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

std::uint64_t decimal_u64(const std::string& text) {
    if (text.empty() || text.find_first_not_of("0123456789") != std::string::npos)
        throw std::invalid_argument("Invalid nonnegative integer: " + text);
    std::size_t used = 0;
    const auto v = std::stoull(text, &used);
    if (used != text.size()) throw std::invalid_argument("Invalid integer");
    return v;
}

std::string trim(std::string s) {
    const auto first = s.find_first_not_of(" \t\r\n");
    return first == std::string::npos ? "" : s.substr(first, s.find_last_not_of(" \t\r\n") - first + 1);
}

std::vector<std::string> split(const std::string& s, char delim = ',') {
    std::istringstream in(s);
    std::string item;
    std::vector<std::string> out;
    while (std::getline(in, item, delim)) out.push_back(trim(item));
    return out;
}

std::string bytes_sha256(const unsigned char* data, std::size_t len) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) throw std::bad_alloc();
    unsigned char hash[32];
    unsigned hlen = 0;
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1 ||
        (len && EVP_DigestUpdate(ctx, data, len) != 1) ||
        EVP_DigestFinal_ex(ctx, hash, &hlen) != 1 || hlen != 32) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("SHA256 failed");
    }
    EVP_MD_CTX_free(ctx);
    std::ostringstream out;
    for (auto c : hash) out << std::hex << std::setw(2) << std::setfill('0') << unsigned(c);
    return out.str();
}

std::string file_sha256(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("Cannot read file: " + path.string());
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) throw std::bad_alloc();
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("SHA256 init failed");
    }
    char buf[16384];
    while (input.read(buf, sizeof buf) || input.gcount()) {
        if (EVP_DigestUpdate(ctx, buf, static_cast<std::size_t>(input.gcount())) != 1) {
            EVP_MD_CTX_free(ctx);
            throw std::runtime_error("SHA256 update failed");
        }
    }
    unsigned char hash[32];
    unsigned hlen = 0;
    const int ok = EVP_DigestFinal_ex(ctx, hash, &hlen);
    EVP_MD_CTX_free(ctx);
    if (ok != 1 || hlen != 32 || !input.eof()) throw std::runtime_error("SHA256 finalize failed");
    std::ostringstream out;
    for (auto c : hash) out << std::hex << std::setw(2) << std::setfill('0') << unsigned(c);
    return out.str();
}

struct Profile {
    std::string id, scheme;
    unsigned n = 0, m = 0, a = 0;
    Big q, r, S, sigma;
    bool polar = false;
    PolarLayout layout;
    std::uint64_t reference_single_bytes = 0;

    std::uint64_t d() const { return 2ULL * m; }
    std::uint64_t blocks() const { return d() / layout.N; }
    std::uint64_t frozen_per_block() const {
        std::uint64_t f = 0;
        for (const auto& layer : layout.frozen) f += layer.size();
        return f;
    }
    std::uint64_t info_per_block() const { return std::uint64_t(layout.N) * a - frozen_per_block(); }
    std::uint64_t ct_bits(unsigned slots) const {
        std::uint64_t bits = (d() + slots) * a;
        if (polar) {
            bits += 256;
            bits -= blocks() * frozen_per_block();
        }
        return bits;
    }
    std::uint64_t ct_bytes(unsigned slots) const { return (ct_bits(slots) + 7) / 8; }
    unsigned narrow_key_bytes() const {
        // Signed narrow representation covering >16*sigma (1 bit sign + magnitude):
        // C-MPK (log2(sigma) ~ 105.67): 14 bytes (111-bit magnitude + 1 sign bit).
        // C-CT  (log2(sigma) ~ 123.64): 16 bytes (127-bit magnitude + 1 sign bit).
        const std::size_t sbits = mpz_sizeinbase(sigma.get_mpz_t(), 2);
        return sbits <= 107 ? 14U : 16U;
    }
};

Profile read_profile(const fs::path& path) {
    std::ifstream input(path);
    if (!input) throw std::runtime_error("Cannot open " + path.string());
    std::map<std::string, std::string> kv;
    std::string line;
    while (std::getline(input, line)) {
        line = trim(line);
        if (line.empty() || line[0] == '#') continue;
        const auto pos = line.find('=');
        if (pos == std::string::npos || !kv.emplace(trim(line.substr(0, pos)), trim(line.substr(pos + 1))).second)
            throw std::runtime_error("Invalid or duplicate profile field");
    }
    auto get = [&](const std::string& k) -> std::string {
        const auto it = kv.find(k);
        if (it == kv.end()) throw std::runtime_error("Missing profile field " + k);
        return it->second;
    };
    auto uint = [&](const std::string& k, unsigned hi) -> unsigned {
        const auto v = decimal_u64(get(k));
        if (v > hi) throw std::runtime_error("Out-of-range profile field " + k);
        return static_cast<unsigned>(v);
    };
    Profile p;
    p.id = get("id");
    p.scheme = get("scheme");
    p.n = uint("n", 20000);
    p.m = uint("m", 5000000);
    p.a = uint("a", 320);
    p.q = Big(get("q"));
    p.r = Big(get("r"));
    p.S = Big(get("S"));
    p.sigma = Big(get("sigma"));
    p.polar = uint("polar", 1) != 0;
    p.reference_single_bytes = decimal_u64(get("expected_ct_bytes"));
    p.layout.a = p.a;
    p.layout.N = uint("N", 256);
    p.layout.stop = uint("stop", 320);
    p.layout.width = p.S;
    p.layout.frozen.resize(p.a);
    for (unsigned i = 0; i < p.layout.stop; ++i) {
        const auto value = get("frozen_" + std::to_string(i));
        auto& layer = p.layout.frozen[i];
        if (value == "all") {
            layer.resize(256);
            std::iota(layer.begin(), layer.end(), 0U);
        } else if (value != "none") {
            for (const auto& item : split(value)) {
                const auto j = decimal_u64(item);
                if (j >= 256) throw std::runtime_error("Frozen index out of range");
                layer.push_back(static_cast<unsigned>(j));
            }
        }
    }
    validate_layout(p.layout);
    if (p.ct_bytes(1) != p.reference_single_bytes)
        throw std::runtime_error("Single-slot ciphertext byte count mismatch");
    return p;
}

// Signed 2-limb narrow integer: magnitude < 2^127, exact disk serialization in 14 or 16 bytes.
struct NarrowSigned {
    std::uint64_t lo = 0, hi = 0; // hi < 2^63
    bool neg = false;
};

NarrowSigned big_to_narrow(const Big& val, unsigned pack_bytes) {
    NarrowSigned out;
    out.neg = (val < 0);
    Big mag = val < 0 ? Big(-val) : val;
    const unsigned max_mag_bits = pack_bytes * 8 - 1;
    if (mag > 0 && mpz_sizeinbase(mag.get_mpz_t(), 2) > max_mag_bits)
        throw std::overflow_error("Gaussian key entry exceeds narrow signed bit budget");
    Word w = to_word(mag);
    out.lo = w.limb[0];
    out.hi = w.limb[1];
    return out;
}

Big narrow_to_big(const NarrowSigned& v) {
    Word w;
    w.limb[0] = v.lo;
    w.limb[1] = v.hi;
    Big mag = to_big(w);
    return v.neg ? Big(-mag) : mag;
}

void pack_narrow_entry(unsigned char* dst, const NarrowSigned& v, unsigned pack_bytes) {
    // Little-endian magnitude in low (8*pack_bytes - 1) bits; MSB of last byte holds sign bit (if mag != 0).
    std::uint64_t lo = v.lo, hi = v.hi;
    for (unsigned i = 0; i < 8; ++i) dst[i] = static_cast<unsigned char>((lo >> (8 * i)) & 0xFFU);
    for (unsigned i = 8; i < pack_bytes; ++i) dst[i] = static_cast<unsigned char>((hi >> (8 * (i - 8))) & 0xFFU);
    if (v.neg && (lo != 0 || hi != 0)) dst[pack_bytes - 1] |= 0x80U;
}

NarrowSigned unpack_narrow_entry(const unsigned char* src, unsigned pack_bytes) {
    NarrowSigned v;
    v.neg = (src[pack_bytes - 1] & 0x80U) != 0;
    for (unsigned i = 0; i < 8; ++i) v.lo |= std::uint64_t(src[i]) << (8 * i);
    for (unsigned i = 8; i < pack_bytes; ++i) {
        unsigned char byte = src[i];
        if (i == pack_bytes - 1) byte &= 0x7FU;
        v.hi |= std::uint64_t(byte) << (8 * (i - 8));
    }
    if (v.lo == 0 && v.hi == 0) v.neg = false;
    return v;
}

// Exact truncated mod-2^a multiply-accumulate: acc[j] = (acc[j] + sum_r b[r] * E[r, j]) mod 2^a.
// Works directly in Z / 2^(64*limbs) Z (two's complement ring), masking top limb to a bits at finalization.
void accumulate_narrow_block_pow2(std::vector<Word>& acc,
                                  const Word* b_block,
                                  const NarrowSigned* key_block, // row-major: [N][slots]
                                  std::size_t rows,
                                  std::size_t slots,
                                  unsigned a_bits) {
    const unsigned limbs = (a_bits + 63) / 64;
    if (limbs != 4 && limbs != 5) throw std::invalid_argument("Unsupported limb count for fast pow2 kernel");

    if (limbs == 4) {
        for (std::size_t r = 0; r < rows; ++r) {
            const std::uint64_t b0 = b_block[r].limb[0];
            const std::uint64_t b1 = b_block[r].limb[1];
            const std::uint64_t b2 = b_block[r].limb[2];
            const std::uint64_t b3 = b_block[r].limb[3];
            const NarrowSigned* erow = key_block + r * slots;
            for (std::size_t j = 0; j < slots; ++j) {
                const std::uint64_t e0 = erow[j].lo;
                const std::uint64_t e1 = erow[j].hi;
                if ((e0 | e1) == 0) continue;

                // Pass 0: b * e0 (max u128 = (2^64-1)^2 + (2^64-1) < 2^128)
                unsigned __int128 u = static_cast<unsigned __int128>(b0) * e0;
                const std::uint64_t p0 = static_cast<std::uint64_t>(u);
                u = static_cast<unsigned __int128>(b1) * e0 + static_cast<std::uint64_t>(u >> 64);
                std::uint64_t p1 = static_cast<std::uint64_t>(u);
                u = static_cast<unsigned __int128>(b2) * e0 + static_cast<std::uint64_t>(u >> 64);
                std::uint64_t p2 = static_cast<std::uint64_t>(u);
                std::uint64_t p3 = b3 * e0 + static_cast<std::uint64_t>(u >> 64);

                // Pass 1: + (b * e1) << 64 (max u128 = (2^64-1)^2 + 2*(2^64-1) = 2^128 - 1)
                if (e1) {
                    u = static_cast<unsigned __int128>(b0) * e1 + p1;
                    p1 = static_cast<std::uint64_t>(u);
                    u = static_cast<unsigned __int128>(b1) * e1 + p2 + static_cast<std::uint64_t>(u >> 64);
                    p2 = static_cast<std::uint64_t>(u);
                    p3 = p3 + b2 * e1 + static_cast<std::uint64_t>(u >> 64);
                }

                auto& dst = acc[j].limb;
                if (!erow[j].neg) {
                    unsigned __int128 s = static_cast<unsigned __int128>(dst[0]) + p0;
                    dst[0] = static_cast<std::uint64_t>(s);
                    s = static_cast<unsigned __int128>(dst[1]) + p1 + static_cast<std::uint64_t>(s >> 64);
                    dst[1] = static_cast<std::uint64_t>(s);
                    s = static_cast<unsigned __int128>(dst[2]) + p2 + static_cast<std::uint64_t>(s >> 64);
                    dst[2] = static_cast<std::uint64_t>(s);
                    dst[3] = dst[3] + p3 + static_cast<std::uint64_t>(s >> 64);
                } else {
                    unsigned __int128 s = static_cast<unsigned __int128>(dst[0]) + (~p0) + 1ULL;
                    dst[0] = static_cast<std::uint64_t>(s);
                    s = static_cast<unsigned __int128>(dst[1]) + (~p1) + static_cast<std::uint64_t>(s >> 64);
                    dst[1] = static_cast<std::uint64_t>(s);
                    s = static_cast<unsigned __int128>(dst[2]) + (~p2) + static_cast<std::uint64_t>(s >> 64);
                    dst[2] = static_cast<std::uint64_t>(s);
                    dst[3] = dst[3] + (~p3) + static_cast<std::uint64_t>(s >> 64);
                }
            }
        }
    } else {
        for (std::size_t r = 0; r < rows; ++r) {
            const std::uint64_t b0 = b_block[r].limb[0];
            const std::uint64_t b1 = b_block[r].limb[1];
            const std::uint64_t b2 = b_block[r].limb[2];
            const std::uint64_t b3 = b_block[r].limb[3];
            const std::uint64_t b4 = b_block[r].limb[4];
            const NarrowSigned* erow = key_block + r * slots;
            for (std::size_t j = 0; j < slots; ++j) {
                const std::uint64_t e0 = erow[j].lo;
                const std::uint64_t e1 = erow[j].hi;
                if ((e0 | e1) == 0) continue;

                unsigned __int128 u = static_cast<unsigned __int128>(b0) * e0;
                const std::uint64_t p0 = static_cast<std::uint64_t>(u);
                u = static_cast<unsigned __int128>(b1) * e0 + static_cast<std::uint64_t>(u >> 64);
                std::uint64_t p1 = static_cast<std::uint64_t>(u);
                u = static_cast<unsigned __int128>(b2) * e0 + static_cast<std::uint64_t>(u >> 64);
                std::uint64_t p2 = static_cast<std::uint64_t>(u);
                u = static_cast<unsigned __int128>(b3) * e0 + static_cast<std::uint64_t>(u >> 64);
                std::uint64_t p3 = static_cast<std::uint64_t>(u);
                std::uint64_t p4 = b4 * e0 + static_cast<std::uint64_t>(u >> 64);

                if (e1) {
                    u = static_cast<unsigned __int128>(b0) * e1 + p1;
                    p1 = static_cast<std::uint64_t>(u);
                    u = static_cast<unsigned __int128>(b1) * e1 + p2 + static_cast<std::uint64_t>(u >> 64);
                    p2 = static_cast<std::uint64_t>(u);
                    u = static_cast<unsigned __int128>(b2) * e1 + p3 + static_cast<std::uint64_t>(u >> 64);
                    p3 = static_cast<std::uint64_t>(u);
                    p4 = p4 + b3 * e1 + static_cast<std::uint64_t>(u >> 64);
                }

                auto& dst = acc[j].limb;
                if (!erow[j].neg) {
                    unsigned __int128 s = static_cast<unsigned __int128>(dst[0]) + p0;
                    dst[0] = static_cast<std::uint64_t>(s);
                    s = static_cast<unsigned __int128>(dst[1]) + p1 + static_cast<std::uint64_t>(s >> 64);
                    dst[1] = static_cast<std::uint64_t>(s);
                    s = static_cast<unsigned __int128>(dst[2]) + p2 + static_cast<std::uint64_t>(s >> 64);
                    dst[2] = static_cast<std::uint64_t>(s);
                    s = static_cast<unsigned __int128>(dst[3]) + p3 + static_cast<std::uint64_t>(s >> 64);
                    dst[3] = static_cast<std::uint64_t>(s);
                    dst[4] = dst[4] + p4 + static_cast<std::uint64_t>(s >> 64);
                } else {
                    unsigned __int128 s = static_cast<unsigned __int128>(dst[0]) + (~p0) + 1ULL;
                    dst[0] = static_cast<std::uint64_t>(s);
                    s = static_cast<unsigned __int128>(dst[1]) + (~p1) + static_cast<std::uint64_t>(s >> 64);
                    dst[1] = static_cast<std::uint64_t>(s);
                    s = static_cast<unsigned __int128>(dst[2]) + (~p2) + static_cast<std::uint64_t>(s >> 64);
                    dst[2] = static_cast<std::uint64_t>(s);
                    s = static_cast<unsigned __int128>(dst[3]) + (~p3) + static_cast<std::uint64_t>(s >> 64);
                    dst[3] = static_cast<std::uint64_t>(s);
                    dst[4] = dst[4] + (~p4) + static_cast<std::uint64_t>(s >> 64);
                }
            }
        }
    }
}

void mask_accumulator_pow2(std::vector<Word>& acc, unsigned a_bits) {
    const unsigned limbs = (a_bits + 63) / 64;
    const unsigned top_bits = a_bits % 64;
    const std::uint64_t top_mask = top_bits ? ((1ULL << top_bits) - 1ULL) : ~0ULL;
    for (auto& w : acc) {
        w.limb[limbs - 1] &= top_mask;
        for (std::size_t k = limbs; k < w.limb.size(); ++k) w.limb[k] = 0;
    }
}

// Bit-exact MSB-first Writer / Reader supporting per-block bit buffers for thread-safe parallel packing.
class BitWriter {
    std::uint64_t target_, pos_ = 0;
public:
    std::vector<unsigned char> bytes;
    explicit BitWriter(std::uint64_t bits) : target_(bits), bytes(static_cast<std::size_t>((bits + 7) / 8), 0) {}
    void bit(unsigned b) {
        if (b > 1 || pos_ >= target_) throw std::runtime_error("BitWriter overflow");
        if (b) bytes[pos_ / 8] |= static_cast<unsigned char>(1U << (7 - (pos_ % 8)));
        ++pos_;
    }
    void word(const Word& w, unsigned bits) {
        for (unsigned j = bits; j; --j)
            bit(static_cast<unsigned>((w.limb[(j - 1) / 64] >> ((j - 1) % 64)) & 1ULL));
    }
    void seed(const Seed& s) {
        for (auto c : s)
            for (unsigned j = 8; j; --j) bit((c >> (j - 1)) & 1U);
    }
    void append_bits(const std::vector<unsigned char>& block_bits) {
        for (unsigned char b : block_bits) bit(b);
    }
    void finish() const {
        if (pos_ != target_) throw std::runtime_error("BitWriter size mismatch");
    }
};

class BitReader {
    const std::vector<unsigned char>& bytes_;
    std::uint64_t target_, pos_ = 0;
public:
    BitReader(const std::vector<unsigned char>& bytes, std::uint64_t bits) : bytes_(bytes), target_(bits) {
        if (bytes.size() != (bits + 7) / 8) throw std::runtime_error("Ciphertext byte length mismatch");
    }
    unsigned bit() {
        if (pos_ >= target_) throw std::runtime_error("Truncated ciphertext");
        const unsigned b = (bytes_[pos_ / 8] >> (7 - (pos_ % 8))) & 1U;
        ++pos_;
        return b;
    }
    Word word(unsigned bits) {
        Word w;
        for (unsigned j = bits; j; --j) w.limb[(j - 1) / 64] |= mp_limb_t(bit()) << ((j - 1) % 64);
        return w;
    }
    Seed seed() {
        Seed s{};
        for (auto& c : s)
            for (unsigned j = 0; j < 8; ++j) c = static_cast<unsigned char>((c << 1) | bit());
        return s;
    }
    void finish() const {
        if (pos_ != target_) throw std::runtime_error("Unread ciphertext bits");
        if (target_ % 8 && (bytes_.back() & ((1U << (8 - target_ % 8)) - 1U)))
            throw std::runtime_error("Noncanonical final-byte padding");
    }
};

std::vector<unsigned char> extract_block_info_bits(const std::vector<Big>& b,
                                                   const Profile& p,
                                                   const Seed& seed,
                                                   std::uint64_t block) {
    auto coeff = integer_transform(b, true);
    for (auto& z : coeff) mpz_fdiv_r_2exp(z.get_mpz_t(), z.get_mpz_t(), p.a);
    std::vector<unsigned char> out;
    out.reserve(static_cast<std::size_t>(p.info_per_block()));
    for (unsigned i = 0; i < p.a; ++i) {
        const auto& F = p.layout.frozen[i];
        const auto fixed = F.empty() ? std::vector<unsigned>{} : frozen_bits(seed, block, i + 1, F.size());
        std::size_t idx = 0;
        for (unsigned j = 0; j < p.layout.N; ++j) {
            const unsigned bit = mpz_tstbit(coeff[j].get_mpz_t(), i) != 0;
            if (idx < F.size() && F[idx] == j) {
                if (bit != fixed[idx++]) throw std::runtime_error("Frozen coefficient/seed mismatch");
            } else {
                out.push_back(static_cast<unsigned char>(bit));
            }
        }
    }
    return out;
}

std::vector<Word> unpack_polar_block(BitReader& in, const Profile& p, const Modulus& mod,
                                     const Seed& seed, std::uint64_t block) {
    std::vector<Big> coeff(p.layout.N);
    for (unsigned i = 0; i < p.a; ++i) {
        const auto& F = p.layout.frozen[i];
        const auto fixed = F.empty() ? std::vector<unsigned>{} : frozen_bits(seed, block, i + 1, F.size());
        std::size_t idx = 0;
        for (unsigned j = 0; j < p.layout.N; ++j) {
            const unsigned bit = (idx < F.size() && F[idx] == j) ? fixed[idx++] : in.bit();
            if (bit) mpz_setbit(coeff[j].get_mpz_t(), i);
        }
    }
    auto b = integer_transform(coeff, false);
    std::vector<Word> res;
    res.reserve(p.layout.N);
    for (const auto& z : b) res.push_back(mod.encode(z));
    return res;
}

// Thread-local stateless column generator matching R46-EncDec-test-matrix-AES256CTR-v1 exactly.
class MatrixColumnGenerator {
    const Profile& p_;
    const Modulus& mod_;
    std::array<unsigned char, 32> key_{};
    std::vector<unsigned char> zeros_, buffer_;
    EVP_CIPHER_CTX* ctx_ = nullptr;
public:
    MatrixColumnGenerator(const Profile& p, const Modulus& mod, const Seed& seed)
        : p_(p), mod_(mod),
          zeros_(std::size_t(p.n) * ((p.a + 7) / 8), 0),
          buffer_(zeros_.size() + 16, 0) {
        const std::string domain = "R46-EncDec-test-matrix-AES256CTR-v1/" + p.id + "/";
        std::vector<unsigned char> input(domain.begin(), domain.end());
        input.insert(input.end(), seed.begin(), seed.end());
        const auto derived = shake256(input, 32);
        std::copy(derived.begin(), derived.end(), key_.begin());
        ctx_ = EVP_CIPHER_CTX_new();
        if (!ctx_) throw std::bad_alloc();
    }
    ~MatrixColumnGenerator() { EVP_CIPHER_CTX_free(ctx_); }
    MatrixColumnGenerator(const MatrixColumnGenerator&) = delete;
    MatrixColumnGenerator& operator=(const MatrixColumnGenerator&) = delete;

    void generate_column(std::uint64_t column, Word* dst_col) {
        std::array<unsigned char, 16> iv{};
        for (unsigned j = 0; j < 8; ++j) iv[j] = static_cast<unsigned char>(column >> (56 - 8 * j));
#ifdef __APPLE__
        CCCryptorRef cryptor = nullptr;
        std::size_t written = 0;
        if (CCCryptorCreateWithMode(kCCEncrypt, kCCModeCTR, kCCAlgorithmAES, ccNoPadding,
                                    iv.data(), key_.data(), key_.size(), nullptr, 0, 0,
                                    kCCModeOptionCTR_BE, &cryptor) != kCCSuccess)
            throw std::runtime_error("CommonCrypto AES init failed");
        const auto status = CCCryptorUpdate(cryptor, zeros_.data(), zeros_.size(),
                                            buffer_.data(), buffer_.size(), &written);
        CCCryptorRelease(cryptor);
        if (status != kCCSuccess || written != zeros_.size())
            throw std::runtime_error("CommonCrypto AES update failed");
#else
        int written = 0, tail = 0;
        if (EVP_EncryptInit_ex(ctx_, EVP_aes_256_ctr(), nullptr, key_.data(), iv.data()) != 1 ||
            EVP_EncryptUpdate(ctx_, buffer_.data(), &written, zeros_.data(), static_cast<int>(zeros_.size())) != 1 ||
            EVP_EncryptFinal_ex(ctx_, buffer_.data() + written, &tail) != 1 ||
            written + tail != static_cast<int>(zeros_.size()))
            throw std::runtime_error("OpenSSL AES-256-CTR failed");
#endif
        const auto bytes = (p_.a + 7) / 8;
        const unsigned top_bits = p_.a % 64;
        const mp_limb_t top_mask = top_bits ? ((mp_limb_t(1) << top_bits) - 1) : ~mp_limb_t(0);
        for (unsigned row = 0; row < p_.n; ++row) {
            Word val;
            std::memcpy(val.limb.data(), buffer_.data() + std::size_t(row) * bytes, bytes);
            if (top_bits) val.limb[mod_.limbs - 1] &= top_mask;
            dst_col[row] = val;
        }
    }
};

Seed derive_kem_session_key(const std::vector<unsigned>& mu_bits) {
    const std::string prefix = "LWQ-IBKEM-v1/session-key/";
    std::vector<unsigned char> in(prefix.begin(), prefix.end());
    std::vector<unsigned char> packed((mu_bits.size() + 7) / 8, 0);
    for (std::size_t i = 0; i < mu_bits.size(); ++i)
        if (mu_bits[i]) packed[i / 8] |= static_cast<unsigned char>(1U << (7 - (i % 8)));
    in.insert(in.end(), packed.begin(), packed.end());
    const auto out = shake256(in, 32);
    Seed k{};
    std::copy(out.begin(), out.end(), k.begin());
    return k;
}

struct SpaceFixture {
    Seed matrix_seed{}, key_seed{};
    unsigned slots = 256;
    unsigned pack_bytes = 14;
    std::uint64_t flash_file_bytes = 0;
    fs::path flash_key_path;
    std::vector<Word> U0; // column-major: [slots][n], so U0_col(j) = U0.data() + j * n
    double prep_seconds = 0;
};

// Prepares an exact algebraic testbed fixture (M, E_ID, U_0) satisfying M * E_ID == U_0 (mod q),
// materializing the full d x slots narrow signed key E_ID on disk (simulating onboard NAND Flash).
// For slots > 1, uses B = 16 independent full-length Gaussian basis columns G_0..G_{B-1} ~ D_{Z^d, sigma/2}
// combined via deterministic 4-sparse signed combinations T in {-1,0,+1}^{B x slots} so every entry of E_ID
// has variance 4*(sigma/2)^2/(2*pi) = sigma^2/(2*pi), full 2-limb signed width, and exact U_0 = (M*G)*T mod q,
// while Decaps blindly streams all d*slots entries from the multi-GiB Flash file without knowing (G, T).
SpaceFixture prepare_space_fixture(const Profile& p, const Modulus& mod, unsigned slots,
                                   const fs::path& flash_dir, int build_threads) {
    const double t0 = wall_now();
    SpaceFixture f;
    f.slots = slots;
    f.pack_bytes = p.narrow_key_bytes();
    f.U0.assign(std::size_t(slots) * p.n, Word{});

    // Deterministic fixture seeds for full cross-thread & cross-platform reproducibility.
    const auto ms = shake256({'S','P','J','-','m','a','t','r','i','x','-', static_cast<unsigned char>(p.a)}, 32);
    const auto ks = shake256({'S','P','J','-','k','e','y','g','e','n','-', static_cast<unsigned char>(p.a)}, 32);
    std::copy(ms.begin(), ms.end(), f.matrix_seed.begin());
    std::copy(ks.begin(), ks.end(), f.key_seed.begin());

    fs::create_directories(flash_dir);
    f.flash_key_path = flash_dir / (p.id + "_flash_sk_" + std::to_string(slots) + ".bin");
    f.flash_file_bytes = p.d() * std::uint64_t(slots) * f.pack_bytes;

    const unsigned B = (slots == 1) ? 1U : 16U;
    const Big sub_sigma = (slots == 1) ? p.sigma : Big(p.sigma / 2);
    std::vector<NarrowSigned> G(std::size_t(B) * static_cast<std::size_t>(p.d()));

    std::cout << "  [" << p.id << "] Sampling " << B << " full-length Gaussian basis columns (d=" << p.d() << ")..." << std::endl;
#ifdef _OPENMP
    #pragma omp parallel for num_threads(build_threads) schedule(static)
#endif
    for (unsigned b = 0; b < B; ++b) {
        Rng rng(f.key_seed, "offline-space-basis/" + p.id + "/" + std::to_string(b));
        SampleStats local_stats;
        for (std::uint64_t i = 0; i < p.d(); ++i) {
            Big z = discrete_gaussian(sub_sigma, rng, local_stats);
            G[std::size_t(b) * static_cast<std::size_t>(p.d()) + static_cast<std::size_t>(i)] =
                big_to_narrow(z, f.pack_bytes);
        }
    }

    // Build T in {-1, 0, +1}^{B x slots}: for slots==1, T=[1]; for slots>1, weight-4 signed combinations per slot.
    std::vector<int> T(std::size_t(B) * slots, 0);
    if (slots == 1) {
        T[0] = 1;
    } else {
        Rng trng(f.key_seed, "offline-space-mixing/" + p.id);
        for (unsigned j = 0; j < slots; ++j) {
            unsigned chosen = 0;
            while (chosen < 4) {
                const unsigned idx = static_cast<unsigned>(trng.below(Big(B)).get_ui());
                if (T[std::size_t(idx) * slots + j] == 0) {
                    T[std::size_t(idx) * slots + j] = trng.bit() ? 1 : -1;
                    ++chosen;
                }
            }
        }
    }

    // Compute W = M * G mod q in Z_q^{n x B} using compact 32-column thread tiles (~12.9 MB/thread).
    std::cout << "  [" << p.id << "] Computing algebraic public target U_0 = M * E_ID mod q (" << build_threads << " threads)..." << std::endl;
    std::vector<Word> W(std::size_t(p.n) * B, Word{});
    constexpr unsigned prep_tile = 32;
    const std::uint64_t prep_chunks = p.d() / prep_tile;

#ifdef _OPENMP
    #pragma omp parallel num_threads(build_threads)
#endif
    {
        MatrixColumnGenerator gen(p, mod, f.matrix_seed);
        std::vector<Word> col_buf(std::size_t(prep_tile) * p.n);
        std::vector<Word> m_row_block(prep_tile);
        std::vector<NarrowSigned> g_sub(std::size_t(prep_tile) * B);
        std::vector<Word> W_local(std::size_t(p.n) * B, Word{});
        std::vector<Word> row_acc(B, Word{});

#ifdef _OPENMP
        #pragma omp for schedule(dynamic, 16)
#endif
        for (std::uint64_t chk = 0; chk < prep_chunks; ++chk) {
            const std::uint64_t base = chk * prep_tile;
            for (unsigned c = 0; c < prep_tile; ++c) {
                gen.generate_column(base + c, col_buf.data() + std::size_t(c) * p.n);
                for (unsigned b = 0; b < B; ++b)
                    g_sub[std::size_t(c) * B + b] = G[std::size_t(b) * static_cast<std::size_t>(p.d()) + static_cast<std::size_t>(base + c)];
            }
            for (unsigned row = 0; row < p.n; ++row) {
                for (unsigned c = 0; c < prep_tile; ++c)
                    m_row_block[c] = col_buf[std::size_t(c) * p.n + row];
                std::fill(row_acc.begin(), row_acc.end(), Word{});
                accumulate_narrow_block_pow2(row_acc, m_row_block.data(), g_sub.data(), prep_tile, B, p.a);
                mask_accumulator_pow2(row_acc, p.a);
                for (unsigned b = 0; b < B; ++b)
                    W_local[std::size_t(row) * B + b] = mod.add(W_local[std::size_t(row) * B + b], row_acc[b]);
            }
        }
#ifdef _OPENMP
        #pragma omp critical
#endif
        {
            for (std::size_t idx = 0; idx < W.size(); ++idx)
                W[idx] = mod.add(W[idx], W_local[idx]);
        }
    }

    // Multiply U0 = W * T mod q (stored column-major [slots][n] for fast dot(U0_j, s) during Encaps).
    for (unsigned j = 0; j < slots; ++j) {
        for (unsigned row = 0; row < p.n; ++row) {
            Word sum{};
            for (unsigned b = 0; b < B; ++b) {
                const int coeff = T[std::size_t(b) * slots + j];
                if (coeff == 1) sum = mod.add(sum, W[std::size_t(row) * B + b]);
                else if (coeff == -1) sum = mod.sub(sum, W[std::size_t(row) * B + b]);
            }
            f.U0[std::size_t(j) * p.n + row] = sum;
        }
    }

    // Materialize full E_ID = G * T on disk in block-row-major narrow signed layout:
    // [total_blocks][N][slots][pack_bytes] (~2.89 GiB for C-MPK, ~2.69 GiB for C-CT).
    const std::uint64_t total_blocks = p.blocks();
    std::cout << "  [" << p.id << "] Writing full Flash-resident narrow secret key ("
              << std::fixed << std::setprecision(3) << (f.flash_file_bytes / (1024.0 * 1024.0 * 1024.0))
              << " GiB) to " << f.flash_key_path.filename().string() << "..." << std::endl;
    {
        std::ofstream out(f.flash_key_path, std::ios::binary | std::ios::trunc);
        if (!out) throw std::runtime_error("Cannot open Flash key file for writing");
        const std::size_t block_bytes = std::size_t(p.layout.N) * slots * f.pack_bytes;
        std::vector<unsigned char> raw_block(block_bytes);
        for (std::uint64_t blk = 0; blk < total_blocks; ++blk) {
            const std::uint64_t base = blk * p.layout.N;
#ifdef _OPENMP
            #pragma omp parallel for num_threads(build_threads) schedule(static)
#endif
            for (unsigned r = 0; r < p.layout.N; ++r) {
                const std::size_t global_row = static_cast<std::size_t>(base + r);
                for (unsigned j = 0; j < slots; ++j) {
                    Big val = 0;
                    for (unsigned b = 0; b < B; ++b) {
                        const int coeff = T[std::size_t(b) * slots + j];
                        if (coeff != 0) {
                            Big gval = narrow_to_big(G[std::size_t(b) * static_cast<std::size_t>(p.d()) + global_row]);
                            val += (coeff > 0) ? gval : Big(-gval);
                        }
                    }
                    const NarrowSigned ns = big_to_narrow(val, f.pack_bytes);
                    pack_narrow_entry(raw_block.data() + (std::size_t(r) * slots + j) * f.pack_bytes,
                                      ns, f.pack_bytes);
                }
            }
            out.write(reinterpret_cast<const char*>(raw_block.data()), static_cast<std::streamsize>(raw_block.size()));
            if (!out) throw std::runtime_error("Flash key file write error");
        }
    }
    if (fs::file_size(f.flash_key_path) != f.flash_file_bytes)
        throw std::runtime_error("Flash key file byte count mismatch");

    f.prep_seconds = wall_now() - t0;
    std::cout << "  [" << p.id << "] Fixture ready in " << std::fixed << std::setprecision(2)
              << f.prep_seconds << " s.\n";
    return f;
}

struct EncMetrics {
    double scalar_sec = 0;
    double matvec_sec = 0;
    double feed_sec = 0;
    double quant_sec = 0;
    double pack_sec = 0;
    double core_sec = 0;
    double harness_sec = 0;
    std::uint64_t vector_decisions = 0;
    std::uint64_t retries = 0;
    std::uint64_t fallback_aborts = 0;
    unsigned max_precision = 0;
    std::string ct_sha256;
};

std::vector<unsigned char> encaps_parallel(const Profile& p, const Modulus& mod, const SpaceFixture& f,
                                           const Seed& trial_seed, int num_threads,
                                           std::vector<unsigned>& mu_out, Seed& k_sess_out,
                                           EncMetrics& m) {
    const double t_harness0 = wall_now();

    // Stage 1: Secret s, 256-bit message mu, 256 scalar Gaussian noises x_0, c_0 = U_0^T s + x_0 + mu*(q/2), K_sess = H_kem(mu).
    const double t_sc0 = wall_now();
    std::vector<Word> s(p.n);
    std::vector<Word> c0(f.slots);
    mu_out.resize(f.slots);
    Seed public_seed{};
    SampleStats scalar_stats;
    {
        Rng rng(trial_seed, "ibkem-scalar/" + p.id);
        for (unsigned j = 0; j < f.slots; ++j) mu_out[j] = rng.bit();
        k_sess_out = derive_kem_session_key(mu_out);
        for (auto& z : s) z = mod.uniform(rng);
        const Word half_q = mod.encode(p.q / 2);
        for (unsigned j = 0; j < f.slots; ++j) {
            Word v = mod.dot(f.U0.data() + std::size_t(j) * p.n, s.data(), p.n);
            Word x0 = mod.encode(discrete_gaussian(p.r, rng, scalar_stats));
            v = mod.add(v, x0);
            if (mu_out[j]) v = mod.add(v, half_q);
            c0[j] = v;
        }
        Rng srng(trial_seed, "ibkem-public-seed/" + p.id);
        srng.fill(public_seed.data(), public_seed.size());
    }
    m.scalar_sec = wall_now() - t_sc0;

    // Stage 2: Matrix-vector product t = M_ID^T * s mod q in batches of (32 * num_threads) columns,
    // separating synthetic AES test-matrix supply (feed_sec) from parallel matrix arithmetic (matvec_sec).
    std::vector<Word> t_vec(static_cast<std::size_t>(p.d()));
    const std::size_t batch_cols = std::size_t(32) * static_cast<std::size_t>(std::max(1, num_threads));
    std::vector<Word> batch_tile(batch_cols * p.n);

    for (std::uint64_t offset = 0; offset < p.d(); offset += batch_cols) {
        const std::size_t count = static_cast<std::size_t>(std::min<std::uint64_t>(batch_cols, p.d() - offset));

        const double tf0 = wall_now();
#ifdef _OPENMP
        #pragma omp parallel num_threads(num_threads)
#endif
        {
            MatrixColumnGenerator gen(p, mod, f.matrix_seed);
#ifdef _OPENMP
            #pragma omp for schedule(static)
#endif
            for (std::size_t c = 0; c < count; ++c) {
                gen.generate_column(offset + c, batch_tile.data() + c * p.n);
            }
        }
        m.feed_sec += (wall_now() - tf0);

        const double tm0 = wall_now();
#ifdef _OPENMP
        #pragma omp parallel for num_threads(num_threads) schedule(static)
#endif
        for (std::size_t c = 0; c < count; ++c) {
            t_vec[static_cast<std::size_t>(offset) + c] =
                mod.dot(batch_tile.data() + c * p.n, s.data(), p.n);
        }
        m.matvec_sec += (wall_now() - tm0);
    }
    // Release batch_tile early to keep ground memory footprint low.
    std::vector<Word>().swap(batch_tile);

    // Stage 3: Carry-aware polar quantization across all d/N independent 256-coordinate blocks,
    // using per-block domain-separated deterministic RNG so output is invariant to num_threads.
    const std::uint64_t nblocks = p.blocks();
    std::vector<std::vector<unsigned char>> block_info(static_cast<std::size_t>(nblocks));
    std::uint64_t total_decisions = 0, total_retries = 0, total_aborts = 0;
    unsigned max_prec = 0;

    const double tq0 = wall_now();
#ifdef _OPENMP
    #pragma omp parallel num_threads(num_threads)
#endif
    {
        SampleStats local_stats;
#ifdef _OPENMP
        #pragma omp for schedule(dynamic, 1)
#endif
        for (std::uint64_t blk = 0; blk < nblocks; ++blk) {
            std::vector<Big> src;
            src.reserve(p.layout.N);
            const std::size_t base = static_cast<std::size_t>(blk * p.layout.N);
            for (unsigned j = 0; j < p.layout.N; ++j) src.push_back(to_big(t_vec[base + j]));
            Rng brng(trial_seed, "ibkem-enc-block/" + p.id + "/" + std::to_string(blk));
            auto b_rec = polar_sample_block(src, p.layout, public_seed, blk, brng, local_stats, true);
            block_info[static_cast<std::size_t>(blk)] = extract_block_info_bits(b_rec, p, public_seed, blk);
        }
#ifdef _OPENMP
        #pragma omp critical
#endif
        {
            total_decisions += local_stats.decisions;
            total_retries += local_stats.retries;
            total_aborts += local_stats.fallback_aborts;
            max_prec = std::max(max_prec, local_stats.max_precision);
        }
    }
    m.quant_sec = wall_now() - tq0;
    std::vector<Word>().swap(t_vec);

    // Stage 4: Bit-pack (c_0[0..slots-1], xi, I[0..nblocks-1]).
    const double tp0 = wall_now();
    BitWriter writer(p.ct_bits(f.slots));
    for (unsigned j = 0; j < f.slots; ++j) writer.word(c0[j], p.a);
    writer.seed(public_seed);
    for (std::uint64_t blk = 0; blk < nblocks; ++blk) {
        writer.append_bits(block_info[static_cast<std::size_t>(blk)]);
        std::vector<unsigned char>().swap(block_info[static_cast<std::size_t>(blk)]);
    }
    writer.finish();
    m.pack_sec = wall_now() - tp0;

    m.core_sec = m.scalar_sec + m.matvec_sec + m.quant_sec + m.pack_sec;
    m.harness_sec = wall_now() - t_harness0;
    m.vector_decisions = total_decisions;
    m.retries = total_retries;
    m.fallback_aborts = total_aborts;
    m.max_precision = max_prec;
    m.ct_sha256 = bytes_sha256(writer.bytes.data(), writer.bytes.size());
    return std::move(writer.bytes);
}

struct DecMetrics {
    double unpack_sec = 0;
    double flash_io_sec = 0;
    double dot_sec = 0;
    double decision_sec = 0;
    double compute_sec = 0; // unpack + dot + decision (excluding Flash file read)
    double total_sec = 0;   // unpack + dot + decision + flash_io
    std::uint64_t working_ram_bytes = 0;
    std::uint64_t standalone_rss_bytes = 0;
    bool ok = false;
};

Seed decaps_flash_streaming(const Profile& p, const Modulus& mod, const SpaceFixture& f,
                            const std::vector<unsigned char>& ciphertext, int dec_threads,
                            std::vector<unsigned>& mu_recovered, DecMetrics& dm) {
    const double t_total0 = wall_now();
    std::ifstream flash_in(f.flash_key_path, std::ios::binary);
    if (!flash_in) throw std::runtime_error("Cannot open Flash key file for Decaps");

    BitReader reader(ciphertext, p.ct_bits(f.slots));
    std::vector<Word> c0(f.slots);
    Seed seed{};

    const double tu0 = wall_now();
    for (unsigned j = 0; j < f.slots; ++j) {
        c0[j] = reader.word(p.a);
        if (to_big(c0[j]) >= p.q) throw std::runtime_error("Noncanonical scalar slot");
    }
    seed = reader.seed();
    dm.unpack_sec += (wall_now() - tu0);

    const std::size_t block_raw_bytes = std::size_t(p.layout.N) * f.slots * f.pack_bytes;
    std::vector<unsigned char> raw_tile(block_raw_bytes);
    std::vector<NarrowSigned> narrow_tile(std::size_t(p.layout.N) * f.slots);
    std::vector<Word> inner(f.slots, Word{});

    // Exact standalone receiver dynamic buffer accounting:
    // ciphertext + raw_tile + narrow_tile + c0 + inner + single 256-word polar block.
    dm.working_ram_bytes = ciphertext.size() + raw_tile.size() +
                           narrow_tile.size() * sizeof(NarrowSigned) +
                           (c0.size() + inner.size() + p.layout.N) * sizeof(Word);

    const std::uint64_t nblocks = p.blocks();
    for (std::uint64_t blk = 0; blk < nblocks; ++blk) {
        const double tub = wall_now();
        std::vector<Word> b_blk = unpack_polar_block(reader, p, mod, seed, blk);
        dm.unpack_sec += (wall_now() - tub);

        const double tio = wall_now();
        flash_in.read(reinterpret_cast<char*>(raw_tile.data()), static_cast<std::streamsize>(raw_tile.size()));
        if (static_cast<std::size_t>(flash_in.gcount()) != raw_tile.size())
            throw std::runtime_error("Short read on Flash secret-key stream");
        dm.flash_io_sec += (wall_now() - tio);

        const double tdot = wall_now();
        const std::size_t total_entries = std::size_t(p.layout.N) * f.slots;
        if (dec_threads <= 1) {
            for (std::size_t idx = 0; idx < total_entries; ++idx)
                narrow_tile[idx] = unpack_narrow_entry(raw_tile.data() + idx * f.pack_bytes, f.pack_bytes);
            accumulate_narrow_block_pow2(inner, b_blk.data(), narrow_tile.data(), p.layout.N, f.slots, p.a);
        } else {
#ifdef _OPENMP
            #pragma omp parallel for num_threads(dec_threads) schedule(static)
#endif
            for (std::size_t idx = 0; idx < total_entries; ++idx)
                narrow_tile[idx] = unpack_narrow_entry(raw_tile.data() + idx * f.pack_bytes, f.pack_bytes);
            // Partition across slots (no inter-thread contention on inner[j]!).
#ifdef _OPENMP
            #pragma omp parallel num_threads(dec_threads)
#endif
            {
#ifdef _OPENMP
                const int tid = omp_get_thread_num();
                const int nth = omp_get_num_threads();
#else
                const int tid = 0, nth = 1;
#endif
                const std::size_t s_begin = (std::size_t(tid) * f.slots) / static_cast<std::size_t>(nth);
                const std::size_t s_end = (std::size_t(tid + 1) * f.slots) / static_cast<std::size_t>(nth);
                if (s_begin < s_end) {
                    const std::size_t sub_slots = s_end - s_begin;
                    std::vector<Word> sub_acc(sub_slots);
                    for (std::size_t j = 0; j < sub_slots; ++j) sub_acc[j] = inner[s_begin + j];
                    std::vector<NarrowSigned> sub_key(std::size_t(p.layout.N) * sub_slots);
                    for (unsigned r = 0; r < p.layout.N; ++r)
                        for (std::size_t j = 0; j < sub_slots; ++j)
                            sub_key[std::size_t(r) * sub_slots + j] = narrow_tile[std::size_t(r) * f.slots + s_begin + j];
                    accumulate_narrow_block_pow2(sub_acc, b_blk.data(), sub_key.data(), p.layout.N, sub_slots, p.a);
                    for (std::size_t j = 0; j < sub_slots; ++j) inner[s_begin + j] = sub_acc[j];
                }
            }
        }
        dm.dot_sec += (wall_now() - tdot);
    }

    const double tdec0 = wall_now();
    reader.finish();
    mask_accumulator_pow2(inner, p.a);
    mu_recovered.resize(f.slots);
    const Big half = p.q / 2;
    for (unsigned j = 0; j < f.slots; ++j) {
        const Big v = to_big(mod.sub(c0[j], inner[j]));
        const Big d0 = std::min(v, Big(p.q - v));
        Big d1 = abs(v - half);
        d1 = std::min(d1, Big(p.q - d1));
        mu_recovered[j] = (d1 < d0) ? 1U : 0U;
    }
    Seed k_rec = derive_kem_session_key(mu_recovered);
    dm.decision_sec = wall_now() - tdec0;
    dm.total_sec = wall_now() - t_total0;
    dm.compute_sec = dm.unpack_sec + dm.dot_sec + dm.decision_sec;
    return k_rec;
}

bool space_selftest() {
    if (!arithmetic_selftest() || !sampler_selftest()) return false;

    // 1. Test narrow signed pack/unpack and fast truncated mod-2^a kernel against exact GMP oracle
    //    at both 4-limb (a=239) and 5-limb (a=270) moduli, including negative extremes and carries.
    Seed seed{};
    for (unsigned i = 0; i < 32; ++i) seed[i] = static_cast<unsigned char>(i + 7);
    Rng rng(seed, "space-kernel-selftest");

    for (const unsigned a : {239U, 270U}) {
        const unsigned pack_bytes = (a == 239U) ? 14U : 16U;
        const Big q = Big(1) << a;
        Modulus mod(q.get_str(), a);
        const std::size_t rows = 16, slots = 19;
        std::vector<Word> b_vec(rows);
        std::vector<NarrowSigned> key_blk(rows * slots);
        std::vector<Big> oracle(slots, 0);

        for (std::size_t r = 0; r < rows; ++r) {
            Big bv = (r == 0) ? Big(q - 1) : rng.below(q);
            b_vec[r] = to_word(bv);
            for (std::size_t j = 0; j < slots; ++j) {
                const unsigned max_bits = pack_bytes * 8 - 2;
                Big mag = (j == 0 && r == 0) ? ((Big(1) << max_bits) - 1) : rng.below(Big(1) << max_bits);
                if ((r + j) % 2 == 1) mag = -mag;
                if (j == 3) mag = 0;
                const auto ns = big_to_narrow(mag, pack_bytes);
                unsigned char buf[16]{};
                pack_narrow_entry(buf, ns, pack_bytes);
                const auto unpacked = unpack_narrow_entry(buf, pack_bytes);
                if (narrow_to_big(unpacked) != mag) return false;
                key_blk[r * slots + j] = unpacked;
                oracle[j] += bv * mag;
            }
        }
        std::vector<Word> acc(slots, Word{});
        accumulate_narrow_block_pow2(acc, b_vec.data(), key_blk.data(), rows, slots, a);
        mask_accumulator_pow2(acc, a);
        for (std::size_t j = 0; j < slots; ++j) {
            Big expected;
            mpz_mod(expected.get_mpz_t(), oracle[j].get_mpz_t(), q.get_mpz_t());
            if (to_big(acc[j]) != expected) return false;
        }
    }

    // 2. End-to-end miniature 256-slot IB-KEM + cross-thread SHA-256 invariance test (1 vs 4 threads)
    Profile mini;
    mini.id = "mini_selftest";
    mini.scheme = "Ours";
    mini.n = 8;
    mini.m = 16; // d = 32, N = 8 -> 4 blocks
    mini.a = 239;
    mini.q = Big(1) << 239;
    mini.r = 16;
    mini.S = 64;
    mini.sigma = Big(1) << 100;
    mini.polar = true;
    mini.layout.a = 239;
    mini.layout.N = 8;
    mini.layout.stop = 12;
    mini.layout.width = 64;
    mini.layout.frozen.resize(239);
    for (unsigned l = 0; l < 6; ++l) mini.layout.frozen[l] = {0, 1, 2, 3, 4, 5, 6, 7};
    mini.layout.frozen[6] = {0, 1, 2, 3};
    validate_layout(mini.layout);

    Modulus mod(mini.q.get_str(), mini.a);
    const fs::path tmp_dir = fs::temp_directory_path() / "lwq_ibkem_selftest_tmp";
    auto fix = prepare_space_fixture(mini, mod, 256, tmp_dir, 2);

    Seed trial_seed{};
    for (unsigned i = 0; i < 32; ++i) trial_seed[i] = static_cast<unsigned char>(0xA5U ^ i);
    std::vector<unsigned> mu1, mu4, rec1, rec4;
    Seed k1{}, k4{};
    EncMetrics em1, em4;
    auto ct1 = encaps_parallel(mini, mod, fix, trial_seed, 1, mu1, k1, em1);
    auto ct4 = encaps_parallel(mini, mod, fix, trial_seed, 4, mu4, k4, em4);
    if (ct1 != ct4 || em1.ct_sha256 != em4.ct_sha256 || k1 != k4 || mu1 != mu4) {
        fs::remove_all(tmp_dir);
        return false;
    }
    DecMetrics dm1, dm4;
    auto dk1 = decaps_flash_streaming(mini, mod, fix, ct1, 1, rec1, dm1);
    auto dk4 = decaps_flash_streaming(mini, mod, fix, ct4, 4, rec4, dm4);
    fs::remove_all(tmp_dir);
    if (dk1 != k1 || dk4 != k1 || rec1 != mu1 || rec4 != mu1) return false;
    return true;
}

} // namespace

int main(int argc, char** argv) {
    try {
        install_memory_limit(1500000000ULL);
        fs::path data_dir = fs::absolute(fs::path(argv[0])).parent_path().parent_path().parent_path() / "data";
        fs::path out_dir = "results/space_ibkem";
        std::string profiles_arg = "ours_mpk,ours_ct";
        std::string threads_arg = "1,2,4,8";
        std::string dec_threads_arg = "1,4";
        unsigned slots = 256;
        unsigned reps = 1;
        unsigned dec_reps = 3;
        bool selftest = false;
        bool keep_flash = false;
        fs::path standalone_ct_path, standalone_flash_path;
        std::string standalone_profile;
        int standalone_dec_threads = 1;

        for (int i = 1; i < argc; ++i) {
            const std::string arg = argv[i];
            auto next = [&]() {
                if (++i >= argc) throw std::invalid_argument("Missing value for " + arg);
                return std::string(argv[i]);
            };
            if (arg == "--selftest") selftest = true;
            else if (arg == "--data") data_dir = next();
            else if (arg == "--output") out_dir = next();
            else if (arg == "--profiles") profiles_arg = next();
            else if (arg == "--threads") threads_arg = next();
            else if (arg == "--dec-threads") dec_threads_arg = next();
            else if (arg == "--slots") slots = static_cast<unsigned>(decimal_u64(next()));
            else if (arg == "--repetitions") reps = static_cast<unsigned>(decimal_u64(next()));
            else if (arg == "--dec-repetitions") dec_reps = static_cast<unsigned>(decimal_u64(next()));
            else if (arg == "--keep-flash") keep_flash = true;
            else if (arg == "--standalone-decaps-profile") standalone_profile = next();
            else if (arg == "--standalone-ct") standalone_ct_path = next();
            else if (arg == "--standalone-flash") standalone_flash_path = next();
            else if (arg == "--standalone-threads") standalone_dec_threads = static_cast<int>(decimal_u64(next()));
            else if (arg == "--help") {
                std::cout << "Usage: ibkem_space_bench [--selftest] [--data DIR] [--output DIR]\n"
                          << "                         [--profiles ours_mpk,ours_ct] [--slots 256]\n"
                          << "                         [--threads 1,2,4,8] [--dec-threads 1,4]\n"
                          << "                         [--repetitions 1] [--keep-flash]\n";
                return 0;
            } else {
                throw std::invalid_argument("Unknown argument: " + arg);
            }
        }

        if (!standalone_profile.empty()) {
            const auto cfg_path = data_dir / (standalone_profile + ".cfg");
            Profile p = read_profile(cfg_path);
            Modulus mod(p.q.get_str(), p.a);
            SpaceFixture fix;
            fix.slots = slots;
            fix.pack_bytes = p.narrow_key_bytes();
            fix.flash_key_path = standalone_flash_path;
            fix.flash_file_bytes = fs::file_size(standalone_flash_path);
            std::ifstream ctin(standalone_ct_path, std::ios::binary);
            std::vector<unsigned char> ct((std::istreambuf_iterator<char>(ctin)), std::istreambuf_iterator<char>());
            DecMetrics dm;
            std::vector<unsigned> rec_mu;
            Seed rec_k = decaps_flash_streaming(p, mod, fix, ct, standalone_dec_threads, rec_mu, dm);
            std::cout << "STANDALONE_DECAPS_RSS_BYTES=" << peak_memory_bytes()
                      << " WORKING_BUF_BYTES=" << dm.working_ram_bytes
                      << " TOTAL_SEC=" << std::fixed << std::setprecision(6) << dm.total_sec
                      << " COMPUTE_SEC=" << dm.compute_sec
                      << " KEY_HEX=" << hex_seed(rec_k) << "\n";
            return 0;
        }

        if (selftest) {
            if (!space_selftest()) {
                std::cerr << "SPACE IB-KEM SELFTEST FAILED\n";
                return 1;
            }
            std::cout << "SPACE IB-KEM SELFTEST PASS (narrow 4/5-limb mod-2^a dot oracle, P_max=1536 fallback coset, 256-slot KEM roundtrip, 1-vs-4 thread SHA256 ciphertext invariance, OpenMP max_threads="
                      << max_available_threads() << ")\n";
            return 0;
        }

        std::vector<int> thread_list, dec_thread_list;
        for (const auto& t : split(threads_arg)) thread_list.push_back(static_cast<int>(decimal_u64(t)));
        for (const auto& t : split(dec_threads_arg)) dec_thread_list.push_back(static_cast<int>(decimal_u64(t)));
        const int max_build_threads = std::max(max_available_threads(),
                                               *std::max_element(thread_list.begin(), thread_list.end()));

        fs::create_directories(out_dir);
        std::ofstream enc_csv(out_dir / "encaps_scaling.csv");
        std::ofstream dec_csv(out_dir / "decaps_streaming.csv");
        enc_csv << "profile,slots,threads,rep,ct_bytes,flash_sk_bytes,scalar_sec,matvec_sec,quant_sec,pack_sec,enc_core_sec,feed_sec,harness_sec,decisions,retries,fallback_aborts,max_prec,peak_rss_bytes,ct_sha256\n";
        dec_csv << "profile,slots,dec_threads,rep,ct_bytes,flash_sk_bytes,unpack_sec,dot_sec,decision_sec,dec_compute_sec,flash_io_sec,dec_total_sec,working_ram_bytes,peak_rss_bytes,session_key_match\n";

        for (const auto& pid : split(profiles_arg)) {
            const auto cfg_path = data_dir / (pid + ".cfg");
            const auto it = expected_profile_sha256.find(pid);
            if (it == expected_profile_sha256.end() || file_sha256(cfg_path) != it->second)
                throw std::runtime_error("Profile SHA256 mismatch for " + pid);
            Profile p = read_profile(cfg_path);
            Modulus mod(p.q.get_str(), p.a);

            std::cout << "\n======================================================\n"
                      << "Profile: " << p.id << " (n=" << p.n << ", d=" << p.d()
                      << ", a=" << p.a << ", slots=" << slots
                      << ", ct=" << p.ct_bytes(slots) << " B = " << std::fixed << std::setprecision(4)
                      << (p.ct_bytes(slots) / (1024.0 * 1024.0)) << " MiB)\n"
                      << "======================================================" << std::endl;

            SpaceFixture fix = prepare_space_fixture(p, mod, slots, out_dir / "flash_tmp", max_build_threads);

            for (unsigned rep = 0; rep < reps; ++rep) {
                Seed trial_seed{};
                const auto ts = shake256({'S','P','J','-','t','r','i','a','l','-',
                                          static_cast<unsigned char>(p.a),
                                          static_cast<unsigned char>(rep)}, 32);
                std::copy(ts.begin(), ts.end(), trial_seed.begin());

                std::string ref_sha256;
                std::vector<unsigned char> saved_ct;
                std::vector<unsigned> ref_mu;
                Seed ref_ksess{};

                for (int th : thread_list) {
                    std::cout << "  [Encaps] " << p.id << " threads=" << th << " rep=" << rep << " ..." << std::endl;
                    EncMetrics em;
                    std::vector<unsigned> mu;
                    Seed ksess{};
                    auto ct = encaps_parallel(p, mod, fix, trial_seed, th, mu, ksess, em);
                    if (ref_sha256.empty()) {
                        ref_sha256 = em.ct_sha256;
                        saved_ct = std::move(ct);
                        ref_mu = mu;
                        ref_ksess = ksess;
                    } else if (em.ct_sha256 != ref_sha256 || ksess != ref_ksess) {
                        throw std::runtime_error("Cross-thread ciphertext determinism check FAILED!");
                    }
                    const auto rss = peak_memory_bytes();
                    std::cout << "    -> core=" << std::fixed << std::setprecision(3) << em.core_sec
                              << " s (matvec=" << em.matvec_sec << " s, quant=" << em.quant_sec
                              << " s, scalar=" << em.scalar_sec << " s, pack=" << em.pack_sec
                              << " s), aborts=" << em.fallback_aborts
                              << ", sha256=" << em.ct_sha256.substr(0, 16) << "..." << std::endl;
                    enc_csv << p.id << ',' << slots << ',' << th << ',' << rep << ','
                            << p.ct_bytes(slots) << ',' << fix.flash_file_bytes << ','
                            << std::fixed << std::setprecision(6)
                            << em.scalar_sec << ',' << em.matvec_sec << ',' << em.quant_sec << ','
                            << em.pack_sec << ',' << em.core_sec << ',' << em.feed_sec << ','
                            << em.harness_sec << ',' << em.vector_decisions << ','
                            << em.retries << ',' << em.fallback_aborts << ',' << em.max_precision << ','
                            << rss << ',' << em.ct_sha256 << '\n';
                    enc_csv.flush();
                }

                // Save ciphertext temporarily to measure fresh-process standalone receiver RSS via subprocess,
                // plus run dec_reps timed streaming Decaps trials per dec_threads setting.
                const fs::path tmp_ct_path = out_dir / "flash_tmp" / (p.id + "_ct.bin");
                {
                    std::ofstream ctout(tmp_ct_path, std::ios::binary | std::ios::trunc);
                    ctout.write(reinterpret_cast<const char*>(saved_ct.data()), static_cast<std::streamsize>(saved_ct.size()));
                }

                for (int dth : dec_thread_list) {
                    std::uint64_t standalone_rss = 0;
                    {
                        std::ostringstream cmd;
                        cmd << '"' << fs::absolute(fs::path(argv[0])).string() << '"'
                            << " --data " << '"' << data_dir.string() << '"'
                            << " --slots " << slots
                            << " --standalone-decaps-profile " << p.id
                            << " --standalone-ct " << '"' << tmp_ct_path.string() << '"'
                            << " --standalone-flash " << '"' << fix.flash_key_path.string() << '"'
                            << " --standalone-threads " << dth;
                        FILE* pipe = popen(cmd.str().c_str(), "r");
                        if (pipe) {
                            char linebuf[512];
                            while (fgets(linebuf, sizeof linebuf, pipe)) {
                                std::string sline(linebuf);
                                const auto pos = sline.find("STANDALONE_DECAPS_RSS_BYTES=");
                                if (pos != std::string::npos) {
                                    const auto end = sline.find(' ', pos + 28);
                                    standalone_rss = decimal_u64(sline.substr(pos + 28, end - (pos + 28)));
                                }
                            }
                            pclose(pipe);
                        }
                    }

                    for (unsigned drep = 0; drep < dec_reps; ++drep) {
                        std::cout << "  [Decaps] " << p.id << " dec_threads=" << dth << " drep=" << drep << " ..." << std::endl;
                        DecMetrics dm;
                        std::vector<unsigned> rec_mu;
                        Seed rec_k = decaps_flash_streaming(p, mod, fix, saved_ct, dth, rec_mu, dm);
                        const bool match = (rec_k == ref_ksess && rec_mu == ref_mu);
                        if (!match) throw std::runtime_error("256-bit session key recovery FAILED!");
                        const auto rss = standalone_rss ? standalone_rss : peak_memory_bytes();
                        std::cout << "    -> total=" << std::fixed << std::setprecision(3) << dm.total_sec
                                  << " s (compute=" << dm.compute_sec << " s: unpack=" << dm.unpack_sec
                                  << " s, dot256=" << dm.dot_sec << " s, flash_io=" << dm.flash_io_sec
                                  << " s), standalone_RSS=" << std::setprecision(2)
                                  << (rss / (1000.0 * 1000.0)) << " MB (buf="
                                  << (dm.working_ram_bytes / (1024.0 * 1024.0)) << " MiB), PASS" << std::endl;
                        dec_csv << p.id << ',' << slots << ',' << dth << ',' << drep << ','
                                << p.ct_bytes(slots) << ',' << fix.flash_file_bytes << ','
                                << std::fixed << std::setprecision(6)
                                << dm.unpack_sec << ',' << dm.dot_sec << ',' << dm.decision_sec << ','
                                << dm.compute_sec << ',' << dm.flash_io_sec << ',' << dm.total_sec << ','
                                << dm.working_ram_bytes << ',' << rss << ',' << (match ? 1 : 0) << '\n';
                        dec_csv.flush();
                    }
                }
                fs::remove(tmp_ct_path);
            }

            if (!keep_flash) {
                fs::remove(fix.flash_key_path);
            }
        }
        if (!keep_flash && fs::exists(out_dir / "flash_tmp")) {
            fs::remove_all(out_dir / "flash_tmp");
        }
        std::cout << "\nALL BENCHMARKS COMPLETED: " << out_dir.string() << std::endl;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "ERROR: " << e.what() << std::endl;
        return 1;
    }
}
