/*
 * Hybrid RSA+AES Project
 * Author: satotaku-dev, 2026
 *
 * License: MIT License
 *
 * This project uses:
 *  - ttmath (BSD-3-Clause) 
 *  - tiny-AES-c (Public Domain / Unlicense)
 *
 * See LICENSE file for full details.
 */

#include "ttmath/ttmath/ttmath.h"
#include "tiny-AES-c/aes.h"
#include <iostream>
#include <sstream>
#include <iomanip>
#include "debug.h"
#include <random>
#include <vector>
#include <string>
#include <cstring>

typedef ttmath::UInt<128> bigint;
typedef ttmath::Int<256> bigint_signed;

// ============ RSA math ============

static bigint modPow(bigint base, bigint exp, const bigint &mod) {
    bigint result(1);
    bigint two(2), zero(0), one(1);
    while (exp > zero) {
        if ((exp % two) == one)
            result = (result * base) % mod;
        exp = exp / two;
        base = (base * base) % mod;
    }
    return result;
}

static bool millerRabin(bigint n, bigint a) {
    bigint one(1), two(2);
    bigint d = n - one;
    bigint r(0);
    while ((d % two) == bigint(0)) {
        d = d / two;
        r = r + one;
    }
    bigint x = modPow(a, d, n);
    if (x == one || x == n - one) return true;
    bigint i(0);
    while (i < r - one) {
        x = (x * x) % n;
        if (x == n - one) return true;
        i = i + one;
    }
    return false;
}

static bool isPrime(bigint n) {
    const char* witnesses[] = {"2","3","5","7","11","13","17","19","23","29","31","37"};
    for (auto w : witnesses) {
        bigint a;
        a.FromString(w, 10);
        if (!millerRabin(n, a)) return false;
    }
    return true;
}

static bigint generatePrime(int digits) {
    std::mt19937_64 rng(std::random_device{}());
    while (true) {
        std::string num = "";
        num += std::to_string(1 + rng() % 9);
        for (int i = 0; i < digits - 2; i++)
            num += std::to_string(rng() % 10);
        const char odd[] = {'1','3','7','9'};
        num += odd[rng() % 4];
        bigint candidate;
        candidate.FromString(num, 10);
        if (isPrime(candidate)) return candidate;
    }
}

static bigint modInverse(bigint e, bigint phi) {
    bigint_signed zero(0), one(1);
    bigint_signed old_r, r, old_s, s;
    old_r.FromString(e.ToString(10), 10);
    r.FromString(phi.ToString(10), 10);
    old_s = one; s = zero;
    while (r != zero) {
        bigint_signed q = old_r / r;
        bigint_signed tmp = r;
        r = old_r - q * r; old_r = tmp;
        tmp = s;
        s = old_s - q * s; old_s = tmp;
    }
    bigint_signed phi_signed;
    phi_signed.FromString(phi.ToString(10), 10);
    old_s = ((old_s % phi_signed) + phi_signed) % phi_signed;
    bigint result;
    result.FromString(old_s.ToString(10), 10);
    return result;
}

// ============ RSA utils ============

// bytes -> hex string
static std::string bytes_to_hex(const uint8_t* data, size_t len) {
    std::ostringstream oss;
    for (size_t i = 0; i < len; i++)
        oss << std::hex << std::setw(2) << std::setfill('0') << (int)data[i];
    return oss.str();
}

// hex string -> bytes
static std::vector<uint8_t> hex_to_bytes(const std::string &hex) {
    std::vector<uint8_t> out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        uint8_t b = (uint8_t)std::stoi(hex.substr(i, 2), nullptr, 16);
        out.push_back(b);
    }
    return out;
}

// bigint -> bytes (32 byte, big-endian)
static void bigint_to_bytes32(bigint n, uint8_t out[32]) {
    std::string hex = n.ToString(16);
    while (hex.size() < 64) hex = "0" + hex;
    hex = hex.substr(hex.size() - 64);
    for (int i = 0; i < 32; i++) {
        out[i] = (uint8_t)std::stoi(hex.substr(i*2, 2), nullptr, 16);
    }
}

// bytes (32 byte) -> bigint
static bigint bytes32_to_bigint(const uint8_t in[32]) {
    std::ostringstream oss;
    for (int i = 0; i < 32; i++)
        oss << std::hex << std::setw(2) << std::setfill('0') << (int)in[i];
    bigint result;
    result.FromString(oss.str(), 16);
    return result;
}

// ============ structures ============

struct RsaPublicKey  { bigint n, e; };
struct RsaPrivateKey { bigint n, d; };
struct RsaKeyPair    { RsaPublicKey pub; RsaPrivateKey priv; };

struct HybridCiphertext {
    std::string encrypted_key_hex;  // AES key encrypted with RSA (hex)
    std::string nonce_hex;          // nonce for CTR (hex, 16 bytes)
    std::string ciphertext_hex;     // AES-CTR encrypted data (hex)
};

// ============ RSA API ============

RsaKeyPair rsa_generate_keys(int digits) {
    const char* func_name = "rsa_generate_keys";
    debug_printf(func_name, "generating p...");
    bigint p = generatePrime(digits);
    debug_printf(func_name, "generating q...");
    bigint q = generatePrime(digits);
    bigint one(1);
    bigint n   = p * q;
    bigint phi = (p - one) * (q - one);
    bigint e(65537);
    bigint d = modInverse(e, phi);
    return {{n, e}, {n, d}};
}

static bigint rsa_encrypt_raw(const RsaPublicKey &pub, bigint m) {
    return modPow(m, pub.e, pub.n);
}

static bigint rsa_decrypt_raw(const RsaPrivateKey &priv, bigint c) {
    return modPow(c, priv.d, priv.n);
}

// ============ Hybrid encryption ============

HybridCiphertext hybrid_encrypt(const RsaPublicKey &pub, const std::string &plaintext) {
    std::mt19937_64 rng(std::random_device{}());

    // 1. generate random AES key 32 bytes
    uint8_t aes_key[32];
    for (int i = 0; i < 32; i++)
        aes_key[i] = (uint8_t)(rng() & 0xFF);

    // 2. generate random nonce 16 bytes
    uint8_t nonce[16];
    for (int i = 0; i < 16; i++)
        nonce[i] = (uint8_t)(rng() & 0xFF);

    // 3. encrypt message via AES-256-CTR
    std::vector<uint8_t> data(plaintext.begin(), plaintext.end());
    struct AES_ctx ctx;
    AES_init_ctx_iv(&ctx, aes_key, nonce);
    AES_CTR_xcrypt_buffer(&ctx, data.data(), data.size());

    // 4. encrypt AES key via RSA
    bigint key_as_bigint = bytes32_to_bigint(aes_key);
    bigint encrypted_key = rsa_encrypt_raw(pub, key_as_bigint);

    HybridCiphertext result;
    result.encrypted_key_hex = encrypted_key.ToString(16);
    result.nonce_hex         = bytes_to_hex(nonce, 16);
    result.ciphertext_hex    = bytes_to_hex(data.data(), data.size());
    return result;
}

std::string hybrid_decrypt(const RsaPrivateKey &priv, const HybridCiphertext &ct) {
    // 1. decrypt AES key via RSA
    bigint encrypted_key;
    encrypted_key.FromString(ct.encrypted_key_hex, 16);
    bigint key_as_bigint = rsa_decrypt_raw(priv, encrypted_key);

    uint8_t aes_key[32];
    bigint_to_bytes32(key_as_bigint, aes_key);

    // 2. restore nonce
    auto nonce_bytes = hex_to_bytes(ct.nonce_hex);
    uint8_t nonce[16];
    memcpy(nonce, nonce_bytes.data(), 16);

    // 3. decrypt AES-256-CTR data
    auto data = hex_to_bytes(ct.ciphertext_hex);
    struct AES_ctx ctx;
    AES_init_ctx_iv(&ctx, aes_key, nonce);
    AES_CTR_xcrypt_buffer(&ctx, data.data(), data.size());

    return std::string(data.begin(), data.end());
}

// ============ main ============

int main() {
    const char* func_name = "main";

    debug_printf(func_name, "Generating RSA keys...");
    RsaKeyPair keys = rsa_generate_keys(308);
    debug_printf(func_name, "Keys generated");

    std::string message = "Hello! This is a test message for hybrid RSA+AES encryption. "
                          "AES can handle arbitrary message size!";

    debug_printf(func_name, ("plaintext  = " + message).c_str());

    HybridCiphertext ct = hybrid_encrypt(keys.pub, message);
    debug_printf(func_name, ("enc_key    = " + ct.encrypted_key_hex).c_str());
    debug_printf(func_name, ("nonce      = " + ct.nonce_hex).c_str());
    debug_printf(func_name, ("ciphertext = " + ct.ciphertext_hex).c_str());

    std::string decrypted = hybrid_decrypt(keys.priv, ct);
    debug_printf(func_name, ("decrypted  = " + decrypted).c_str());

    if (decrypted == message)
        std::cout << "SUCCESS!" << std::endl;
    else
        std::cout << "FAIL!" << std::endl;

    return 0;
}
