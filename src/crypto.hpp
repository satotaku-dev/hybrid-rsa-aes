#pragma once
#include "../ttmath/ttmath/ttmath.h"
#include "../tiny-AES-c/aes.h"
#include <string>
#include <vector>

typedef ttmath::UInt<128> bigint;
typedef ttmath::Int<256> bigint_signed;

// ============ structures ============

struct RsaPublicKey  { bigint n, e; };
struct RsaPrivateKey { bigint n, d; };
struct RsaKeyPair    { RsaPublicKey pub; RsaPrivateKey priv; };

struct HybridCiphertext {
    std::string encrypted_key_hex;  // AES key encrypted with RSA (hex)
    std::string nonce_hex;          // nonce for CTR (hex, 16 bytes)
    std::string ciphertext_hex;     // AES-CTR encrypted data (hex)
};


// ================= RSA API =================
RsaKeyPair rsa_generate_keys(int digits);
HybridCiphertext hybrid_encrypt(const RsaPublicKey &pub, const std::string &plaintext);
std::string hybrid_decrypt(const RsaPrivateKey &priv, const HybridCiphertext &ct);