#include "src/crypto.hpp"
#include "src/debug.h"
#include <iostream>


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