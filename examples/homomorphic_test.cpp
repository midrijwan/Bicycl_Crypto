#include <iostream>
#include <fstream>
#include <cstdlib>
#include <chrono>

#include "bicycl.hpp"

// ------------------------------------------------------------
// Save a ciphertext to a text file
// ------------------------------------------------------------
void save_ciphertext(
    const std::string& filename,
    const BICYCL::CL_HSMqk::CipherText& c)
{
    std::ofstream file(filename);

    if (!file)
    {
        std::cerr << "ERROR: Cannot open " << filename << std::endl;
        std::exit(EXIT_FAILURE);
    }

    file << c.c1() << std::endl;
    file << c.c2() << std::endl;

    file.close();
}

// ------------------------------------------------------------
// Save a plaintext to a text file
// ------------------------------------------------------------
void save_plaintext(
    const std::string& filename,
    const BICYCL::CL_HSMqk::ClearText& m)
{
    std::ofstream file(filename);

    if (!file)
    {
        std::cerr << "ERROR: Cannot open " << filename << std::endl;
        std::exit(EXIT_FAILURE);
    }

    file << m << std::endl;

    file.close();
}

// ------------------------------------------------------------
// Convert duration to microseconds
// ------------------------------------------------------------
double elapsed_microseconds(
    const std::chrono::high_resolution_clock::time_point& start,
    const std::chrono::high_resolution_clock::time_point& end)
{
    return std::chrono::duration<double, std::micro>(end - start).count();
}

// ------------------------------------------------------------
// Main
// ------------------------------------------------------------
int main()
{
    // ============================================================
    // 1. Create the CL cryptosystem
    // ============================================================

    BICYCL::Mpz q(
        "0xffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d"
    );

    BICYCL::RandGen randgen;

    // Fixed seed for reproducibility
    BICYCL::Mpz seed(42UL);
    randgen.set_seed(seed);

    BICYCL::SecLevel seclevel(112);

    BICYCL::CL_HSMqk C(q, 1, seclevel, randgen);

    std::cout << "========================================\n";
    std::cout << "BICYCL Experiment A\n";
    std::cout << "Same Key - Encryption + Decryption\n";
    std::cout << "========================================\n\n";

    // ============================================================
    // 2. Generate ONE key pair
    // ============================================================

    BICYCL::CL_HSMqk::SecretKey sk = C.keygen(randgen);
    BICYCL::CL_HSMqk::PublicKey pk = C.keygen(sk);

    std::cout << "One key pair generated.\n";

    // ============================================================
    // 3. Create plaintexts
    // ============================================================

    BICYCL::CL_HSMqk::ClearText m29(
        C, BICYCL::Mpz("29")
    );

    BICYCL::CL_HSMqk::ClearText m73(
        C, BICYCL::Mpz("73")
    );

    BICYCL::CL_HSMqk::ClearText m15(
        C, BICYCL::Mpz("15")
    );

    BICYCL::CL_HSMqk::ClearText m20(
        C, BICYCL::Mpz("20")
    );

    // ============================================================
    // 4. Encryption
    // ============================================================

    std::cout << "\n========================================\n";
    std::cout << "ENCRYPTION TIMING\n";
    std::cout << "========================================\n";

    // ---- Encrypt 29 ----
    auto start_enc_29 = std::chrono::high_resolution_clock::now();

    BICYCL::CL_HSMqk::CipherText c29 =
        C.encrypt(pk, m29, randgen);

    auto end_enc_29 = std::chrono::high_resolution_clock::now();

    double time_enc_29 =
        elapsed_microseconds(start_enc_29, end_enc_29);

    // ---- Encrypt 73 ----
    auto start_enc_73 = std::chrono::high_resolution_clock::now();

    BICYCL::CL_HSMqk::CipherText c73 =
        C.encrypt(pk, m73, randgen);

    auto end_enc_73 = std::chrono::high_resolution_clock::now();

    double time_enc_73 =
        elapsed_microseconds(start_enc_73, end_enc_73);

    // ---- Encrypt 15 ----
    auto start_enc_15 = std::chrono::high_resolution_clock::now();

    BICYCL::CL_HSMqk::CipherText c15 =
        C.encrypt(pk, m15, randgen);

    auto end_enc_15 = std::chrono::high_resolution_clock::now();

    double time_enc_15 =
        elapsed_microseconds(start_enc_15, end_enc_15);

    // ---- Encrypt 20 ----
    auto start_enc_20 = std::chrono::high_resolution_clock::now();

    BICYCL::CL_HSMqk::CipherText c20 =
        C.encrypt(pk, m20, randgen);

    auto end_enc_20 = std::chrono::high_resolution_clock::now();

    double time_enc_20 =
        elapsed_microseconds(start_enc_20, end_enc_20);

    double total_encryption_time =
        time_enc_29 +
        time_enc_73 +
        time_enc_15 +
        time_enc_20;

    double average_encryption_time =
        total_encryption_time / 4.0;

    std::cout << "Encrypt(29): "
              << time_enc_29 << " microseconds\n";

    std::cout << "Encrypt(73): "
              << time_enc_73 << " microseconds\n";

    std::cout << "Encrypt(15): "
              << time_enc_15 << " microseconds\n";

    std::cout << "Encrypt(20): "
              << time_enc_20 << " microseconds\n";

    std::cout << "----------------------------------------\n";

    std::cout << "Total encryption time: "
              << total_encryption_time
              << " microseconds\n";

    std::cout << "Average encryption time: "
              << average_encryption_time
              << " microseconds\n";

    // ============================================================
    // 5. Save individual ciphertexts
    // ============================================================

    save_ciphertext("encrypted_29.txt", c29);
    save_ciphertext("encrypted_73.txt", c73);
    save_ciphertext("encrypted_15.txt", c15);
    save_ciphertext("encrypted_20.txt", c20);

    std::cout << "\nEncrypted files created:\n";
    std::cout << "  encrypted_29.txt\n";
    std::cout << "  encrypted_73.txt\n";
    std::cout << "  encrypted_15.txt\n";
    std::cout << "  encrypted_20.txt\n";

    // ============================================================
    // 6. Homomorphic addition
    //
    // E(29) + E(73) + E(15) + E(20)
    //
    // = E(137)
    // ============================================================

    std::cout << "\n========================================\n";
    std::cout << "HOMOMORPHIC ADDITION TIMING\n";
    std::cout << "========================================\n";

    // ---- c29 + c73 ----
    auto start_add_1 =
        std::chrono::high_resolution_clock::now();

    BICYCL::CL_HSMqk::CipherText csum =
        C.add_ciphertexts(pk, c29, c73, randgen);

    auto end_add_1 =
        std::chrono::high_resolution_clock::now();

    double time_add_1 =
        elapsed_microseconds(start_add_1, end_add_1);

    // ---- + c15 ----
    auto start_add_2 =
        std::chrono::high_resolution_clock::now();

    csum =
        C.add_ciphertexts(pk, csum, c15, randgen);

    auto end_add_2 =
        std::chrono::high_resolution_clock::now();

    double time_add_2 =
        elapsed_microseconds(start_add_2, end_add_2);

    // ---- + c20 ----
    auto start_add_3 =
        std::chrono::high_resolution_clock::now();

    csum =
        C.add_ciphertexts(pk, csum, c20, randgen);

    auto end_add_3 =
        std::chrono::high_resolution_clock::now();

    double time_add_3 =
        elapsed_microseconds(start_add_3, end_add_3);

    double total_addition_time =
        time_add_1 +
        time_add_2 +
        time_add_3;

    double average_addition_time =
        total_addition_time / 3.0;

    std::cout << "Enc(29) + Enc(73): "
              << time_add_1
              << " microseconds\n";

    std::cout << "Previous sum + Enc(15): "
              << time_add_2
              << " microseconds\n";

    std::cout << "Previous sum + Enc(20): "
              << time_add_3
              << " microseconds\n";

    std::cout << "----------------------------------------\n";

    std::cout << "Total homomorphic addition time: "
              << total_addition_time
              << " microseconds\n";

    std::cout << "Average addition time: "
              << average_addition_time
              << " microseconds\n";

    // Save encrypted sum
    save_ciphertext("encrypted_sum.txt", csum);

    std::cout << "\nHomomorphic sum created:\n";
    std::cout << "  29 + 73 + 15 + 20 = 137\n";
    std::cout << "  encrypted_sum.txt\n";

    // ============================================================
    // 7. Decrypt individual ciphertexts
    // ============================================================

    std::cout << "\n========================================\n";
    std::cout << "DECRYPTION TIMING\n";
    std::cout << "========================================\n";

    // ---- Decrypt 29 ----
    auto start_dec_29 =
        std::chrono::high_resolution_clock::now();

    BICYCL::CL_HSMqk::ClearText d29 =
        C.decrypt(sk, c29);

    auto end_dec_29 =
        std::chrono::high_resolution_clock::now();

    double time_dec_29 =
        elapsed_microseconds(start_dec_29, end_dec_29);

    // ---- Decrypt 73 ----
    auto start_dec_73 =
        std::chrono::high_resolution_clock::now();

    BICYCL::CL_HSMqk::ClearText d73 =
        C.decrypt(sk, c73);

    auto end_dec_73 =
        std::chrono::high_resolution_clock::now();

    double time_dec_73 =
        elapsed_microseconds(start_dec_73, end_dec_73);

    // ---- Decrypt 15 ----
    auto start_dec_15 =
        std::chrono::high_resolution_clock::now();

    BICYCL::CL_HSMqk::ClearText d15 =
        C.decrypt(sk, c15);

    auto end_dec_15 =
        std::chrono::high_resolution_clock::now();

    double time_dec_15 =
        elapsed_microseconds(start_dec_15, end_dec_15);

    // ---- Decrypt 20 ----
    auto start_dec_20 =
        std::chrono::high_resolution_clock::now();

    BICYCL::CL_HSMqk::ClearText d20 =
        C.decrypt(sk, c20);

    auto end_dec_20 =
        std::chrono::high_resolution_clock::now();

    double time_dec_20 =
        elapsed_microseconds(start_dec_20, end_dec_20);

    // ============================================================
    // 8. Decrypt the homomorphic sum
    // ============================================================

    auto start_dec_sum =
        std::chrono::high_resolution_clock::now();

    BICYCL::CL_HSMqk::ClearText dsum =
        C.decrypt(sk, csum);

    auto end_dec_sum =
        std::chrono::high_resolution_clock::now();

    double time_dec_sum =
        elapsed_microseconds(start_dec_sum, end_dec_sum);

    double total_decryption_time =
        time_dec_29 +
        time_dec_73 +
        time_dec_15 +
        time_dec_20 +
        time_dec_sum;

    double average_decryption_time =
        total_decryption_time / 5.0;

    std::cout << "Decrypt(Enc(29)): "
              << time_dec_29
              << " microseconds\n";

    std::cout << "Decrypt(Enc(73)): "
              << time_dec_73
              << " microseconds\n";

    std::cout << "Decrypt(Enc(15)): "
              << time_dec_15
              << " microseconds\n";

    std::cout << "Decrypt(Enc(20)): "
              << time_dec_20
              << " microseconds\n";

    std::cout << "Decrypt(Encrypted Sum): "
              << time_dec_sum
              << " microseconds\n";

    std::cout << "----------------------------------------\n";

    std::cout << "Total decryption time: "
              << total_decryption_time
              << " microseconds\n";

    std::cout << "Average decryption time: "
              << average_decryption_time
              << " microseconds\n";

    // ============================================================
    // 9. Save decrypted values
    // ============================================================

    save_plaintext("decrypted_29.txt", d29);
    save_plaintext("decrypted_73.txt", d73);
    save_plaintext("decrypted_15.txt", d15);
    save_plaintext("decrypted_20.txt", d20);
    save_plaintext("decrypted_sum.txt", dsum);

    // ============================================================
    // 10. Display decrypted results
    // ============================================================

    std::cout << "\n========================================\n";
    std::cout << "DECRYPTION RESULTS\n";
    std::cout << "========================================\n";

    std::cout << "Decrypt(encrypted_29)  = "
              << d29 << std::endl;

    std::cout << "Decrypt(encrypted_73)  = "
              << d73 << std::endl;

    std::cout << "Decrypt(encrypted_15)  = "
              << d15 << std::endl;

    std::cout << "Decrypt(encrypted_20)  = "
              << d20 << std::endl;

    std::cout << "Decrypt(encrypted_sum) = "
              << dsum << std::endl;

    // ============================================================
    // 11. Verification
    // ============================================================

    BICYCL::CL_HSMqk::ClearText expected29(
        C, BICYCL::Mpz("29")
    );

    BICYCL::CL_HSMqk::ClearText expected73(
        C, BICYCL::Mpz("73")
    );

    BICYCL::CL_HSMqk::ClearText expected15(
        C, BICYCL::Mpz("15")
    );

    BICYCL::CL_HSMqk::ClearText expected20(
        C, BICYCL::Mpz("20")
    );

    BICYCL::CL_HSMqk::ClearText expected137(
        C, BICYCL::Mpz("137")
    );

    std::cout << "\n========================================\n";
    std::cout << "TEST RESULTS\n";
    std::cout << "========================================\n";

    std::cout << "29  -> "
              << (d29 == expected29 ? "PASS" : "FAIL")
              << std::endl;

    std::cout << "73  -> "
              << (d73 == expected73 ? "PASS" : "FAIL")
              << std::endl;

    std::cout << "15  -> "
              << (d15 == expected15 ? "PASS" : "FAIL")
              << std::endl;

    std::cout << "20  -> "
              << (d20 == expected20 ? "PASS" : "FAIL")
              << std::endl;

    std::cout << "29 + 73 + 15 + 20 = 137 -> "
              << (dsum == expected137 ? "PASS" : "FAIL")
              << std::endl;

    std::cout << "========================================\n";

    return EXIT_SUCCESS;
}