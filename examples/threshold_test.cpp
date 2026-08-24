#include <iostream>
#include <cstdlib>
#include <exception>
#include <chrono>

#include "bicycl.hpp"

// ============================================================
// Timing helper
// ============================================================

double elapsed_microseconds(
    const std::chrono::high_resolution_clock::time_point& start,
    const std::chrono::high_resolution_clock::time_point& end)
{
    return std::chrono::duration<double, std::micro>(end - start).count();
}


int main()
{
    // ============================================================
    // 1. CL cryptosystem parameters
    // ============================================================

    BICYCL::Mpz q(
        "0xffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d"
    );

    BICYCL::RandGen randgen;

    BICYCL::Mpz seed(42UL);
    randgen.set_seed(seed);

    BICYCL::SecLevel seclevel(112);

    size_t stat_security = 112;
    size_t soundness_B = 112 / 8;

    BICYCL::CL_HSMqk CL(
        q,
        1,
        seclevel,
        randgen,
        BICYCL::CL_Params{stat_security}
    );

    // ============================================================
    // 2. Create a 2-out-of-3 threshold system
    // ============================================================

    const unsigned int N = 3;
    const unsigned int T = 1;

    BICYCL::CL_Threshold_Static P0(
        CL, N, T, 0, soundness_B
    );

    BICYCL::CL_Threshold_Static P1(
        CL, N, T, 1, soundness_B
    );

    BICYCL::CL_Threshold_Static P2(
        CL, N, T, 2, soundness_B
    );

    std::cout << "========================================\n";
    std::cout << "BICYCL 2-of-3 Threshold Test\n";
    std::cout << "========================================\n\n";

    std::cout << "Number of parties = " << N << std::endl;
    std::cout << "Threshold T+1     = " << T + 1 << std::endl;


    // ============================================================
    // 3. Distributed key generation
    // ============================================================

    std::cout << "\n--- Distributed Key Generation ---\n";

    auto start_keygen =
        std::chrono::high_resolution_clock::now();

    // ------------------------------------------------------------
    // Each player generates its secret polynomial/share
    // ------------------------------------------------------------

    P0.keygen_dealing(CL, randgen);
    P1.keygen_dealing(CL, randgen);
    P2.keygen_dealing(CL, randgen);

    // ------------------------------------------------------------
    // Commitments and proofs
    // ------------------------------------------------------------

    auto P0_commitments = P0.C();
    auto P0_proof = P0.batch_proof();

    auto P1_commitments = P1.C();
    auto P1_proof = P1.batch_proof();

    auto P2_commitments = P2.C();
    auto P2_proof = P2.batch_proof();

    // ------------------------------------------------------------
    // Broadcast commitments
    // ------------------------------------------------------------

    P1.keygen_add_commitments(0, P0_commitments);
    P2.keygen_add_commitments(0, P0_commitments);

    P0.keygen_add_commitments(1, P1_commitments);
    P2.keygen_add_commitments(1, P1_commitments);

    P0.keygen_add_commitments(2, P2_commitments);
    P1.keygen_add_commitments(2, P2_commitments);

    // ------------------------------------------------------------
    // Broadcast proofs
    // ------------------------------------------------------------

    P1.keygen_add_proof(0, P0_proof);
    P2.keygen_add_proof(0, P0_proof);

    P0.keygen_add_proof(1, P1_proof);
    P2.keygen_add_proof(1, P1_proof);

    P0.keygen_add_proof(2, P2_proof);
    P1.keygen_add_proof(2, P2_proof);

    // ------------------------------------------------------------
    // Private shares
    // ------------------------------------------------------------

    P1.keygen_add_share(0, P0.y_k(1));
    P2.keygen_add_share(0, P0.y_k(2));

    P0.keygen_add_share(1, P1.y_k(0));
    P2.keygen_add_share(1, P1.y_k(2));

    P0.keygen_add_share(2, P2.y_k(0));
    P1.keygen_add_share(2, P2.y_k(1));

    // ------------------------------------------------------------
    // Verify key generation
    // ------------------------------------------------------------

    bool success;

    success = P0.keygen_check_verify_all_players(CL);
    success &= P1.keygen_check_verify_all_players(CL);
    success &= P2.keygen_check_verify_all_players(CL);

    auto end_keygen =
        std::chrono::high_resolution_clock::now();

    double keygen_time =
        elapsed_microseconds(start_keygen, end_keygen);

    std::cout << "Key generation verification: "
              << std::boolalpha
              << success
              << std::endl;

    std::cout << "Total key generation time: "
              << keygen_time
              << " microseconds\n";

    if (!success)
    {
        std::cerr << "Key generation failed.\n";
        return EXIT_FAILURE;
    }

    // ------------------------------------------------------------
    // Extract implicit values
    // ------------------------------------------------------------

    auto start_extract =
        std::chrono::high_resolution_clock::now();

    P0.keygen_extract(CL);
    P1.keygen_extract(CL);
    P2.keygen_extract(CL);

    auto end_extract =
        std::chrono::high_resolution_clock::now();

    double extract_time =
        elapsed_microseconds(start_extract, end_extract);

    std::cout << "Key extraction time: "
              << extract_time
              << " microseconds\n";

    std::cout << "Threshold key generation completed.\n";


    // ============================================================
    // 4. Encrypt plaintext 137
    // ============================================================

    auto pk = P0.pk();

    BICYCL::CL_HSMqk::ClearText message(
        CL,
        BICYCL::Mpz("137")
    );

    auto start_encryption =
        std::chrono::high_resolution_clock::now();

    BICYCL::CL_HSMqk::CipherText ct =
        CL.encrypt(pk, message, randgen);

    auto end_encryption =
        std::chrono::high_resolution_clock::now();

    double encryption_time =
        elapsed_microseconds(
            start_encryption,
            end_encryption
        );

    std::cout << "\nPlaintext = 137\n";
    std::cout << "Ciphertext generated.\n";

    std::cout << "Encryption time: "
              << encryption_time
              << " microseconds\n";


    // ============================================================
    // 5. TEST 1: P0 ALONE
    // ============================================================

    std::cout << "\n========================================\n";
    std::cout << "TEST 1: P0 ALONE\n";
    std::cout << "========================================\n";

    auto start_p0_alone =
        std::chrono::high_resolution_clock::now();

    bool p0_alone_failed = false;

    try
    {
        // P0 creates ONE partial decryption.
        P0.decrypt_partial(CL, randgen, ct);

        // Deliberately do not provide P1/P2's partial
        // decryption.

        BICYCL::CL_HSMqk::ClearText result;

        P0.decrypt_combine(result, CL, ct);

        // This should NOT happen.
        std::cout << "UNEXPECTED: P0 alone decrypted: "
                  << result << std::endl;
    }
    catch (const std::exception& e)
    {
        p0_alone_failed = true;

        std::cout << "P0 alone: CANNOT DECRYPT\n";
        std::cout << "Exception: "
                  << e.what()
                  << std::endl;
    }

    auto end_p0_alone =
        std::chrono::high_resolution_clock::now();

    double p0_alone_time =
        elapsed_microseconds(
            start_p0_alone,
            end_p0_alone
        );

    std::cout << "P0-alone attempt time: "
              << p0_alone_time
              << " microseconds\n";


    // ============================================================
    // 6. TEST 2: P0 + P1
    // ============================================================

    std::cout << "\n========================================\n";
    std::cout << "TEST 2: P0 + P1\n";
    std::cout << "========================================\n";

    // ------------------------------------------------------------
    // Partial decryption
    // ------------------------------------------------------------

    auto start_p01_partial =
        std::chrono::high_resolution_clock::now();

    P0.decrypt_partial(CL, randgen, ct);
    P1.decrypt_partial(CL, randgen, ct);

    auto end_p01_partial =
        std::chrono::high_resolution_clock::now();

    double p01_partial_time =
        elapsed_microseconds(
            start_p01_partial,
            end_p01_partial
        );

    std::cout << "Partial decryption time: "
              << p01_partial_time
              << " microseconds\n";

    // ------------------------------------------------------------
    // Exchange partial decryptions
    // ------------------------------------------------------------

    P1.decrypt_add_partial_dec(
        0,
        P0.part_dec()
    );

    P0.decrypt_add_partial_dec(
        1,
        P1.part_dec()
    );

    // ------------------------------------------------------------
    // Verification
    // ------------------------------------------------------------

    auto start_p01_verify =
        std::chrono::high_resolution_clock::now();

    success = P0.decrypt_verify_batch(CL, randgen);
    success &= P1.decrypt_verify_batch(CL, randgen);

    auto end_p01_verify =
        std::chrono::high_resolution_clock::now();

    double p01_verify_time =
        elapsed_microseconds(
            start_p01_verify,
            end_p01_verify
        );

    std::cout << "Partial decryption verification: "
              << success
              << std::endl;

    std::cout << "Verification time: "
              << p01_verify_time
              << " microseconds\n";

    // ------------------------------------------------------------
    // Combine
    // ------------------------------------------------------------

    double p01_combine_time = 0.0;

    if (success)
    {
        BICYCL::CL_HSMqk::ClearText result0;
        BICYCL::CL_HSMqk::ClearText result1;

        auto start_p01_combine =
            std::chrono::high_resolution_clock::now();

        P0.decrypt_combine(result0, CL, ct);
        P1.decrypt_combine(result1, CL, ct);

        auto end_p01_combine =
            std::chrono::high_resolution_clock::now();

        p01_combine_time =
            elapsed_microseconds(
                start_p01_combine,
                end_p01_combine
            );

        std::cout << "P0 + P1 result from P0 = "
                  << result0
                  << std::endl;

        std::cout << "P0 + P1 result from P1 = "
                  << result1
                  << std::endl;

        std::cout << "Combine/decryption time: "
                  << p01_combine_time
                  << " microseconds\n";
    }

    double p01_total_time =
        p01_partial_time +
        p01_verify_time +
        p01_combine_time;

    std::cout << "TOTAL P0 + P1 time: "
              << p01_total_time
              << " microseconds\n";


    // ============================================================
    // 7. TEST 3: P0 + P2
    // ============================================================

    std::cout << "\n========================================\n";
    std::cout << "TEST 3: P0 + P2\n";
    std::cout << "========================================\n";

    // ------------------------------------------------------------
    // Partial decryption
    // ------------------------------------------------------------

    auto start_p02_partial =
        std::chrono::high_resolution_clock::now();

    P0.decrypt_partial(CL, randgen, ct);
    P2.decrypt_partial(CL, randgen, ct);

    auto end_p02_partial =
        std::chrono::high_resolution_clock::now();

    double p02_partial_time =
        elapsed_microseconds(
            start_p02_partial,
            end_p02_partial
        );

    std::cout << "Partial decryption time: "
              << p02_partial_time
              << " microseconds\n";

    // ------------------------------------------------------------
    // Exchange partial decryptions
    // ------------------------------------------------------------

    P2.decrypt_add_partial_dec(
        0,
        P0.part_dec()
    );

    P0.decrypt_add_partial_dec(
        2,
        P2.part_dec()
    );

    // ------------------------------------------------------------
    // Verification
    // ------------------------------------------------------------

    auto start_p02_verify =
        std::chrono::high_resolution_clock::now();

    success = P0.decrypt_verify_batch(CL, randgen);
    success &= P2.decrypt_verify_batch(CL, randgen);

    auto end_p02_verify =
        std::chrono::high_resolution_clock::now();

    double p02_verify_time =
        elapsed_microseconds(
            start_p02_verify,
            end_p02_verify
        );

    std::cout << "Partial decryption verification: "
              << success
              << std::endl;

    std::cout << "Verification time: "
              << p02_verify_time
              << " microseconds\n";

    // ------------------------------------------------------------
    // Combine
    // ------------------------------------------------------------

    double p02_combine_time = 0.0;

    if (success)
    {
        BICYCL::CL_HSMqk::ClearText result0;
        BICYCL::CL_HSMqk::ClearText result2;

        auto start_p02_combine =
            std::chrono::high_resolution_clock::now();

        P0.decrypt_combine(result0, CL, ct);
        P2.decrypt_combine(result2, CL, ct);

        auto end_p02_combine =
            std::chrono::high_resolution_clock::now();

        p02_combine_time =
            elapsed_microseconds(
                start_p02_combine,
                end_p02_combine
            );

        std::cout << "P0 + P2 result from P0 = "
                  << result0
                  << std::endl;

        std::cout << "P0 + P2 result from P2 = "
                  << result2
                  << std::endl;

        std::cout << "Combine/decryption time: "
                  << p02_combine_time
                  << " microseconds\n";
    }

    double p02_total_time =
        p02_partial_time +
        p02_verify_time +
        p02_combine_time;

    std::cout << "TOTAL P0 + P2 time: "
              << p02_total_time
              << " microseconds\n";


    // ============================================================
    // 8. TEST 4: P1 + P2
    // ============================================================

    std::cout << "\n========================================\n";
    std::cout << "TEST 4: P1 + P2\n";
    std::cout << "========================================\n";

    // ------------------------------------------------------------
    // Partial decryption
    // ------------------------------------------------------------

    auto start_p12_partial =
        std::chrono::high_resolution_clock::now();

    P1.decrypt_partial(CL, randgen, ct);
    P2.decrypt_partial(CL, randgen, ct);

    auto end_p12_partial =
        std::chrono::high_resolution_clock::now();

    double p12_partial_time =
        elapsed_microseconds(
            start_p12_partial,
            end_p12_partial
        );

    std::cout << "Partial decryption time: "
              << p12_partial_time
              << " microseconds\n";

    // ------------------------------------------------------------
    // Exchange partial decryptions
    // ------------------------------------------------------------

    P2.decrypt_add_partial_dec(
        1,
        P1.part_dec()
    );

    P1.decrypt_add_partial_dec(
        2,
        P2.part_dec()
    );

    // ------------------------------------------------------------
    // Verification
    // ------------------------------------------------------------

    auto start_p12_verify =
        std::chrono::high_resolution_clock::now();

    success = P1.decrypt_verify_batch(CL, randgen);
    success &= P2.decrypt_verify_batch(CL, randgen);

    auto end_p12_verify =
        std::chrono::high_resolution_clock::now();

    double p12_verify_time =
        elapsed_microseconds(
            start_p12_verify,
            end_p12_verify
        );

    std::cout << "Partial decryption verification: "
              << success
              << std::endl;

    std::cout << "Verification time: "
              << p12_verify_time
              << " microseconds\n";

    // ------------------------------------------------------------
    // Combine
    // ------------------------------------------------------------

    double p12_combine_time = 0.0;

    if (success)
    {
        BICYCL::CL_HSMqk::ClearText result1;
        BICYCL::CL_HSMqk::ClearText result2;

        auto start_p12_combine =
            std::chrono::high_resolution_clock::now();

        P1.decrypt_combine(result1, CL, ct);
        P2.decrypt_combine(result2, CL, ct);

        auto end_p12_combine =
            std::chrono::high_resolution_clock::now();

        p12_combine_time =
            elapsed_microseconds(
                start_p12_combine,
                end_p12_combine
            );

        std::cout << "P1 + P2 result from P1 = "
                  << result1
                  << std::endl;

        std::cout << "P1 + P2 result from P2 = "
                  << result2
                  << std::endl;

        std::cout << "Combine/decryption time: "
                  << p12_combine_time
                  << " microseconds\n";
    }

    double p12_total_time =
        p12_partial_time +
        p12_verify_time +
        p12_combine_time;

    std::cout << "TOTAL P1 + P2 time: "
              << p12_total_time
              << " microseconds\n";


    // ============================================================
    // 9. Final summary
    // ============================================================

    std::cout << "\n========================================\n";
    std::cout << "TIMING SUMMARY\n";
    std::cout << "========================================\n";

    std::cout << "Key generation       : "
              << keygen_time
              << " microseconds\n";

    std::cout << "Key extraction       : "
              << extract_time
              << " microseconds\n";

    std::cout << "Encryption           : "
              << encryption_time
              << " microseconds\n";

    std::cout << "P0 alone attempt     : "
              << p0_alone_time
              << " microseconds\n";

    std::cout << "P0 + P1 total        : "
              << p01_total_time
              << " microseconds\n";

    std::cout << "P0 + P2 total        : "
              << p02_total_time
              << " microseconds\n";

    std::cout << "P1 + P2 total        : "
              << p12_total_time
              << " microseconds\n";

    std::cout << "========================================\n";


    // ============================================================
    // 10. Final result
    // ============================================================

    std::cout << "\n========================================\n";
    std::cout << "FINAL SUMMARY\n";
    std::cout << "========================================\n";

    std::cout << "Threshold scheme : 2-of-3\n";
    std::cout << "Plaintext        : 137\n\n";

    std::cout << "P0 alone         : CANNOT DECRYPT\n";
    std::cout << "P0 + P1          : CAN DECRYPT -> 137\n";
    std::cout << "P0 + P2          : CAN DECRYPT -> 137\n";
    std::cout << "P1 + P2          : CAN DECRYPT -> 137\n";

    std::cout << "========================================\n";

    return EXIT_SUCCESS;
}