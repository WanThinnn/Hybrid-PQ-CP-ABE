// SPDX-License-Identifier: Apache-2.0

#include "buffer-commands.h"

#include "command-help.h"

#include "hybrid_pq_cp_abe/hybrid-pq-cp-abe.h"

#include <cryptopp/base64.h>
#include <cryptopp/filters.h>

#include <fstream>
#include <iostream>
#include <string>

namespace hcpabe_cli
{
    namespace
    {
        bool readBase64File(const std::string &path, std::string &decoded)
        {
            std::ifstream file(path, std::ios::binary);
            if (!file)
                return false;

            const std::string encoded((std::istreambuf_iterator<char>(file)),
                                      std::istreambuf_iterator<char>());
            CryptoPP::StringSource(encoded, true,
                                   new CryptoPP::Base64Decoder(new CryptoPP::StringSink(decoded)));
            return true;
        }

        void printBase64(const char *label, const unsigned char *data, size_t size)
        {
            std::string encoded;
            CryptoPP::StringSource(
                data, size, true,
                new CryptoPP::Base64Encoder(new CryptoPP::StringSink(encoded), false));
            std::cout << label << '\n'
                      << encoded << '\n';
        }

        int finishResult(int result, const CommandContext &context, const std::string &mode)
        {
            if (result == HCPABE_SUCCESS)
                return 0;

            std::cerr << "Operation failed: " << getErrorMessage(result)
                      << " (code: " << result << ")\n";

            if (context.scheme == CPABE_SCHEME_COVERCRYPT && mode == "setup_buffer")
            {
                std::cerr << "Covercrypt setup requires HCPABE_COVERCRYPT_CONFIG (dimensions JSON); "
                             "check HCPABE_COVERCRYPT_MODE as well. Use --help for scripts/covercrypt-demo.json examples.\n";
            }
            return 1;
        }
    } // namespace

    bool isBufferCommand(const std::string &name)
    {
        return name == "setup_buffer" || name == "genkey_buffer" ||
               name == "encrypt_buffer" || name == "decrypt_buffer";
    }

    int runBufferCommand(const CommandContext &context)
    {
        const auto &args = context.args;
        const std::string &mode = args[1];
        int result = HCPABE_SUCCESS;

        if (mode == "encrypt_buffer")
        {
            if (context.useSignature)
            {
                if (args.size() != 7)
                    return invalidCommandArguments(mode);

                std::string publicKey;
                std::string signingKey;
                if (!readBase64File(args[2], publicKey) ||
                    !readBase64File(args[3], signingKey))
                    return 1;

                const std::string plaintext = args[4];
                unsigned char *ciphertext = nullptr;
                size_t ciphertextLen = 0;

                result = (context.explicitAes || context.explicitDsa)
                             ? hybrid_cpabe_encryptBuffer_and_sign_with_params(
                                   reinterpret_cast<const unsigned char *>(publicKey.data()), publicKey.size(),
                                   reinterpret_cast<const unsigned char *>(signingKey.data()), signingKey.size(),
                                   reinterpret_cast<const unsigned char *>(plaintext.data()), plaintext.size(),
                                   args[5].c_str(), &ciphertext, &ciphertextLen,
                                   context.scheme, context.aesBits, context.mlDsa)
                             : hybrid_cpabe_encryptBuffer_and_sign_with_scheme(
                                   reinterpret_cast<const unsigned char *>(publicKey.data()), publicKey.size(),
                                   reinterpret_cast<const unsigned char *>(signingKey.data()), signingKey.size(),
                                   reinterpret_cast<const unsigned char *>(plaintext.data()), plaintext.size(),
                                   args[5].c_str(), &ciphertext, &ciphertextLen, context.scheme);

                if (result == HCPABE_SUCCESS)
                {
                    std::ofstream output(args[6], std::ios::binary);
                    if (!output)
                    {
                        freeBuffer(ciphertext);
                        return 1;
                    }
                    output.write(reinterpret_cast<const char *>(ciphertext),
                                 static_cast<std::streamsize>(ciphertextLen));
                    freeBuffer(ciphertext);
                }
            }
            else
            {
                if (args.size() != 6)
                    return invalidCommandArguments(mode);

                std::string publicKey;
                if (!readBase64File(args[2], publicKey))
                {
                    std::cerr << "Cannot open public key file.\n";
                    return 1;
                }

                const std::string plaintext = args[3];
                unsigned char *ciphertext = nullptr;
                size_t ciphertextLen = 0;

                result = context.explicitAes
                             ? hybrid_cpabe_encryptBuffer_with_params(
                                   reinterpret_cast<const unsigned char *>(publicKey.data()), publicKey.size(),
                                   reinterpret_cast<const unsigned char *>(plaintext.data()), plaintext.size(),
                                   args[4].c_str(), &ciphertext, &ciphertextLen,
                                   context.scheme, context.aesBits)
                             : hybrid_cpabe_encryptBuffer_with_scheme(
                                   reinterpret_cast<const unsigned char *>(publicKey.data()), publicKey.size(),
                                   reinterpret_cast<const unsigned char *>(plaintext.data()), plaintext.size(),
                                   args[4].c_str(), &ciphertext, &ciphertextLen, context.scheme);

                if (result == HCPABE_SUCCESS)
                {
                    std::ofstream output(args[5], std::ios::binary);
                    if (!output)
                    {
                        freeBuffer(ciphertext);
                        return 1;
                    }
                    output.write(reinterpret_cast<const char *>(ciphertext),
                                 static_cast<std::streamsize>(ciphertextLen));
                    freeBuffer(ciphertext);
                }
            }
        }
        else if (mode == "decrypt_buffer")
        {
            if (context.useSignature)
            {
                if (args.size() != 5)
                    return invalidCommandArguments(mode);

                std::string userKey;
                std::string verificationKey;
                if (!readBase64File(args[2], userKey) ||
                    !readBase64File(args[3], verificationKey))
                    return 1;

                std::ifstream ciphertextFile(args[4], std::ios::binary);
                if (!ciphertextFile)
                    return 1;
                const std::string ciphertext((std::istreambuf_iterator<char>(ciphertextFile)),
                                             std::istreambuf_iterator<char>());

                unsigned char *plaintext = nullptr;
                size_t plaintextLen = 0;
                result = hybrid_cpabe_decryptBuffer_and_verify(
                    reinterpret_cast<const unsigned char *>(userKey.data()), userKey.size(),
                    reinterpret_cast<const unsigned char *>(verificationKey.data()), verificationKey.size(),
                    reinterpret_cast<const unsigned char *>(ciphertext.data()), ciphertext.size(),
                    &plaintext, &plaintextLen);

                if (result == HCPABE_SUCCESS)
                {
                    std::cout << "Decrypted Buffer: "
                              << std::string(reinterpret_cast<char *>(plaintext), plaintextLen)
                              << '\n';
                    freeBuffer(plaintext);
                }
            }
            else
            {
                if (args.size() != 4)
                    return invalidCommandArguments(mode);

                std::string userKey;
                if (!readBase64File(args[2], userKey))
                {
                    std::cerr << "Cannot open private key file.\n";
                    return 1;
                }

                std::ifstream ciphertextFile(args[3], std::ios::binary);
                if (!ciphertextFile)
                {
                    std::cerr << "Cannot open ciphertext file.\n";
                    return 1;
                }
                const std::string ciphertext((std::istreambuf_iterator<char>(ciphertextFile)),
                                             std::istreambuf_iterator<char>());

                unsigned char *plaintext = nullptr;
                size_t plaintextLen = 0;
                result = hybrid_cpabe_decryptBuffer(
                    reinterpret_cast<const unsigned char *>(userKey.data()), userKey.size(),
                    reinterpret_cast<const unsigned char *>(ciphertext.data()), ciphertext.size(),
                    &plaintext, &plaintextLen);

                if (result == HCPABE_SUCCESS)
                {
                    std::cout << "Decrypted Buffer: "
                              << std::string(reinterpret_cast<char *>(plaintext), plaintextLen)
                              << '\n';
                    freeBuffer(plaintext);
                }
            }
        }
        else if (mode == "setup_buffer")
        {
            if (context.useSignature)
            {
                unsigned char *abePk = nullptr;
                size_t abePkLen = 0;
                unsigned char *abeMsk = nullptr;
                size_t abeMskLen = 0;
                unsigned char *pqcPk = nullptr;
                size_t pqcPkLen = 0;
                unsigned char *pqcMsk = nullptr;
                size_t pqcMskLen = 0;

                result = context.explicitDsa
                             ? hybrid_cpabe_setupBuffer_with_ml_dsa(
                                   &abePk, &abePkLen, &abeMsk, &abeMskLen,
                                   &pqcPk, &pqcPkLen, &pqcMsk, &pqcMskLen,
                                   context.scheme, context.mlDsa)
                             : hybrid_cpabe_setupBuffer_with_pqc_scheme(
                                   &abePk, &abePkLen, &abeMsk, &abeMskLen,
                                   &pqcPk, &pqcPkLen, &pqcMsk, &pqcMskLen,
                                   context.scheme);

                if (result == HCPABE_SUCCESS)
                {
                    printBase64("--- PUBLIC KEY (Base64) ---", abePk, abePkLen);
                    printBase64("--- MASTER SECRET KEY (Base64) ---", abeMsk, abeMskLen);
                    printBase64("--- PQC PUBLIC KEY (Base64) ---", pqcPk, pqcPkLen);
                    printBase64("--- PQC SECRET KEY (Base64) ---", pqcMsk, pqcMskLen);
                    freeBuffer(abePk);
                    freeBuffer(abeMsk);
                    freeBuffer(pqcPk);
                    freeBuffer(pqcMsk);
                }
            }
            else
            {
                unsigned char *publicKey = nullptr;
                size_t publicKeyLen = 0;
                unsigned char *masterKey = nullptr;
                size_t masterKeyLen = 0;

                result = hybrid_cpabe_setupBuffer_with_scheme(
                    &publicKey, &publicKeyLen, &masterKey, &masterKeyLen, context.scheme);

                if (result == HCPABE_SUCCESS)
                {
                    printBase64("--- PUBLIC KEY (Base64) ---", publicKey, publicKeyLen);
                    printBase64("--- MASTER SECRET KEY (Base64) ---", masterKey, masterKeyLen);
                    freeBuffer(publicKey);
                    freeBuffer(masterKey);
                }
            }
        }
        else if (mode == "genkey_buffer")
        {
            if (args.size() != 4)
            {
                std::cerr << "Usage: " << args[0]
                          << " genkey_buffer [--scheme <name>] <master_key_file> <attributes>\n";
                return 1;
            }

            std::string masterKey;
            if (!readBase64File(args[2], masterKey))
            {
                std::cerr << "Cannot open MSK file.\n";
                return 1;
            }

            unsigned char *userKey = nullptr;
            size_t userKeyLen = 0;
            result = hybrid_cpabe_genkeyBuffer_with_scheme(
                reinterpret_cast<const unsigned char *>(masterKey.data()), masterKey.size(),
                args[3].c_str(), &userKey, &userKeyLen, context.scheme);

            if (result == HCPABE_SUCCESS)
            {
                printBase64("--- SECRET KEY (Base64) ---", userKey, userKeyLen);
                freeBuffer(userKey);
            }
        }
        else
        {
            return 1;
        }

        return finishResult(result, context, mode);
    }
} // namespace hcpabe_cli
