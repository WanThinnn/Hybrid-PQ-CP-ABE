// SPDX-License-Identifier: Apache-2.0
#include "signature-commands.h"

#include "hybrid_pq_cp_abe/hybrid-pq-cp-abe.h"
#include <cryptopp/base64.h>
#include <cryptopp/filters.h>
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace hcpabe_cli
{
    struct KeyDeleter
    {
        void operator()(HCPABESignatureKey *key) const { digital_signature_key_free(key); }
    };
    using KeyPtr = std::unique_ptr<HCPABESignatureKey, KeyDeleter>;

    bool isSignatureCommand(const std::string &name)
    {
        static const std::vector<std::string> names = {
            "signature_keygen", "signature_csr", "signature_cert", "document_sign", "document_verify",
            "document_encrypt", "document_decrypt", "ciphertext_sign", "ciphertext_verify",
            "document_countersign", "document_migrate"};
        return std::find(names.begin(), names.end(), name) != names.end();
    }

    int parseAlgorithm(std::string value)
    {
        std::transform(value.begin(), value.end(), value.begin(),
                       [](unsigned char c)
                       { return static_cast<char>(std::tolower(c)); });
        static const std::map<std::string, int> names = {
            {"mldsa44-ed25519", HCPABE_SIGNATURE_MLDSA44_ED25519},
            {"mldsa65-ed25519", HCPABE_SIGNATURE_MLDSA65_ED25519},
            {"mldsa87-ed448", HCPABE_SIGNATURE_MLDSA87_ED448},
            {"mldsa87-ecdsa-p384", HCPABE_SIGNATURE_MLDSA87_ECDSA_P384},
            {"mldsa44", HCPABE_SIGNATURE_MLDSA44},
            {"mldsa65", HCPABE_SIGNATURE_MLDSA65},
            {"mldsa87", HCPABE_SIGNATURE_MLDSA87},
        };
        const auto named = names.find(value);
        if (named != names.end())
            return named->second;
        try
        {
            size_t consumed = 0;
            const int numeric = std::stoi(value, &consumed);
            if (consumed == value.size() &&
                (numeric == 0 || numeric == 1 || numeric == 2 || numeric == 3 ||
                 numeric == 44 || numeric == 65 || numeric == 87))
                return numeric;
        }
        catch (...)
        {
        }
        throw std::invalid_argument(
            "Unknown signature algorithm; use mldsa44, mldsa65, mldsa87, "
            "mldsa44-ed25519, mldsa65-ed25519, mldsa87-ed448, or mldsa87-ecdsa-p384");
    }

    const char *algorithmName(int algorithm)
    {
        switch (algorithm)
        {
        case HCPABE_SIGNATURE_MLDSA44_ED25519:
            return "mldsa44-ed25519";
        case HCPABE_SIGNATURE_MLDSA65_ED25519:
            return "mldsa65-ed25519";
        case HCPABE_SIGNATURE_MLDSA87_ED448:
            return "mldsa87-ed448";
        case HCPABE_SIGNATURE_MLDSA87_ECDSA_P384:
            return "mldsa87-ecdsa-p384";
        case HCPABE_SIGNATURE_MLDSA44:
            return "mldsa44";
        case HCPABE_SIGNATURE_MLDSA65:
            return "mldsa65";
        case HCPABE_SIGNATURE_MLDSA87:
            return "mldsa87";
        default:
            return "unknown";
        }
    }

    CPABEScheme parseScheme(std::string value)
    {
        std::transform(value.begin(), value.end(), value.begin(),
                       [](unsigned char c)
                       { return static_cast<char>(std::tolower(c)); });
        if (value == "ac17")
            return CPABE_SCHEME_AC17;
        if (value == "tkn20")
            return CPABE_SCHEME_TKN20;
        if (value == "covercrypt")
            return CPABE_SCHEME_COVERCRYPT;
        throw std::invalid_argument("Unknown scheme; use ac17, tkn20, or covercrypt");
    }

    uint64_t parseUnsigned(const std::string &value, const char *name)
    {
        size_t consumed = 0;
        const auto parsed = std::stoull(value, &consumed);
        if (consumed != value.size())
            throw std::invalid_argument(std::string(name) + " must be an unsigned integer");
        return static_cast<uint64_t>(parsed);
    }

    int parseInt(const std::string &value, const char *name)
    {
        size_t consumed = 0;
        const auto parsed = std::stol(value, &consumed);
        if (consumed != value.size())
            throw std::invalid_argument(std::string(name) + " must be an integer");
        return static_cast<int>(parsed);
    }

    std::vector<unsigned char> readBinary(const std::string &path)
    {
        std::ifstream file(path, std::ios::binary);
        if (!file)
            throw std::runtime_error("Cannot read file: " + path);
        return std::vector<unsigned char>(std::istreambuf_iterator<char>(file),
                                          std::istreambuf_iterator<char>());
    }

    std::vector<unsigned char> readBase64(const std::string &path)
    {
        std::ifstream file(path, std::ios::binary);
        if (!file)
            throw std::runtime_error("Cannot read key file: " + path);
        const std::string encoded((std::istreambuf_iterator<char>(file)),
                                  std::istreambuf_iterator<char>());
        std::string decoded;
        CryptoPP::StringSource(encoded, true,
                               new CryptoPP::Base64Decoder(new CryptoPP::StringSink(decoded)));
        return std::vector<unsigned char>(decoded.begin(), decoded.end());
    }

    void requireNew(const std::string &path)
    {
        std::ifstream existing(path, std::ios::binary);
        if (existing.good())
            throw std::runtime_error("Refusing to overwrite existing file: " + path);
    }

    void writeNew(const std::string &path, const unsigned char *data, size_t size)
    {
        requireNew(path);
        std::ofstream file(path, std::ios::binary | std::ios::out);
        if (!file)
            throw std::runtime_error("Cannot create file: " + path);
        if (size)
            file.write(reinterpret_cast<const char *>(data),
                       static_cast<std::streamsize>(size));
        if (!file)
            throw std::runtime_error("Cannot write file: " + path);
        std::cout << "Wrote " << path << '\n';
    }

    void writeOwned(const std::string &path, unsigned char *data, size_t size,
                    bool secret = false)
    {
        try
        {
            writeNew(path, data, size);
        }
        catch (...)
        {
            if (secret && data)
                std::memset(data, 0, size);
            if (data)
                freeBuffer(data);
            throw;
        }
        if (secret && data)
            std::memset(data, 0, size);
        if (data)
            freeBuffer(data);
    }

    KeyPtr loadKey(const std::string &path)
    {
        auto encoded = readBinary(path);
        HCPABESignatureKey *raw = nullptr;
        const int status = digital_signature_import_key(
            encoded.empty() ? nullptr : encoded.data(), encoded.size(), &raw);
        std::fill(encoded.begin(), encoded.end(), 0);
        if (status != HCPABE_SUCCESS)
            throw std::runtime_error(std::string("digital_signature_import_key: ") +
                                     getErrorMessage(status));
        return KeyPtr(raw);
    }

    int expectedOperands(const std::string &command)
    {
        if (command == "signature_keygen" || command == "signature_csr" ||
            command == "signature_cert" || command == "ciphertext_sign")
            return 3;
        if (command == "document_sign" || command == "ciphertext_verify" ||
            command == "document_decrypt")
            return 4;
        if (command == "document_verify")
            return 2;
        if (command == "document_encrypt" || command == "document_migrate")
            return 6;
        if (command == "document_countersign")
            return 8;
        return -1;
    }

    void printUsage(const std::string &command)
    {
        std::cerr << "Usage: pq-cp-abe " << command << ' ';
        if (command == "signature_keygen")
            std::cerr << "<algorithm> <private-key> <public-key>";
        else if (command == "signature_csr")
            std::cerr << "<private-key> <subject> <csr>";
        else if (command == "signature_cert")
            std::cerr << "[--valid-days DAYS] <private-key> <subject> <certificate>";
        else if (command == "document_sign")
            std::cerr << "[--format pdf] <private-key> <certificate> <input> <output>";
        else if (command == "document_verify")
            std::cerr << "[--index N] [--at UNIX] [--allow-old-revision] <certificate> <input>";
        else if (command == "document_encrypt")
            std::cerr << "[--scheme NAME] [--aes-bits BITS] <public-key> <private-key> <certificate> <input> <policy> <ciphertext>";
        else if (command == "document_decrypt")
            std::cerr << "[--index N] [--at UNIX] [--allow-old-revision] <user-key> <certificate> <ciphertext> <output>";
        else if (command == "ciphertext_sign")
            std::cerr << "[--metadata TEXT] <private-key> <ciphertext> <envelope>";
        else if (command == "ciphertext_verify")
            std::cerr << "[--metadata TEXT] <algorithm> <public-key> <envelope> <ciphertext>";
        else if (command == "document_countersign")
            std::cerr << "[--scheme NAME] [--aes-bits BITS] [--at UNIX] <private-key> <server-certificate> <user-certificate> <user-key> <ciphertext> <public-key> <policy> <output>";
        else if (command == "document_migrate")
            std::cerr << "<private-key> <certificate> <user-key> <verification-key> <ciphertext> <output>";
        std::cerr << '\n';
    }

    int runSignatureCommand(int argc, char *argv[])
    {
        const int key_format_result=runKeyFormatCommand(argc,argv);
        if(key_format_result!=-1) return key_format_result;
        if (argc < 2)
            return -1;
        const std::string command = argv[1];
        if (!isSignatureCommand(command))
            return -1;

        CPABEScheme scheme = CPABE_SCHEME_AC17;
        int aesBits = 256;
        size_t index = 0;
        uint64_t at = static_cast<uint64_t>(std::time(nullptr));
        uint64_t validDays = 365;
        int requireCurrentRevision = 1;
        std::string metadata;
        HCPABEDocumentFormat format = HCPABE_DOCUMENT_PDF;
        std::vector<std::string> operands;

        try
        {
            for (int i = 2; i < argc; ++i)
            {
                const std::string arg = argv[i];
                auto value = [&](const char *option) -> std::string
                {
                    if (i + 1 >= argc)
                        throw std::invalid_argument(std::string(option) + " requires a value");
                    return argv[++i];
                };
                if (arg == "-h" || arg == "--help")
                {
                    printUsage(command);
                    return 0;
                }
                if (arg == "--scheme")
                    scheme = parseScheme(value("--scheme"));
                else if (arg == "--aes-bits")
                {
                    aesBits = parseInt(value("--aes-bits"), "--aes-bits");
                    if (aesBits != 128 && aesBits != 192 && aesBits != 256)
                        throw std::invalid_argument("--aes-bits must be 128, 192, or 256");
                }
                else if (arg == "--index")
                    index = static_cast<size_t>(parseUnsigned(value("--index"), "--index"));
                else if (arg == "--at")
                    at = parseUnsigned(value("--at"), "--at");
                else if (arg == "--metadata")
                    metadata = value("--metadata");
                else if (arg == "--valid-days")
                {
                    validDays = parseUnsigned(value("--valid-days"), "--valid-days");
                    if (!validDays)
                        throw std::invalid_argument("--valid-days must be positive");
                }
                else if (arg == "--allow-old-revision")
                    requireCurrentRevision = 0;
                else if (arg == "--format")
                {
                    std::string selected = value("--format");
                    std::transform(selected.begin(), selected.end(), selected.begin(),
                                   [](unsigned char c)
                                   { return static_cast<char>(std::tolower(c)); });
                    if (selected != "pdf")
                        throw std::invalid_argument("Only --format pdf is currently supported");
                }
                else if (arg.rfind("--", 0) == 0)
                    throw std::invalid_argument("Unknown option: " + arg);
                else
                    operands.push_back(arg);
            }

            if (static_cast<int>(operands.size()) != expectedOperands(command))
            {
                printUsage(command);
                return 1;
            }

            if (command == "signature_keygen")
            {
                requireNew(operands[1]);
                requireNew(operands[2]);
                const int algorithm = parseAlgorithm(operands[0]);
                unsigned char *pk = nullptr;
                unsigned char *encoded = nullptr;
                size_t pkLen = 0, encodedLen = 0;
                HCPABESignatureKey *raw = nullptr;
                int status = digital_signature_generate_keypair(
                    algorithm, &pk, &pkLen, &raw);
                KeyPtr key(raw);
                if (status != HCPABE_SUCCESS)
                    throw std::runtime_error(std::string("digital_signature_generate_keypair: ") +
                                             getErrorMessage(status));
                status = digital_signature_export_key(key.get(), &encoded, &encodedLen);
                if (status != HCPABE_SUCCESS)
                {
                    if (pk)
                        freeBuffer(pk);
                    throw std::runtime_error(std::string("digital_signature_export_key: ") +
                                             getErrorMessage(status));
                }
                writeOwned(operands[1], encoded, encodedLen, true);
                writeOwned(operands[2], pk, pkLen);
                return 0;
            }

            if (command == "document_verify")
            {
                const auto certificate = readBinary(operands[0]);
                const auto document = readBinary(operands[1]);
                int algorithm = -1;
                const int status = document_signature_verify(
                    format, document.data(), document.size(), index,
                    certificate.data(), certificate.size(), at,
                    requireCurrentRevision, &algorithm);
                if (status != HCPABE_SUCCESS)
                    throw std::runtime_error(std::string("document_signature_verify: ") +
                                             getErrorMessage(status));
                std::cout << "Signature valid: " << algorithmName(algorithm)
                          << " (" << algorithm << ")\n";
                return 0;
            }

            if (command == "document_decrypt")
            {
                const int status = hybrid_cpabe_decrypt_and_verify_document(
                    operands[0].c_str(), operands[1].c_str(), operands[2].c_str(),
                    operands[3].c_str(), format, index, at, requireCurrentRevision);
                if (status != HCPABE_SUCCESS)
                    throw std::runtime_error(std::string("hybrid_cpabe_decrypt_and_verify_document: ") +
                                             getErrorMessage(status));
                std::cout << "Wrote " << operands[3] << '\n';
                return 0;
            }

            if (command == "ciphertext_verify")
            {
                requireNew(operands[3]);
                const int algorithm = parseAlgorithm(operands[0]);
                const auto pk = readBinary(operands[1]);
                const auto envelope = readBinary(operands[2]);
                unsigned char *ciphertext = nullptr;
                size_t ciphertextLen = 0;
                const int status = hybrid_cpabe_verifyBuffer_ciphertext(
                    algorithm, pk.data(), pk.size(), envelope.data(), envelope.size(),
                    reinterpret_cast<const unsigned char *>(metadata.data()), metadata.size(),
                    &ciphertext, &ciphertextLen);
                if (status != HCPABE_SUCCESS)
                    throw std::runtime_error(std::string("hybrid_cpabe_verifyBuffer_ciphertext: ") +
                                             getErrorMessage(status));
                writeOwned(operands[3], ciphertext, ciphertextLen);
                return 0;
            }

            const std::string &keyPath = command == "document_encrypt" ? operands[1] : operands[0];
            auto key = loadKey(keyPath);
            if (command == "signature_csr")
            {
                unsigned char *csr = nullptr;
                size_t csrLen = 0;
                const int status = signature_csr_create(
                    key.get(), operands[1].c_str(), &csr, &csrLen);
                if (status != HCPABE_SUCCESS)
                    throw std::runtime_error(std::string("signature_csr_create: ") +
                                             getErrorMessage(status));
                writeOwned(operands[2], csr, csrLen);
            }
            else if (command == "signature_cert")
            {
                int algorithm = -1;
                unsigned char *pk = nullptr;
                size_t pkLen = 0;
                int status = digital_signature_key_public(
                    key.get(), &algorithm, &pk, &pkLen);
                if (status != HCPABE_SUCCESS)
                    throw std::runtime_error(std::string("digital_signature_key_public: ") +
                                             getErrorMessage(status));
                unsigned char *certificate = nullptr;
                size_t certificateLen = 0;
                const uint64_t now = static_cast<uint64_t>(std::time(nullptr));
                status = signature_certificate_issue(
                    key.get(), algorithm, pk, pkLen, operands[1].c_str(),
                    now > 60 ? now - 60 : 0, now + validDays * 86400ULL, 0,
                    nullptr, 0, &certificate, &certificateLen);
                freeBuffer(pk);
                if (status != HCPABE_SUCCESS)
                    throw std::runtime_error(std::string("signature_certificate_issue: ") +
                                             getErrorMessage(status));
                writeOwned(operands[2], certificate, certificateLen);
            }
            else if (command == "document_sign")
            {
                const auto certificate = readBinary(operands[1]);
                const auto document = readBinary(operands[2]);
                unsigned char *signedDocument = nullptr;
                size_t signedLen = 0;
                const int status = document_signature_sign(
                    format, key.get(), certificate.data(), certificate.size(),
                    nullptr, nullptr, 0, document.data(), document.size(),
                    &signedDocument, &signedLen);
                if (status != HCPABE_SUCCESS)
                    throw std::runtime_error(std::string("document_signature_sign: ") +
                                             getErrorMessage(status));
                writeOwned(operands[3], signedDocument, signedLen);
            }
            else if (command == "document_encrypt")
            {
                const int status = hybrid_cpabe_encrypt_and_sign_document_with_params(
                    operands[0].c_str(), key.get(), operands[2].c_str(),
                    operands[3].c_str(), operands[4].c_str(), operands[5].c_str(),
                    format, scheme, aesBits);
                if (status != HCPABE_SUCCESS)
                    throw std::runtime_error(std::string("hybrid_cpabe_encrypt_and_sign_document_with_params: ") +
                                             getErrorMessage(status));
                std::cout << "Wrote " << operands[5] << '\n';
            }
            else if (command == "ciphertext_sign")
            {
                requireNew(operands[2]);
                const auto ciphertext = readBinary(operands[1]);
                unsigned char *envelope = nullptr;
                size_t envelopeLen = 0;
                const int status = hybrid_cpabe_signBuffer_ciphertext(
                    key.get(), ciphertext.data(), ciphertext.size(),
                    reinterpret_cast<const unsigned char *>(metadata.data()), metadata.size(),
                    &envelope, &envelopeLen);
                if (status != HCPABE_SUCCESS)
                    throw std::runtime_error(std::string("hybrid_cpabe_signBuffer_ciphertext: ") +
                                             getErrorMessage(status));
                writeOwned(operands[2], envelope, envelopeLen);
            }
            else if (command == "document_countersign")
            {
                requireNew(operands[7]);
                const auto serverCertificate = readBinary(operands[1]);
                const auto userCertificate = readBinary(operands[2]);
                auto abeUserKey = readBase64(operands[3]);
                const auto ciphertext = readBinary(operands[4]);
                auto abePublicKey = readBase64(operands[5]);
                unsigned char *updated = nullptr;
                size_t updatedLen = 0;
                const int status = hybrid_cpabe_countersignBuffer_document_with_params(
                    format, key.get(), serverCertificate.data(), serverCertificate.size(),
                    nullptr, nullptr, 0, abeUserKey.data(), abeUserKey.size(),
                    ciphertext.data(), ciphertext.size(), userCertificate.data(),
                    userCertificate.size(), at, abePublicKey.data(), abePublicKey.size(),
                    scheme, aesBits, operands[6].c_str(), &updated, &updatedLen);
                std::fill(abeUserKey.begin(), abeUserKey.end(), 0);
                if (status != HCPABE_SUCCESS)
                    throw std::runtime_error(std::string("hybrid_cpabe_countersignBuffer_document_with_params: ") +
                                             getErrorMessage(status));
                writeOwned(operands[7], updated, updatedLen);
            }
            else if (command == "document_migrate")
            {
                const int status = hybrid_cpabe_update_signature_document_from_ciphertext(
                    key.get(), operands[1].c_str(), operands[2].c_str(),
                    operands[3].c_str(), operands[4].c_str(), operands[5].c_str(),
                    format);
                if (status != HCPABE_SUCCESS)
                    throw std::runtime_error(std::string("hybrid_cpabe_update_signature_document_from_ciphertext: ") +
                                             getErrorMessage(status));
                std::cout << "Wrote " << operands[5] << '\n';
            }
            return 0;
        }
        catch (const std::exception &error)
        {
            std::cerr << "pq-cp-abe: " << error.what() << '\n';
            return 1;
        }
    }
} // namespace hcpabe_cli
