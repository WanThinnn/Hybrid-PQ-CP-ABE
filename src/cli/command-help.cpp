// SPDX-License-Identifier: Apache-2.0

#include "command-help.h"

#include "hybrid_pq_cp_abe/hybrid-pq-cp-abe.h"

#include <iostream>

namespace hcpabe_cli
{
    namespace
    {
        constexpr const char *cliName = "pq-cp-abe";

        struct CommandHelp
        {
            const char *name;
            const char *syntax;
            const char *description;
        };

        constexpr CommandHelp commands[] = {
            {"setup", "[--scheme NAME] [--with-signing-keys [--ml-dsa SET]] <path-or-prefix>",
             "Create an authority public key and master secret key."},
            {"genkey", "[--scheme NAME] <master-key> <attributes> <user-key>",
             "Issue a user key for the given attributes."},
            {"encrypt", "[--scheme NAME] [--aes-bits BITS] [--sign [--ml-dsa SET]]\n"
                        "    <public-key> [signing-key] <input> <policy> <output>",
             "Encrypt a file. With positional arguments and --sign, pass the signing key after the public key."},
            {"decrypt", "[--verify] <user-key> [verification-key] <input> <output>",
             "Decrypt a file. With positional arguments and --verify, pass the verification key after the user key."},
            {"setup_buffer", "[--scheme NAME] [--with-signing-keys [--ml-dsa SET]]",
             "Create an authority and print its keys as Base64."},
            {"genkey_buffer", "[--scheme NAME] <master-key> <attributes>",
             "Issue a user key and print it as Base64."},
            {"encrypt_buffer", "[--scheme NAME] [--aes-bits BITS] [--sign [--ml-dsa SET]]\n"
                               "    <public-key> [signing-key] <text> <policy> <output>",
             "Encrypt text to a file. With --sign, pass the signing key after the public key."},
            {"decrypt_buffer", "[--verify] <user-key> [verification-key] <input>",
             "Decrypt a file and print the plaintext. With --verify, pass the verification key after the user key."},
            {"add_dimension", "--scheme covercrypt <master-key> <dimension-json> <new-prefix>",
             "Add a dimension without replacing the authority. Use a new output prefix."},
            {"add_attribute", "--scheme covercrypt <master-key> <dimension> <attribute>\n"
                              "    <new-prefix> [after-attribute]",
             "Add an attribute without replacing the authority. Use a new output prefix."},
            {"signature_keygen", "<algorithm> <private-key> <public-key>",
             "Generate a seven-algorithm signing key in unencrypted DER PKCS#8 format."},
            {"signature_export_pkcs8", "[--password-file FILE] <private-key> <output.der>",
             "Export PKCS#8 DER; a password file enables PBES2 encryption."},
            {"signature_import_pkcs8", "[--password-file FILE] <input.der> <private-key>",
             "Import plaintext/encrypted PKCS#8 and save plaintext PKCS#8 DER."},
            {"signature_export_pkcs12", "--password-file FILE [--mac-iterations N] [--intermediate FILE ...] <private-key> <certificate> <output.p12>",
             "Export one identity and extra certificates as password-protected PFX."},
            {"signature_import_pkcs12", "--password-file FILE <input.p12> <private-key> <certificate> <chain.der>",
             "Import PFX; output PKCS#8, leaf, and DER SEQUENCE OF additional certificates."},
            {"certificate_check_crl", "[--at UNIX] <certificate> <issuer> <crl>",
             "Offline direct complete CRL check; issuer trust must be established separately."},
            {"certificate_verify_chain_crls", "[--at UNIX] [--intermediate FILE ...] [--crl FILE ...] <leaf> <anchor>",
             "Validate an ordered path and one offline CRL per non-anchor edge; '-' means missing."},
            {"signature_csr", "<private-key> <subject> <csr>",
             "Create a DER PKCS#10 CSR from an SDK signing key."},
            {"signature_cert", "[--valid-days DAYS] <private-key> <subject> <certificate>",
             "Create a self-signed DER X.509 certificate for the signing key."},
            {"document_sign", "[--format pdf] <private-key> <certificate> <input> <output>",
             "Embed a document signature; PDF is currently the supported adapter."},
            {"document_verify", "[--format pdf] [--index N] [--at UNIX] [--allow-old-revision] <certificate> <input>",
             "Verify an embedded document signature against a pinned leaf certificate."},
            {"document_encrypt", "[--format pdf] [--scheme NAME] [--aes-bits BITS] <public-key> <private-key> <certificate> <input> <policy> <ciphertext>",
             "Sign the document, embed the signature, then encrypt it with CP-ABE."},
            {"document_decrypt", "[--format pdf] [--index N] [--at UNIX] [--allow-old-revision] <user-key> <certificate> <ciphertext> <output>",
             "Decrypt CP-ABE ciphertext and verify the embedded document signature."},
            {"ciphertext_sign", "[--metadata TEXT] <private-key> <ciphertext> <envelope>",
             "Sign opaque ciphertext plus request metadata for an untrusted server workflow."},
            {"ciphertext_verify", "[--metadata TEXT] <algorithm> <public-key> <envelope> <ciphertext>",
             "Verify a ciphertext envelope before decryption and recover the ciphertext."},
            {"document_countersign", "[--format pdf] [--scheme NAME] [--aes-bits BITS] [--at UNIX] <private-key> <server-certificate> <user-certificate> <user-key> <ciphertext> <public-key> <policy> <output>",
             "Trusted-server flow: decrypt, verify user signature, append server signature, and re-encrypt."},
            {"document_migrate", "[--format pdf] <private-key> <certificate> <user-key> <verification-key> <ciphertext> <output>",
             "Verify a legacy signed ciphertext and emit a newly embedded signed document."},
            {"version", "", "Show the library version."},
            {"help", "[command]", "Show general help or help for one command."},
        };

        const char *namedSyntax(const std::string &name)
        {
            if (name == "setup")
                return "[--scheme NAME] [--with-signing-keys [--ml-dsa SET]] --file PATH-OR-PREFIX";
            if (name == "genkey")
                return "[--scheme NAME] --master-key FILE --attributes ATTRIBUTES --user-key FILE";
            if (name == "encrypt")
                return "--public-key FILE --file FILE --policy POLICY --ciphertext FILE\n"
                       "    [--scheme NAME] [--aes-bits BITS] [--sign --signing-key FILE [--ml-dsa SET]]";
            if (name == "decrypt")
                return "--user-key FILE --ciphertext FILE --output FILE\n"
                       "    [--verify --verification-key FILE]";
            return nullptr;
        }

        void printEncryptionOptions()
        {
            std::cout << "  --scheme NAME     ac17 (default), tkn20, or covercrypt\n"
                         "  --aes-bits BITS   128, 192, or 256 (default) when encrypting\n"
                         "  --ml-dsa SET      44, 65, or 87 (default). Match the signing key's parameter set.\n";
        }

        void printCommandUsage(const CommandHelp &command, std::ostream &out)
        {
            out << "Usage: " << cliName << ' ';
            if (const char *named = namedSyntax(command.name))
                out << "--" << command.name << ' ' << named << "\n   or: " << cliName << ' ';
            out << command.name;
            if (*command.syntax)
                out << ' ' << command.syntax;
            out << '\n';
        }
    } // namespace

    void printCovercryptHelp(std::ostream &out)
    {
        out << "CoverCrypt setup\n"
               "  Set HCPABE_COVERCRYPT_CONFIG to a dimensions JSON file.\n"
               "  Example: scripts/covercrypt-demo.json. The CLI does not load .env files.\n"
               "  HCPABE_COVERCRYPT_MODE: hybridized (default), post_quantum, or classic.\n"
               "  Post-quantum modes use ML-KEM-768.\n";
    }

    int invalidCommandArguments(const std::string &name)
    {
        for (const auto &command : commands)
        {
            if (name == command.name)
            {
                printCommandUsage(command, std::cerr);
                break;
            }
        }
        return 1;
    }

    bool printCommandHelp(const std::string &name)
    {
        for (const auto &command : commands)
        {
            if (name != command.name)
                continue;

            printCommandUsage(command, std::cout);
            std::cout << '\n'
                      << command.description << '\n';

            if (name == "setup")
                std::cout << "  --file sets the output directory or key file prefix (--output is an alias).\n"
                             "  --with-signing-keys writes ml-dsa_sk.key and ml-dsa_pk.key with the chosen prefix.\n";

            if (name == "encrypt" || name == "encrypt_buffer")
            {
                std::cout << "\nEncryption options\n";
                printEncryptionOptions();
            }

            if (name == "setup" || name == "setup_buffer")
            {
                std::cout << "  --with-signing-keys generates an ML-DSA key pair (default set: 87).\n\n";
                printCovercryptHelp(std::cout);
            }
            return true;
        }
        return false;
    }

    void printUsage()
    {
        std::cout << cliName << ' ' << getVersion() << " | PQ-CP-ABE\n\n"
                  << "Usage: pq-cp-abe <command> [options] [arguments]\n\n"
                     "Commands\n"
                     "  Keys               setup, genkey (also --setup, --genkey)\n"
                     "  Files              encrypt, decrypt (also --encrypt, --decrypt)\n"
                     "  Buffers            setup_buffer, genkey_buffer, encrypt_buffer, decrypt_buffer\n"
                     "  CoverCrypt         add_dimension, add_attribute\n"
                     "  Signing Identity   signature_keygen, signature_csr, signature_cert\n"
                     "  Key Containers     signature_export_pkcs8, signature_import_pkcs8\n"
                     "                     signature_export_pkcs12, signature_import_pkcs12\n"
                     "  Offline CRLs       certificate_check_crl, certificate_verify_chain_crls\n"
                     "  Documents          document_sign, document_verify, document_encrypt, document_decrypt\n"
                     "                     document_countersign, document_migrate\n"
                     "  Ciphertext         ciphertext_sign, ciphertext_verify\n"
                     "  Info               version, help\n\n"
                     "Options\n";

        printEncryptionOptions();
        std::cout << "  -h, --help        Show help. Use <command> --help for arguments.\n"
                     "  -v, --version     Show the library version\n\n"
                     "Legacy signature options\n"
                     "  setup    --with-signing-keys  Generate an ML-DSA key pair\n"
                     "  encrypt  --sign               Sign the data before encryption\n"
                     "  decrypt  --verify             Require a valid ML-DSA signature\n"
                     "  --ml-dsa selects the set with --with-signing-keys or --sign.\n\n";

        printCovercryptHelp(std::cout);
        std::cout << "\nCoverCrypt example\n"
                     "  Set HCPABE_COVERCRYPT_CONFIG to scripts/covercrypt-demo.json and create data.txt.\n"
                     "  pq-cp-abe setup --scheme covercrypt --file demo\n"
                     "  pq-cp-abe genkey --scheme covercrypt --master-key demo_msk.key --attributes \"Department::IT && Level::ADMIN\" --user-key user.key\n"
                     "  pq-cp-abe encrypt --scheme covercrypt --public-key demo_pk.key --file data.txt --policy \"Department::IT && Level::ADMIN\" --ciphertext data.enc\n"
                     "  pq-cp-abe decrypt --user-key user.key --ciphertext data.enc --output recovered.txt\n";
    }
} // namespace hcpabe_cli
