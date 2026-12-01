// SPDX-License-Identifier: Apache-2.0

#include "abe-commands.h"

#include "command-help.h"

#include "hybrid_pq_cp_abe/hybrid-pq-cp-abe.h"

#include <fstream>
#include <iostream>
#include <sstream>

namespace hcpabe_cli
{
    bool isAbeCommand(const std::string &name)
    {
        return name == "setup" || name == "genkey" || name == "encrypt" ||
               name == "decrypt" || name == "add_dimension" || name == "add_attribute";
    }

    int runAbeCommand(const CommandContext &context)
    {
        const auto &args = context.args;
        const std::string &mode = args[1];
        int result = HCPABE_SUCCESS;

        if (mode == "setup")
        {
            if (args.size() != 3)
            {
                const int status = invalidCommandArguments(mode);
                if (context.scheme == CPABE_SCHEME_COVERCRYPT)
                    printCovercryptHelp(std::cerr);
                return status;
            }

            if (context.signingOption == "--with-signing-keys")
            {
                result = hybrid_cpabe_setup_with_signing_keys(
                    args[2].c_str(), context.scheme, context.mlDsa);
            }
            else if (context.useSignature)
            {
                result = context.explicitDsa
                             ? hybrid_cpabe_setup_with_ml_dsa(args[2].c_str(), context.scheme, context.mlDsa)
                             : hybrid_cpabe_setup_with_pqc_scheme(args[2].c_str(), context.scheme);
            }
            else
            {
                result = setup_with_scheme(args[2].c_str(), context.scheme);
            }
        }
        else if (mode == "add_dimension" || mode == "add_attribute")
        {
            if (context.scheme != CPABE_SCHEME_COVERCRYPT || context.useSignature)
            {
                std::cerr << "Authority growth requires --scheme covercrypt and takes no signature options.\n";
                return 1;
            }

            if (mode == "add_dimension")
            {
                if (args.size() != 5)
                {
                    std::cerr << "Usage: " << args[0]
                              << " add_dimension --scheme covercrypt <msk> <dimension_json_file> <new_prefix>\n";
                    return 1;
                }

                std::ifstream file(args[3], std::ios::binary);
                if (!file)
                {
                    std::cerr << "Cannot read dimension JSON: " << args[3] << '\n';
                    return 1;
                }

                std::ostringstream json;
                json << file.rdbuf();
                result = hybrid_cpabe_covercrypt_add_dimension(
                    args[2].c_str(), json.str().c_str(), args[4].c_str());
            }
            else
            {
                if (args.size() != 6 && args.size() != 7)
                {
                    std::cerr << "Usage: " << args[0]
                              << " add_attribute --scheme covercrypt <msk> <dimension> <attribute> <new_prefix> [after_attribute]\n";
                    return 1;
                }

                result = hybrid_cpabe_covercrypt_add_attribute(
                    args[2].c_str(), args[3].c_str(), args[4].c_str(),
                    args.size() == 7 ? args[6].c_str() : nullptr,
                    args[5].c_str());
            }
        }
        else if (mode == "genkey")
        {
            if (args.size() != 5)
                return invalidCommandArguments(mode);

            result = generateSecretKey_with_scheme(
                args[2].c_str(), args[3].c_str(), args[4].c_str(), context.scheme);
        }
        else if (mode == "encrypt")
        {
            if (args.size() != (context.useSignature ? 7U : 6U))
                return invalidCommandArguments(mode);

            if (context.useSignature)
            {
                result = (context.explicitAes || context.explicitDsa)
                             ? hybrid_cpabe_encrypt_and_sign_with_params(
                                   args[2].c_str(), args[3].c_str(), args[4].c_str(),
                                   args[5].c_str(), args[6].c_str(), context.scheme,
                                   context.aesBits, context.mlDsa)
                             : hybrid_cpabe_encrypt_and_sign_with_scheme(
                                   args[2].c_str(), args[3].c_str(), args[4].c_str(),
                                   args[5].c_str(), args[6].c_str(), context.scheme);
            }
            else
            {
                result = context.explicitAes
                             ? hybrid_cpabe_encrypt_with_params(
                                   args[2].c_str(), args[3].c_str(), args[4].c_str(),
                                   args[5].c_str(), context.scheme, context.aesBits)
                             : hybrid_cpabe_encrypt_with_scheme(
                                   args[2].c_str(), args[3].c_str(), args[4].c_str(),
                                   args[5].c_str(), context.scheme);
            }
        }
        else if (mode == "decrypt")
        {
            if (args.size() != (context.useSignature ? 6U : 5U))
                return invalidCommandArguments(mode);

            result = context.useSignature
                         ? hybrid_cpabe_decrypt_and_verify(
                               args[2].c_str(), args[3].c_str(), args[4].c_str(), args[5].c_str())
                         : hybrid_cpabe_decrypt(args[2].c_str(), args[3].c_str(), args[4].c_str());
        }
        else
        {
            return 1;
        }

        if (result != HCPABE_SUCCESS)
        {
            std::cerr << "Operation failed: " << getErrorMessage(result)
                      << " (code: " << result << ")\n";
            if (context.scheme == CPABE_SCHEME_COVERCRYPT && mode == "setup")
            {
                std::cerr << "Covercrypt setup requires HCPABE_COVERCRYPT_CONFIG (dimensions JSON); "
                             "check HCPABE_COVERCRYPT_MODE as well. Use --help for scripts/covercrypt-demo.json examples.\n";
            }
            return 1;
        }

        if (context.scheme == CPABE_SCHEME_COVERCRYPT)
        {
            if (mode == "setup" &&
                (!context.legacyPqc || context.explicitDsa || !context.signingOption.empty()))
            {
                std::cout << "CoverCrypt setup successful!\n";
            }
            else if (mode == "genkey")
            {
                std::cout << "User key generated successfully: " << args[4] << '\n';
            }
        }

        return 0;
    }
} // namespace hcpabe_cli
