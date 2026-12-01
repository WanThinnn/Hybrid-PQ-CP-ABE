// SPDX-License-Identifier: Apache-2.0

#include "command-parser.h"

#include "abe-commands.h"
#include "buffer-commands.h"
#include "command-help.h"
#include "signature-commands.h"

#include "hybrid_pq_cp_abe/hybrid-pq-cp-abe.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <iostream>
#include <map>
#include <string>
#include <vector>

namespace hcpabe_cli
{
    namespace
    {
        struct NamedCommand
        {
            std::string name;
            std::vector<std::string> fields;
            std::string signatureKeyField;
        };

        const NamedCommand namedCommands[] = {
            {"setup", {"--file"}, ""},
            {"genkey", {"--master-key", "--attributes", "--user-key"}, ""},
            {"encrypt", {"--public-key", "--signing-key", "--file", "--policy", "--ciphertext"}, "--signing-key"},
            {"decrypt", {"--user-key", "--verification-key", "--ciphertext", "--output"}, "--verification-key"},
        };

        const NamedCommand *findNamedCommand(const std::string &name)
        {
            for (const auto &command : namedCommands)
                if (command.name == name)
                    return &command;
            return nullptr;
        }

        bool isNamedField(const std::string &arg)
        {
            if (arg == "--output")
                return true;

            for (const auto &command : namedCommands)
                if (std::find(command.fields.begin(), command.fields.end(), arg) != command.fields.end())
                    return true;
            return false;
        }

        std::string signingOptionFor(const std::string &mode)
        {
            if (mode == "setup" || mode == "setup_buffer")
                return "--with-signing-keys";
            if (mode == "encrypt" || mode == "encrypt_buffer")
                return "--sign";
            if (mode == "decrypt" || mode == "decrypt_buffer")
                return "--verify";
            return {};
        }

        bool appendNamedArguments(const std::string &mode, bool useSignature,
                                  std::map<std::string, std::string> &fields,
                                  std::vector<std::string> &args)
        {
            const auto *command = findNamedCommand(mode);
            if (!command || args.size() != 2)
            {
                std::cerr << "Use named arguments on their own with setup, genkey, encrypt, or decrypt.\n";
                return false;
            }

            if (mode == "setup" && fields.count("--output"))
            {
                if (fields.count("--file"))
                {
                    std::cerr << "For setup, specify only one of --file and --output.\n";
                    return false;
                }
                fields.emplace("--file", fields.at("--output"));
                fields.erase("--output");
            }

            for (const auto &field : command->fields)
            {
                if (field == command->signatureKeyField && !useSignature)
                    continue;

                const auto value = fields.find(field);
                if (value == fields.end())
                {
                    std::cerr << mode << " requires " << field << '\n';
                    return false;
                }

                args.push_back(value->second);
                fields.erase(value);
            }

            if (!fields.empty())
            {
                if (!command->signatureKeyField.empty() && fields.count(command->signatureKeyField))
                    std::cerr << command->signatureKeyField << " requires " << signingOptionFor(mode) << '\n';
                else
                    std::cerr << "Unknown argument for " << mode << ": " << fields.begin()->first << '\n';
                return false;
            }

            return true;
        }

        bool isReservedCommandArgument(const std::string &value)
        {
            static const std::vector<std::string> commands = {
                "setup", "genkey", "encrypt", "decrypt",
                "setup_buffer", "genkey_buffer", "encrypt_buffer", "decrypt_buffer",
                "add_dimension", "add_attribute"};
            return std::find(commands.begin(), commands.end(), value) != commands.end();
        }
    } // namespace

    int run(int argc, char *argv[])
    {
        const int signatureResult = runSignatureCommand(argc, argv);
        if (signatureResult >= 0)
            return signatureResult;

        if (argc < 2)
        {
            printUsage();
            return 1;
        }

        CommandContext context;
        context.args.push_back(argv[0]);
        std::map<std::string, std::string> namedFields;

        for (int i = 1; i < argc; ++i)
        {
            std::string arg = argv[i];

            if (arg == "--pqc")
            {
                context.legacyPqc = true;
            }
            else if (arg == "--with-signing-keys" || arg == "--sign" || arg == "--verify")
            {
                if (!context.signingOption.empty() && context.signingOption != arg)
                {
                    std::cerr << "Choose one signature action per command.\n";
                    return 1;
                }
                context.signingOption = arg;
            }
            else if (arg == "--aes-bits" || arg == "--ml-dsa")
            {
                if (i + 1 >= argc)
                {
                    std::cerr << arg << " requires a value\n";
                    return 1;
                }

                const std::string value = argv[++i];
                if (arg == "--aes-bits")
                {
                    if (value != "128" && value != "192" && value != "256")
                    {
                        std::cerr << "AES bits must be 128, 192 or 256\n";
                        return 1;
                    }
                    context.aesBits = std::stoi(value);
                    context.explicitAes = true;
                }
                else
                {
                    if (value != "44" && value != "65" && value != "87")
                    {
                        std::cerr << "ML-DSA parameter set must be 44, 65 or 87\n";
                        return 1;
                    }
                    context.mlDsa = std::stoi(value);
                    context.explicitDsa = true;
                }
            }
            else if (arg == "--scheme")
            {
                if (i + 1 >= argc)
                {
                    std::cerr << "Error: --scheme requires an argument.\n";
                    return 1;
                }

                std::string schemeName = argv[++i];
                std::transform(schemeName.begin(), schemeName.end(), schemeName.begin(),
                               [](unsigned char c)
                               { return static_cast<char>(std::tolower(c)); });

                if (schemeName == "ac17")
                    context.scheme = CPABE_SCHEME_AC17;
                else if (schemeName == "tkn20")
                    context.scheme = CPABE_SCHEME_TKN20;
                else if (schemeName == "covercrypt")
                    context.scheme = CPABE_SCHEME_COVERCRYPT;
                else
                {
                    std::cerr << "Error: Unknown scheme '" << schemeName
                              << "'. Supported: ac17, tkn20, covercrypt.\n";
                    return 1;
                }
            }
            else if (context.args.size() == 1 && arg.rfind("--", 0) == 0 &&
                     findNamedCommand(arg.substr(2)))
            {
                context.args.push_back(arg.substr(2));
            }
            else if (context.args.size() >= 2 && findNamedCommand(context.args[1]) &&
                     isNamedField(arg))
            {
                if (i + 1 >= argc || std::strncmp(argv[i + 1], "--", 2) == 0)
                {
                    std::cerr << arg << " requires a value\n";
                    return invalidCommandArguments(context.args[1]);
                }

                if (!namedFields.emplace(arg, argv[++i]).second)
                {
                    std::cerr << arg << " was specified more than once\n";
                    return invalidCommandArguments(context.args[1]);
                }
            }
            else
            {
                context.args.push_back(arg);
            }
        }

        if (context.args.size() < 2)
        {
            printUsage();
            return 1;
        }

        const std::string mode = context.args[1];
        const auto isHelp = [](const std::string &value)
        {
            return value == "-h" || value == "--help";
        };

        if (mode == "help" || isHelp(mode) ||
            (context.args.size() == 3 && isHelp(context.args[2])))
        {
            if (context.args.size() == 2)
            {
                printUsage();
                return 0;
            }

            if (context.args.size() == 3)
            {
                const auto &command = isHelp(context.args[2]) ? mode : context.args[2];
                if (printCommandHelp(command))
                    return 0;
                std::cerr << "Unknown command: " << command << '\n';
            }
            else
            {
                std::cerr << "Usage: pq-cp-abe help [command]\n";
            }
            return 1;
        }

        for (size_t i = 2; i < context.args.size(); ++i)
        {
            if (isReservedCommandArgument(context.args[i]))
            {
                std::cerr << "Error: You used a reserved command name '"
                          << context.args[i] << "' as an argument.\n";
                return 1;
            }
        }

        const std::string expectedSigningOption = signingOptionFor(mode);
        if (!context.signingOption.empty() && context.signingOption != expectedSigningOption)
        {
            std::cerr << context.signingOption << " is not valid for " << mode << ".\n";
            return invalidCommandArguments(mode);
        }

        context.useSignature = context.legacyPqc || !context.signingOption.empty();

        if (!namedFields.empty() &&
            !appendNamedArguments(mode, context.useSignature, namedFields, context.args))
        {
            return invalidCommandArguments(mode);
        }

        if (mode == "-v" || mode == "--version" || mode == "version")
        {
            std::cout << "Hybrid PQ-CP-ABE Library v" << getVersion() << '\n';
            return 0;
        }

        if (context.explicitAes && expectedSigningOption != "--sign")
        {
            std::cerr << "--aes-bits is for encryption. Decryption detects the key size.\n";
            return invalidCommandArguments(mode);
        }

        if (context.explicitDsa &&
            (!context.useSignature ||
             (expectedSigningOption != "--with-signing-keys" && expectedSigningOption != "--sign")))
        {
            std::cerr << "--ml-dsa requires --with-signing-keys on setup or --sign on encryption.\n";
            return invalidCommandArguments(mode);
        }

        try
        {
            if (isAbeCommand(mode))
                return runAbeCommand(context);

            if (isBufferCommand(mode))
                return runBufferCommand(context);

            std::cerr << "Error: Invalid command '" << mode << "'\n";
            std::cerr << "Use '" << context.args[0] << " --help' for usage information.\n";
            return 1;
        }
        catch (const std::exception &ex)
        {
            std::cerr << "Exception: " << ex.what() << '\n';
            return 1;
        }
    }
} // namespace hcpabe_cli
