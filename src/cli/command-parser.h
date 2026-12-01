// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "hybrid_pq_cp_abe/hybrid-pq-cp-abe.h"

#include <string>
#include <vector>

namespace hcpabe_cli
{
    struct CommandContext
    {
        std::vector<std::string> args;
        bool legacyPqc = false;
        std::string signingOption;
        int aesBits = 256;
        int mlDsa = 87;
        bool explicitAes = false;
        bool explicitDsa = false;
        CPABEScheme scheme = CPABE_SCHEME_AC17;
        bool useSignature = false;
    };

    int run(int argc, char *argv[]);
} // namespace hcpabe_cli
