// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "command-parser.h"

#include <string>

namespace hcpabe_cli
{
    bool isAbeCommand(const std::string &name);
    int runAbeCommand(const CommandContext &context);
} // namespace hcpabe_cli
