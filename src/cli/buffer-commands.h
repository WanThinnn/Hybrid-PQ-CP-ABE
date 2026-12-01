// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "command-parser.h"

#include <string>

namespace hcpabe_cli
{
    bool isBufferCommand(const std::string &name);
    int runBufferCommand(const CommandContext &context);
} // namespace hcpabe_cli
