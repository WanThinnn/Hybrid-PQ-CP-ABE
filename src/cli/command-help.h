// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <iosfwd>
#include <string>

namespace hcpabe_cli
{
    void printUsage();
    bool printCommandHelp(const std::string &name);
    int invalidCommandArguments(const std::string &name);
    void printCovercryptHelp(std::ostream &out);
} // namespace hcpabe_cli
