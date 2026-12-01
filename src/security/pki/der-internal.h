// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cryptopp/secblock.h>
#include <cstdint>
#include <initializer_list>
#include <vector>

// Canonical, bounded DER. Secret-bearing buffers wipe on deallocation.
namespace key_der
{
    using Bytes = std::vector<unsigned char, CryptoPP::AllocatorWithCleanup<unsigned char>>;
    void require(bool ok);
    struct View
    {
        const unsigned char *data = nullptr;
        size_t size = 0;
        Bytes bytes() const;
    };
    struct Node
    {
        unsigned char tag;
        View value, encoded;
    };
    struct Reader
    {
        View rest;
        explicit Reader(View value);
        bool empty() const;
        unsigned char peek() const;
        void end() const;
        Node next();
        View take(unsigned char tag);
    };
    bool equal(View a, View b);
    View view(const Bytes &value);
    Bytes join(std::initializer_list<Bytes> parts);
    Bytes wrap(unsigned char tag, View value);
    Bytes wrap(unsigned char tag, const Bytes &value);
    Bytes seq(std::initializer_list<Bytes> parts);
    Bytes integer(uint64_t value);
    uint64_t number(View value);
    Bytes oid(std::initializer_list<unsigned char> bytes);
    bool is_oid(View value, const Bytes &encoded);
    View sequence(View value);
    Bytes signature_identifier(int algorithm);
    int signature_algorithm(View identifier);
}
