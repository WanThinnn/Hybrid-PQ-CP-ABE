// SPDX-License-Identifier: Apache-2.0
#include "der-internal.h"
#include <cstring>
#include <stdexcept>

namespace key_der
{
    void require(bool ok)
    {
        if (!ok)
            throw std::invalid_argument("invalid or unsupported DER profile");
    }
    Bytes View::bytes() const { return size ? Bytes(data, data + size) : Bytes{}; }
    bool equal(View a, View b) { return a.size == b.size && (!a.size || !std::memcmp(a.data, b.data, a.size)); }
    View view(const Bytes &v) { return {v.data(), v.size()}; }
    Reader::Reader(View v) : rest(v) { require(v.data || !v.size); }
    bool Reader::empty() const { return rest.size == 0; }
    unsigned char Reader::peek() const
    {
        require(!empty());
        return *rest.data;
    }
    void Reader::end() const { require(empty()); }
    Node Reader::next()
    {
        require(rest.size >= 2);
        const auto start = rest.data;
        unsigned char tag = *rest.data++;
        --rest.size;
        require((tag & 31) != 31);
        size_t n = *rest.data++;
        --rest.size;
        if (n & 128)
        {
            const size_t count = n & 127;
            require(count && count <= sizeof(size_t) && count <= rest.size && *rest.data);
            n = 0;
            for (size_t i = 0; i < count; ++i)
                n = (n << 8) | *rest.data++;
            rest.size -= count;
            require(n >= 128);
        }
        require(n <= rest.size);
        View value{rest.data, n};
        rest.data += n;
        rest.size -= n;
        return {tag, value, {start, static_cast<size_t>(rest.data - start)}};
    }
    View Reader::take(unsigned char tag)
    {
        auto n = next();
        require(n.tag == tag);
        return n.value;
    }
    Bytes join(std::initializer_list<Bytes> parts)
    {
        Bytes out;
        for (const auto &part : parts)
            out.insert(out.end(), part.begin(), part.end());
        return out;
    }
    Bytes wrap(unsigned char tag, View body)
    {
        Bytes out{tag};
        if (body.size < 128)
            out.push_back(static_cast<unsigned char>(body.size));
        else
        {
            unsigned char length[sizeof(size_t)];
            size_t n = body.size, count = 0;
            while (n)
            {
                length[count++] = static_cast<unsigned char>(n);
                n >>= 8;
            }
            out.push_back(static_cast<unsigned char>(128 | count));
            while (count)
                out.push_back(length[--count]);
        }
        if (body.size)
            out.insert(out.end(), body.data, body.data + body.size);
        return out;
    }
    Bytes wrap(unsigned char tag, const Bytes &body) { return wrap(tag, view(body)); }
    Bytes seq(std::initializer_list<Bytes> parts) { return wrap(0x30, join(parts)); }
    Bytes integer(uint64_t n)
    {
        Bytes b;
        do
        {
            b.insert(b.begin(), static_cast<unsigned char>(n));
            n >>= 8;
        } while (n);
        if (b[0] & 128)
            b.insert(b.begin(), 0);
        return wrap(2, b);
    }
    uint64_t number(View v)
    {
        require(v.size && !(v.data[0] & 128) && v.size <= 9);
        require(v.size == 1 || v.data[0] || (v.data[1] & 128));
        require(v.size < 9 || v.data[0] == 0);
        uint64_t n = 0;
        for (size_t i = 0; i < v.size; ++i)
            n = (n << 8) | v.data[i];
        return n;
    }
    Bytes oid(std::initializer_list<unsigned char> b) { return wrap(6, Bytes(b)); }
    bool is_oid(View v, const Bytes &encoded)
    {
        Reader r(view(encoded));
        return equal(v, r.take(6));
    }
    View sequence(View v)
    {
        Reader r(v);
        auto body = r.take(0x30);
        r.end();
        return body;
    }
    Bytes signature_identifier(int algorithm)
    {
        switch (algorithm)
        {
        case 0:
            return seq({oid({0x2b, 6, 1, 5, 5, 7, 6, 39})});
        case 1:
            return seq({oid({0x2b, 6, 1, 5, 5, 7, 6, 48})});
        case 2:
            return seq({oid({0x2b, 6, 1, 5, 5, 7, 6, 51})});
        case 3:
            return seq({oid({0x2b, 6, 1, 5, 5, 7, 6, 49})});
        case 44:
            return seq({oid({0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 17})});
        case 65:
            return seq({oid({0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 18})});
        case 87:
            return seq({oid({0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 19})});
        default:
            throw std::invalid_argument("unsupported signature algorithm");
        }
    }
    int signature_algorithm(View identifier)
    {
        for (int id : {0, 1, 2, 3, 44, 65, 87})
        {
            auto encoded = signature_identifier(id);
            if (equal(identifier, view(encoded)))
                return id;
        }
        throw std::invalid_argument("unsupported signature identifier or parameters");
    }
}
