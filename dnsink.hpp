#pragma once
#include <cstdint>
#include <span>
#include <string>
#include <vector>
#include <gdbm.h>

using Bytes = std::vector<uint8_t>;
using View = std::span<const uint8_t>;

class Rules {
    GDBM_FILE db;
public:
    static void build(const std::string& source, const std::string& path);
    explicit Rules(const std::string& path);
    ~Rules();
    Rules(const Rules&) = delete;
    Rules& operator=(const Rules&) = delete;
    bool blocked(std::string name) const;
};

struct Rewrite {
    Bytes packet; // empty: accept original
    std::string name;
    uint16_t type = 0;
};

Rewrite rewrite(View ip, const Rules& rules, uint32_t ttl, bool checksum_pending = false);
