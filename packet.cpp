#include "dnsink.hpp"

namespace {
uint16_t get(View v, size_t i) {
    return (v[i] << 8) | v[i + 1];
}
void put(Bytes& v, size_t i, uint16_t n) {
    v[i] = n >> 8;
    v[i + 1] = n;
}
void append32(Bytes& v, uint32_t n) {
    v.push_back(n >> 24);
    v.push_back(n >> 16);
    v.push_back(n >> 8);
    v.push_back(n);
}

uint32_t sum(View v, uint32_t n = 0) {
    for (size_t i = 0; i + 1 < v.size(); i += 2) n += get(v, i);
    if (v.size() % 2) n += v.back() << 8;
    return n;
}
uint16_t checksum(uint32_t n) {
    while (n >> 16) n = (n & 65535) + (n >> 16);
    return ~n;
}
uint16_t udp_checksum(View ip, size_t h) {
    auto addresses = h == 20 ? ip.subspan(12, 8) : ip.subspan(8, 32);
    return checksum(sum(ip.subspan(h), sum(addresses) + 17 + ip.size() - h));
}

// Only the uncompressed first question will survive in the new message.
bool question(View d, size_t& pos, std::string& name) {
    while (pos < d.size()) {
        size_t len = d[pos++];
        if (!len) return !name.empty() && pos - 12 <= 255;
        if (len > 63 || pos + len > d.size() || pos + len > 266) return false;
        if (!name.empty()) name += '.';
        for (auto c : d.subspan(pos, len)) {
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
            name += char(c);
        }
        pos += len;
    }
    return false;
}

// Validate owner names including bounded, backward-only compression chains.
bool skip_name(View d, size_t& pos) {
    size_t p = pos, limit = d.size(), length = 1;
    bool jumped = false;
    for (int steps = 0; steps < 256 && p < limit; ++steps) {
        auto len = d[p++];
        if (!len) {
            if (!jumped) pos = p;
            return true;
        }
        if (len >= 192) {
            if (p >= limit) return false;
            size_t target = get(d, p - 1) & 0x3fff;
            if (target < 12 || target >= p - 1) return false;
            if (!jumped) pos = p + 1;
            jumped = true;
            limit = p - 1;
            p = target;
        } else {
            length += len + 1;
            if (len > 63 || length > 255 || p + len > limit) return false;
            p += len;
        }
    }
    return false;
}

bool records(View d, size_t p, Bytes& opt) {
    unsigned ordinary = get(d, 6) + get(d, 8);
    for (unsigned i = 0; i < ordinary + get(d, 10); ++i) {
        size_t start = p;
        if (!skip_name(d, p) || p + 10 > d.size()) return false;
        auto type = get(d, p);
        size_t end = p + 10 + get(d, p + 8);
        if (end > d.size() || type == 250 || type == 24) return false; // TSIG, SIG(0)
        if ((type == 1 && end != p + 14) || (type == 28 && end != p + 26)) return false;
        if (type == 41) {
            if (i < ordinary || d[start] || !opt.empty() || get(d, p + 4)) return false;
            // EDNS0: retain advertised size, DO and COOKIE only.
            opt = {0, 0, 41, d[p+2], d[p+3], 0, 0, uint8_t(d[p+6] & 128), 0, 0, 0};
            for (size_t j = p + 10; j < end;) {
                if (j + 4 > end) return false;
                size_t next = j + 4 + get(d, j + 2);
                if (next > end) return false;
                if (get(d, j) == 10) {
                    if (opt.size() != 11 || next - j < 20 || next - j > 44) return false;
                    opt.insert(opt.end(), d.begin() + j, d.begin() + next);
                    put(opt, 9, next - j);
                }
                j = next;
            }
        }
        p = end;
    }
    return p == d.size();
}
}

Rewrite rewrite(View ip, const Rules& rules, uint32_t ttl, bool checksum_pending) {
    if (ip.size() < 40) return {};
    size_t h;
    if (ip[0] == 0x45 && ip[9] == 17 && get(ip, 2) == ip.size() &&
        !(get(ip, 6) & 0xbfff) && !checksum(sum(ip.first(20)))) {
        h = 20;
    } else if ((ip[0] >> 4) == 6 && ip[6] == 17 && get(ip, 4) == ip.size() - 40) {
        h = 40;
    } else return {}; // includes fragments, options and extension headers
    if (ip.size() < h + 20 || get(ip, h) != 53 || get(ip, h+4) != ip.size() - h)
        return {};
    if (!checksum_pending && (get(ip, h+6) ? udp_checksum(ip, h) != 0 : h == 40))
        return {};

    const size_t base = h + 8;
    View d = ip.subspan(base);
    auto flags = get(d, 2);
    // Standard QUERY response. A TC response with intact sections is usable.
    if ((flags & 0xf840) != 0x8000 || ((flags & 15) && (flags & 15) != 3) ||
        get(d, 4) != 1) return {};
    Rewrite result;
    size_t p = 12;
    if (!question(d, p, result.name) || p + 4 > d.size() || get(d, p+2) != 1 ||
        !rules.blocked(result.name)) return {};
    result.type = get(d, p);
    p += 4;
    Bytes opt;
    if (!records(d, p, opt)) return {};

    auto& out = result.packet;
    out.assign(ip.begin(), ip.begin() + base + p);
    put(out, base+2, 0x8003 | (flags & 0x0190)); // QR, NXDOMAIN, RD/RA/CD; clear AD/AA
    put(out, base+6, 0);
    put(out, base+8, 1);
    put(out, base+10, !opt.empty());
    // SOA owner: parent of QNAME. Root MNAME/RNAME, five 32-bit fields.
    out.insert(out.end(), {0xc0, uint8_t(13 + d[12]), 0, 6, 0, 1});
    append32(out, ttl);
    out.insert(out.end(), {0, 22, 0, 0});
    for (uint32_t field : {1u, 3600u, 600u, 86400u, ttl}) append32(out, field);
    out.insert(out.end(), opt.begin(), opt.end());

    if (h == 20) {
        put(out, 2, out.size());
        put(out, 10, 0);
        put(out, 10, checksum(sum(View(out).first(h))));
    } else put(out, 4, out.size() - h);
    put(out, h+4, out.size() - h);
    put(out, h+6, 0);
    auto check = udp_checksum(out, h);
    put(out, h+6, check ? check : 0xffff);
    return result;
}
