#include "dnsink.hpp"
#include <filesystem>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <unistd.h>

namespace {
datum key(std::string& s) {
    return {s.data(), static_cast<int>(s.size())};
}

void validate(std::string& name, unsigned line) {
    if (name.ends_with('.')) name.pop_back();
    for (char& c : name)
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    size_t length = 0;
    bool valid = !name.empty() && name.size() <= 253;
    for (char c : name) {
        if (c == '.') {
            if (!length) valid = false;
            length = 0;
        } else if (++length > 63 || !((c >= 'a' && c <= 'z') ||
                   (c >= '0' && c <= '9') || c == '-' || c == '_')) valid = false;
    }
    if (!valid || !length)
        throw std::runtime_error("invalid domain at line " + std::to_string(line));
}

void store(GDBM_FILE db, std::string name, char value) {
    if (gdbm_store(db, key(name), {&value, 1}, GDBM_REPLACE))
        throw std::runtime_error(gdbm_db_strerror(db));
}

bool exists(GDBM_FILE db, std::string name) {
    gdbm_clear_error(db);
    if (gdbm_exists(db, key(name))) return true;
    auto err = gdbm_last_errno(db);
    if (err != GDBM_NO_ERROR && err != GDBM_ITEM_NOT_FOUND)
        throw std::runtime_error(gdbm_db_strerror(db));
    return false;
}
}

void Rules::build(const std::string& source, const std::string& path) {
    std::ifstream in(source);
    if (!in) throw std::runtime_error("cannot read " + source);
    if (std::filesystem::exists(path) && std::filesystem::equivalent(source, path))
        throw std::runtime_error("database and source must differ");
    std::string temp = path + ".XXXXXX";
    int fd = mkstemp(temp.data());
    if (fd < 0) throw std::system_error(errno, std::generic_category(), path);
    close(fd);
    auto db = gdbm_open(temp.c_str(), 0, GDBM_NEWDB, 0600, nullptr);
    try {
        if (!db) throw std::runtime_error(gdbm_strerror(gdbm_errno));
        unsigned line = 0;
        for (std::string s; std::getline(in, s);) {
            ++line;
            std::istringstream fields(s.substr(0, s.find('#')));
            std::string action, name, extra;
            if (!(fields >> action)) continue;
            if (!(fields >> name) || fields >> extra || (action != "allow" && action != "block"))
                throw std::runtime_error("bad rule at line " + std::to_string(line));
            bool exact = name.starts_with('=');
            if (exact) name.erase(0, 1);
            validate(name, line);
            store(db, action + (exact ? "=" : ".") + name, '1');
        }
        if (in.bad() || !in.eof()) throw std::runtime_error("read failed: " + source);
        store(db, "dnsink-v1", '1');
        int rc = gdbm_close(db);
        db = nullptr;
        if (rc) throw std::runtime_error("database close failed");
        if (rename(temp.c_str(), path.c_str()))
            throw std::system_error(errno, std::generic_category(), path);
    } catch (...) {
        if (db) gdbm_close(db);
        unlink(temp.c_str());
        throw;
    }
}

Rules::Rules(const std::string& path)
    : db(gdbm_open(path.c_str(), 0, GDBM_READER, 0, nullptr)) {
    if (!db) throw std::runtime_error(path + ": " + gdbm_strerror(gdbm_errno));
    try {
        if (!exists(db, "dnsink-v1")) throw std::runtime_error("invalid database: " + path);
    } catch (...) {
        gdbm_close(db);
        throw;
    }
}

Rules::~Rules() { gdbm_close(db); }

bool Rules::blocked(std::string name) const {
    for (char& c : name)
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    if (exists(db, "allow=" + name)) return false;
    bool block = exists(db, "block=" + name);
    for (size_t i = 0;;) {
        auto suffix = name.substr(i);
        if (exists(db, "allow." + suffix)) return false;
        block = block || exists(db, "block." + suffix);
        i = name.find('.', i);
        if (i == std::string::npos) return block;
        ++i;
    }
}
