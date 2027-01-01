#include "dnsink.hpp"
#include <CLI/CLI.hpp>
#include <arpa/inet.h>
#include <linux/netfilter.h>
#include <linux/nsfs.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <poll.h>
#include <sys/signalfd.h>
#include <csignal>
#include <ctime>
#include <iostream>
#include <memory>

namespace {
struct State {
    std::unique_ptr<Rules> rules;
    uint32_t ttl = 300;
    unsigned log_rate = 10;
    uint64_t received = 0, blocked = 0, suppressed = 0, errors = 0;
    time_t second = 0;
    unsigned logged = 0;

    void stats() const {
        std::cerr << "received=" << received << " blocked=" << blocked
                  << " suppressed=" << suppressed << " errors=" << errors << '\n';
    }
};

int packet(nfq_q_handle* q, nfgenmsg*, nfq_data* data, void* arg) noexcept {
    auto& s = *static_cast<State*>(arg);
    auto hdr = nfq_get_msg_packet_hdr(data);
    if (!hdr) return -1;
    auto id = ntohl(hdr->packet_id);
    ++s.received;
    unsigned char* payload = nullptr;
    int n = nfq_get_payload(data, &payload);
    auto flags = nfq_get_skbinfo(data);
    if (n > 0 && !(flags & NFQA_SKB_GSO)) {
        try {
            auto r = rewrite({payload, size_t(n)}, *s.rules, s.ttl, flags & NFQA_SKB_CSUMNOTREADY);
            if (!r.packet.empty()) {
                int rc = nfq_set_verdict(q, id, NF_ACCEPT, r.packet.size(), r.packet.data());
                if (rc >= 0) {
                    ++s.blocked;
                    auto now = time(nullptr);
                    if (now != s.second) {
                        s.second = now;
                        s.logged = 0;
                    }
                    if (s.logged < s.log_rate) {
                        ++s.logged;
                        std::fprintf(stderr, "blocked name=%s type=%u hook=%u\n",
                                     r.name.c_str(), unsigned(r.type), unsigned(hdr->hook));
                    } else ++s.suppressed;
                    return 0;
                }
                ++s.errors;
            }
        } catch (...) {
            ++s.errors;
        }
    }
    return nfq_set_verdict(q, id, NF_ACCEPT, 0, nullptr) < 0 ? -1 : 0;
}

int run(State& s, const std::string& path, uint16_t number) {
    s.rules = std::make_unique<Rules>(path);
    // Recent kernels turn payload verdicts into NF_DROP in user-owned netns.
    int net = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
    if (net < 0) throw std::runtime_error("cannot inspect network namespace");
    int owner = ioctl(net, NS_GET_USERNS);
    close(net);
    struct stat st{};
    if (owner < 0 || fstat(owner, &st))
        throw std::runtime_error("cannot determine network namespace owner");
    close(owner);
    constexpr ino_t initial_user_ns = 0xeffffffdU; // USER_NS_INIT_INO
    if (st.st_ino != initial_user_ns)
        throw std::runtime_error("NFQUEUE rewriting requires a network namespace owned by the initial user namespace");
    sigset_t mask;
    sigemptyset(&mask);
    for (int sig : {SIGHUP, SIGINT, SIGTERM, SIGUSR1}) sigaddset(&mask, sig);
    if (sigprocmask(SIG_BLOCK, &mask, nullptr)) throw std::runtime_error("sigprocmask failed");
    int signals = signalfd(-1, &mask, SFD_CLOEXEC);
    if (signals < 0) throw std::runtime_error("signalfd failed");

    std::unique_ptr<nfq_handle, decltype(&nfq_close)> nf(nfq_open(), nfq_close);
    if (!nf) throw std::runtime_error("nfq_open failed");
    auto q = nfq_create_queue(nf.get(), number, packet, &s);
    if (!q) throw std::runtime_error("cannot bind NFQUEUE (check CAP_NET_ADMIN and queue number)");
    if (nfq_set_queue_flags(q, NFQA_CFG_F_FAIL_OPEN, NFQA_CFG_F_FAIL_OPEN) < 0 ||
        nfq_set_mode(q, NFQNL_COPY_PACKET, 65535) < 0)
        throw std::runtime_error("cannot configure NFQUEUE");
    pollfd fds[] = {{nfq_fd(nf.get()), POLLIN, 0}, {signals, POLLIN, 0}};
    alignas(8) char buf[131072];
    std::cerr << "listening queue=" << number << '\n';
    for (;;) {
        if (poll(fds, 2, -1) < 0) {
            if (errno == EINTR) continue;
            throw std::system_error(errno, std::generic_category(), "poll");
        }
        if (fds[1].revents) {
            signalfd_siginfo event{};
            if (read(signals, &event, sizeof(event)) != sizeof(event))
                throw std::runtime_error("signalfd read failed");
            if (event.ssi_signo == SIGHUP) {
                try {
                    s.rules = std::make_unique<Rules>(path);
                    std::cerr << "rules reloaded\n";
                } catch (const std::exception& e) {
                    std::cerr << "keeping previous rules: " << e.what() << '\n';
                }
            } else if (event.ssi_signo == SIGUSR1) s.stats();
            else break;
        }
        if (fds[0].revents) {
            int n = recv(fds[0].fd, buf, sizeof(buf), 0);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && errno == ENOBUFS) {
                ++s.errors;
                continue;
            }
            if (n <= 0 || nfq_handle_packet(nf.get(), buf, n) < 0)
                throw std::runtime_error("NFQUEUE receive/verdict failed");
        }
    }
    s.stats();
    close(signals);
    return 0;
}
}

int main(int argc, char** argv) {
    CLI::App app{"Rewrite blocked UDP DNS replies to NXDOMAIN"};
    State state;
    uint16_t queue = 0;
    std::string source, db = DB_PATH;
    app.set_config("-c,--config", CONF_PATH, "Optional configuration file");
    app.add_option("--db", db, "GDBM path")->capture_default_str();
    app.add_option("--build", source, "Compile rules and exit")->check(CLI::ExistingFile)
        ->configurable(false);
    app.add_option("-q,--queue", queue, "NFQUEUE number")->capture_default_str();
    app.add_option("--ttl", state.ttl, "Negative TTL in seconds")
        ->check(CLI::Range(0, 2147483647))->capture_default_str();
    app.add_option("--log-rate", state.log_rate, "Block logs per second (0 disables)")
        ->capture_default_str();
    CLI11_PARSE(app, argc, argv);
    try {
        if (!source.empty()) {
            Rules::build(source, db);
            return 0;
        }
        return run(state, db, queue);
    } catch (const std::exception& e) {
        std::cerr << "dnsink: " << e.what() << '\n';
        return 1;
    }
}
