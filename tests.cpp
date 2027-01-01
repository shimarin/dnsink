#include "dnsink.hpp"
#include <gtest/gtest.h>
#include <filesystem>
#include <fstream>

namespace {
class Filter : public testing::Test {
protected:
    std::filesystem::path dir;
    std::string source, path;
    void SetUp() override {
        std::string tmp = (std::filesystem::temp_directory_path() / "dnsink-XXXXXX").string();
        ASSERT_NE(mkdtemp(tmp.data()), nullptr);
        dir = tmp;
        path = dir / "rules.db";
        source = dir / "rules.txt";
        std::ofstream(source) << "# rules\nblock ADS.Test. # subtree\nallow safe.ads.test\n"
                                "block =x.safe.ads.test\nblock =exact.test\nallow =y.ads.test\n";
        Rules::build(source, path);
    }
    void TearDown() override {
        if (!dir.empty()) std::filesystem::remove_all(dir);
    }
};

TEST_F(Filter, Match) {
    Rules r(path);
    EXPECT_TRUE(r.blocked("Ads.Test"));
    EXPECT_TRUE(r.blocked("x.ads.test"));
    EXPECT_FALSE(r.blocked("badads.test"));
    EXPECT_FALSE(r.blocked("x.safe.ads.test"));
    EXPECT_FALSE(r.blocked("y.ads.test"));
    EXPECT_TRUE(r.blocked("x.y.ads.test"));
    EXPECT_TRUE(r.blocked("exact.test"));
    EXPECT_FALSE(r.blocked("x.exact.test"));
}

TEST_F(Filter, AtomicUpdate) {
    Rules original(path);
    for (auto invalid : {"block .", "allow x..test", "blck x", "block x y", "allow *.test"}) {
        std::ofstream(source) << invalid;
        EXPECT_THROW(Rules::build(source, path), std::runtime_error);
        EXPECT_TRUE(Rules(path).blocked("ads.test"));
    }
    std::ofstream(source) << "allow ads.test\n";
    Rules::build(source, path);
    EXPECT_TRUE(original.blocked("ads.test"));
    EXPECT_FALSE(Rules(path).blocked("ads.test"));
}

Bytes sample() {
    return {0xab,0xcd, 0x85,0xb0, 0,1, 0,1, 0,0, 0,1,
            3,'A','d','s',4,'t','e','s','t',0, 0,1,0,1,
            0xc0,12, 0,1, 0,1, 0,0,0,60, 0,4, 192,0,2,1,
            0,0,41,4,208,0,0,128,0,0,4, 0,12,0,0};
}
Bytes wrap(const Bytes& dns) {
    Bytes v(48);
    v[0] = 0x60;
    v[6] = 17;
    v[7] = 64;
    v[23] = v[39] = 1;
    v[41] = 53;
    v[42] = 123;
    v[5] = v[45] = 8 + dns.size();
    v.insert(v.end(), dns.begin(), dns.end());
    return v;
}

TEST_F(Filter, NegativeResponse) {
    Rules r(path);
    for (uint8_t type : {1, 28, 64, 65, 255}) {
        auto d = sample();
        d[23] = type;
        auto result = rewrite(wrap(d), r, 3600, true);
        EXPECT_EQ(result.name, "Ads.test");
        EXPECT_EQ(result.type, type);
        Bytes want(d.begin(), d.begin()+26);
        want[2] = 0x81;
        want[3] = 0x93;
        want[7] = 0;
        want[9] = 1;
        want.insert(want.end(), {0xc0,16,0,6,0,1,0,0,14,16,0,22,0,0,
                                 0,0,0,1,0,0,14,16,0,0,2,88,0,1,81,128,0,0,14,16,
                                 0,0,41,4,208,0,0,128,0,0,0});
        auto& ip = result.packet;
        ASSERT_EQ(ip.size(), 48 + want.size());
        EXPECT_EQ(Bytes(ip.begin()+48, ip.end()), want);
        EXPECT_EQ(rewrite(ip, r, 3600).packet, ip);
        ip.back() ^= 1;
        EXPECT_TRUE(rewrite(ip, r, 3600).packet.empty());
    }
}

TEST_F(Filter, TruncatedFlagWithIntactQuestion) {
    auto d = sample();
    d.erase(d.begin()+26, d.end());
    d[2] |= 2;
    d[7] = d[11] = 0;
    auto ip = rewrite(wrap(d), Rules(path), 0, true).packet;
    ASSERT_EQ(ip.size(), 48+26+34);
    EXPECT_EQ(ip[50], 0x81);
    EXPECT_EQ(ip.back(), 0);
}

TEST_F(Filter, FailOpen) {
    Rules r(path);
    auto d = sample();
    for (size_t n = 0; n < d.size(); ++n)
        EXPECT_TRUE(rewrite(wrap(Bytes(d.begin(), d.begin()+n)), r, 60, true).packet.empty());
    for (auto [i, value] : std::vector<std::pair<int,int>>{
             {2,1}, {5,2}, {12,192}, {13,'.'}, {25,3}, {27,26}, {37,255}, {52,8}}) {
        auto bad = d;
        bad[i] = value;
        EXPECT_TRUE(rewrite(wrap(bad), r, 60, true).packet.empty()) << i;
    }
    auto ip = wrap(d);
    EXPECT_TRUE(rewrite(ip, r, 60).packet.empty());
    ip[6] = 44;
    EXPECT_TRUE(rewrite(ip, r, 60, true).packet.empty());
}
}
