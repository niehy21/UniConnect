#include "resources.hpp"
#include "univpn.hpp"
#include <cassert>
#include <cstdio>

namespace {

constexpr uint32_t base = 0x0a000000;
constexpr uint32_t local = base + 1;
constexpr auto sample = R"(<Resource><Rcs>
    <Rc type="1" proto="0" host="10.0.0.2~10.0.0.12;https://portal.example.org/app" port="443~445;8443"/>
    <Rc type="2" proto="-1" host="192.0.2.0/27;*.dept.example.org" port="22;80~80"/>
    <Rc type="1" proto="1" host="198.51.100.11" port="53"/>
    <Rc type="0" host="web.example.org" port="443"/>
    <Rc host="10.0.0.1:8080/login" port="8000~9000"/>
    </Rcs><Dns data="1:portal.example.org:198.51.100.1;2:other.example.org:198.51.100.2;2:other.example.org:192.0.2.12;2:a.dept.example.org:203.0.113.4;3:localhost:198.51.100.15"/>
    </Resource>)";

void resourceParsing() {
    ec::Resources list;
    std::string error;
    assert(list.parse(sample, error) && list.size() == 6);
    assert(list.parse("<?xml version=\"1.0\" encoding=\"GBK\"?><Resource><Rcs><Rc name=\""
                      "\xd6\xd0\xce\xc4\" host=\"192.0.2.2\" port=\"22\"/></Rcs></Resource>", error));
    for (auto* body : {
        "", "<Resource>", "<html/>", "<Resource/>",
        R"(<Resource><Rcs><Rc host="10.0.0.2;10.0.0.3" port="443"/></Rcs></Resource>)",
        R"(<Resource><Rcs><Rc host="10.0.0.3~10.0.0.2" port="443"/></Rcs></Resource>)",
        R"(<Resource><Rcs><Rc host="10.0.0.2" port="bad"/></Rcs></Resource>)",
        R"(<Resource><Rcs><Rc host="10.0.0.2" proto="9" port="53"/></Rcs></Resource>)",
        R"(<!DOCTYPE Resource [<!ENTITY ip "10.0.0.2">]><Resource><Rcs><Rc host="&ip;" port="53"/></Rcs></Resource>)",
        R"(<Resource><Rcs><Rc host="10.0.0.2" port="53"/></Rcs></Resource><More/>)"
    }) {
        assert(!list.parse(body, error));
        assert(!list.size() && !error.empty());
    }
}

void resourceTargets() {
    ec::Resources list;
    std::string error;
    assert(list.parse(sample, error));
    ec::RouteTarget out;
    auto target = [&](const char* host, uint16_t port) {
        return list.target(host, port, nullptr, GetTickCount64() + 5000, out);
    };
    struct Test { const char* host; uint16_t port; uint32_t vpn; };
    for (Test t : {
        Test{"10.0.0.2", 443, base + 2}, Test{"[::ffff:10.0.0.2]", 443, base + 2},
        Test{"10.0.0.12", 445, base + 12}, Test{"10.0.0.13", 443, 0},
        Test{"10.0.0.12", 8443, 0}, Test{"10.0.0.1", 8080, local}, Test{"10.0.0.1", 8081, 0},
        Test{"192.0.2.31", 22, 0xc000021f}, Test{"192.0.2.32", 22, 0},
        Test{"PORTAL.Example.org.", 8443, 0xc6336401}, Test{"other.example.org", 22, 0xc000020c},
        Test{"a.dept.example.org", 80, 0xcb007104}, Test{"198.51.100.11", 53, 0},
        Test{"2001:db8::1", 443, 0}
    }) {
        assert(target(t.host, t.port));
        assert(out.vpn == t.vpn && out.direct.size() == (t.vpn ? 0u : 1u));
        if (!t.vpn) {
            auto& s = out.direct.front();
            assert(s.ss_family == AF_INET || s.ss_family == AF_INET6);
            if (s.ss_family == AF_INET6) assert(reinterpret_cast<sockaddr_in6*>(&s)->sin6_port == htons(t.port));
            else assert(reinterpret_cast<sockaddr_in*>(&s)->sin_port == htons(t.port));
        }
    }
    assert(!target("", 443) && !target("0.0.0.0", 443) && !target("::", 443) && !target("10.0.0.2", 0));
    assert(!list.target("10.0.0.2", 443, nullptr, GetTickCount64(), out));
    assert(target("localhost", 80) && !out.vpn);
    for (const auto& addr : out.direct) {
        if (addr.ss_family == AF_INET) assert(ntohl(reinterpret_cast<const sockaddr_in*>(&addr)->sin_addr.s_addr) == INADDR_LOOPBACK);
        else assert(IN6_IS_ADDR_LOOPBACK(&reinterpret_cast<const sockaddr_in6*>(&addr)->sin6_addr));
    }
    std::vector<sockaddr_storage> endpoints;
    assert(ec::resolveHost("localhost", 443, nullptr, GetTickCount64() + 5000, endpoints));
    assert(ec::resolveHost("[::1]", 22, nullptr, GetTickCount64() + 5000, endpoints));
    assert(endpoints.size() == 1 && endpoints.front().ss_family == AF_INET6);
    assert(list.parse(R"(<Resource><Rcs><Rc host="2001:db8::/32;*.dept.example.org" port="80;80"/></Rcs>
        <Dns data="1:x.dept.example.org:2001:db8::2;2:dual.example.org:2001:db8::3;2:dual.example.org:10.0.0.1"/></Resource>)", error));
    assert(!target("[2001:db8::1]", 80));
    assert(!target("x.dept.example.org", 80));
    assert(!target("dual.example.org", 80) && !out.vpn && out.direct.empty());
}

void resourcePrefixes() {
    ec::Resources list;
    std::string error;
    assert(list.parse(R"(<Resource><Rcs>
        <Rc host="10.0.0.8/29;10.0.0.0/30;10.0.0.4~10.0.0.9;10.0.0.4" port="22;80;443;443"/>
        <Rc host="0.0.0.0;127.0.0.2;169.254.3.1;224.0.0.1;255.255.255.255;::1" port="53;53;53;53;53;53"/>
        </Rcs></Resource>)", error));
    assert(list.plan(local, {base + 3, base + 3}, nullptr, error));
    const ec::Prefix want[] = {{base, 32}, {base + 2, 32}, {base + 4, 30}, {base + 8, 29}};
    assert(list.prefixes.size() == 4);
    for (size_t i = 0; i < 4; ++i) {
        assert(list.prefixes[i].ip == want[i].ip && list.prefixes[i].bits == want[i].bits);
    }
    assert(!list.contains(local) && !list.contains(base + 3) && list.contains(base + 15) && !list.contains(base + 16));
    HANDLE stop = CreateEventW(nullptr, TRUE, TRUE, nullptr);
    assert(stop && !list.plan(local, {}, stop, error) && !list.contains(base + 15));
    ec::RouteTarget out;
    assert(!list.target("10.0.0.4", 443, stop, GetTickCount64() + 5000, out));
    CloseHandle(stop);
    for (auto* host : {"0.0.0.0/0", "1.0.0.0~223.255.255.255", "127.0.0.1", "2001:db8::/32", "*.unknown.example"}) {
        std::string xml = std::string("<Resource><Rcs><Rc host=\"") + host + "\" port=\"443\"/></Rcs></Resource>";
        assert(list.parse(xml, error));
        assert(!list.plan(local, {}, nullptr, error) && list.prefixes.empty() && !error.empty());
    }
    std::string xml = "<Resource><Rcs>";
    for (int i = 0; i <= 4096; ++i) {
        char item[70];
        std::snprintf(item, sizeof(item), "<Rc host=\"10.1.%d.%d\" port=\"80\"/>", i >> 7, (i << 1) & 255);
        xml += item;
    }
    assert(list.parse(xml + "</Rcs></Resource>", error));
    assert(!list.plan(local, {}, nullptr, error) && list.prefixes.empty());
}

void put16(uint8_t* b, uint16_t x) {
    b[0] = uint8_t(x >> 8);
    b[1] = uint8_t(x);
}

uint16_t checksum(uint8_t* b, size_t n, uint32_t sum = 0) {
    for (size_t i = 0; i < n; i += 2) sum += (b[i] << 8) | (i + 1 < n ? b[i + 1] : 0);
    while (sum >> 16) sum = (sum >> 16) + (sum & 0xffff);
    return uint16_t(~sum);
}

std::vector<uint8_t> packet(uint32_t dst, uint8_t proto, uint16_t port) {
    size_t payload = proto == 6 ? 21 : 8;
    std::vector<uint8_t> data(20 + payload);
    auto* b = data.data();
    b[0] = 0x45;
    b[6] = 0x40;
    b[8] = 64;
    b[9] = proto;
    put16(b + 2, uint16_t(data.size()));
    put16(b + 12, local >> 16);
    put16(b + 14, uint16_t(local));
    put16(b + 16, dst >> 16);
    put16(b + 18, uint16_t(dst));
    put16(b + 10, checksum(b, 20));
    put16(b + 20, 40000);
    put16(b + 22, port);
    if (proto == 6) {
        b[32] = 0x50;
        b[33] = 2;
        b[40] = 0x7f;
        put16(b + 36, checksum(b + 12, payload + 8, proto + payload));
    } else if (proto == 17) {
        put16(b + 24, uint16_t(payload));
        put16(b + 26, checksum(b + 12, payload + 8, proto + payload));
    } else if (proto == 1) {
        put16(b + 20, 0x0800);
        put16(b + 22, checksum(b + 20, payload));
    }
    return data;
}

void legacyTcpAck() {
    auto sample=packet(base+2,IPPROTO_TCP,22);
    ec::PacketQueue::Packet ack{};
    auto p=ack.data;
    std::memcpy(p,sample.data(),sample.size());
    ack.size=41;
    ec::cswm::prepareAck(ack);
    assert(ack.size==41 && !std::memcmp(p,sample.data(),sample.size()));
    ack.size=40;
    p[3]=40; p[33]=0x10;
    put16(p+10,0); put16(p+36,0);
    put16(p+10,checksum(p,20));
    put16(p+36,checksum(p+12,28,IPPROTO_TCP+20));
    ec::Resources r;
    std::string error;
    assert(r.fromGateway({{base+2,32}},error) && r.plan(local,{},nullptr,error));
    assert(r.allows(p,40));
    ec::cswm::prepareAck(ack);
    assert(ack.size==44 && p[32]==0x60 && !std::memcmp(p+40,"\1\1\1\1",4));
    assert(r.allows(p,44) && !checksum(p,20) && !checksum(p+12,32,IPPROTO_TCP+24));
    ec::cswm::prepareAck(ack);
    assert(ack.size==44 && r.allows(p,44));
}

void gatewayRoutes() {
    ec::Resources list;
    ec::RouteTarget out;
    std::string error;
    auto target = [&](const char* host) {
        return list.target(host, 22, nullptr, GetTickCount64() + 5000, out);
    };
    // Nested, duplicate and adjacent grants in arbitrary order.
    const std::vector<ec::Prefix> grant{
        {base + 16, 29}, {base + 4, 30}, {base, 29}, {base, 29}, {base + 24, 30},
        {0x7f000001, 32}, {0xa9fe0000, 16}, {0xffffffff, 32}
    };
    assert(list.fromGateway(grant, error) && list.size() == 5 && error.empty());
    assert(!target("10.0.0.2")); // no forwarding before the exclusions are applied
    assert(list.plan(local, {base + 3}, nullptr, error));
    for (unsigned i = 0; i < 32; ++i) {
        const bool authorized = i < 8 || (i >= 16 && i < 28);
        const bool allowed = authorized && i != 1 && i != 3;
        assert(list.contains(base + i) == allowed);
        assert(target(("10.0.0." + std::to_string(i)).c_str()));
        assert(out.vpn == (allowed ? base + i : 0) && out.direct.size() == (allowed ? 0u : 1u));
        for (auto proto : {IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMP}) {
            auto p = packet(base + i, proto, proto == IPPROTO_TCP ? 1 : 65535);
            assert(list.allows(p.data(), p.size()) == allowed);
        }
    }
    for (auto host : {"127.0.0.1", "169.254.2.3", "[::ffff:10.0.0.3]", "2001:db8::1", "192.0.2.1"})
        assert(target(host) && !out.vpn && out.direct.size() == 1);
    for (uint32_t ip : {0x7f000001u, 0xa9fe0001u, 0xffffffffu}) assert(!list.contains(ip));

    // Updating the exclusions and then the grant must retire the previous plan.
    assert(list.plan(local, {base + 2}, nullptr, error));
    assert(target("10.0.0.2") && !out.vpn && out.direct.size() == 1);
    assert(target("10.0.0.3") && out.vpn == base + 3);
    auto previous = list.prefixes;
    assert(list.fromGateway({{base + 18, 32}}, error) && !target("10.0.0.3"));
    assert(list.plan(local, {base + 3}, nullptr, error));
    assert(previous != list.prefixes && list.contains(base + 18) && !list.contains(base + 2));
    previous = list.prefixes;
    assert(list.fromGateway({{base + 18, 32}, {base + 18, 32}}, error));
    assert(list.plan(local, {base + 3}, nullptr, error) && previous == list.prefixes);

    auto reject = [&](const std::vector<ec::Prefix>& networks) {
        assert(!list.fromGateway(networks, error));
        assert(!error.empty() && !list.size() && list.prefixes.empty() && !target("10.0.0.18"));
    };
    reject({});
    assert(error.find("网关未下发") != std::string::npos);
    for (auto bits : {-1, 0, 33}) reject({{base, 24}, {0, bits}});
    reject({{base + 1, 24}});
    reject(std::vector<ec::Prefix>(65537, {base, 32}));
    reject({{0x08000000, 5}});
    // Exactly maxAddresses after merging, then one extra host.
    assert(list.fromGateway({{0x08000000, 6}, {base, 8}, {0x08000000, 6}}, error));
    assert(list.plan(local, {}, nullptr, error));
    reject({{0x08000000, 6}, {0x0c000001, 32}});
    assert(list.fromGateway({{local, 32}, {base + 3, 32}, {0x7f000001, 32}}, error));
    assert(!list.plan(local, {base + 3}, nullptr, error) && list.prefixes.empty() && !target("10.0.0.3"));
}

void socksDisplay() {
    ec::Resources list;
    ec::RouteTarget out;
    std::string error;
    // The trailing dot makes the numeric name a domain rule. A system lookup
    // would add 10.0.0.99, which does not appear in the gateway's DNS list.
    assert(list.parse(R"(<Resource><Rcs>
        <Rc host="10.0.0.2;server.test;*.dept.test;10.0.0.99." port="443;22;80;22"/>
        </Rcs><Dns data="1:server.test:192.0.2.1;2:a.dept.test:192.0.2.2;3:other.test:192.0.2.3"/></Resource>)", error));
    assert(list.plan(local, {}, nullptr, error, false));
    assert(list.contains(base + 2) && list.contains(0xc0000201) && list.contains(0xc0000202));
    assert(!list.contains(base + 99) && !list.contains(0xc0000203));
    auto target = [&](const char* host, uint16_t port) {
        return list.target(host, port, nullptr, GetTickCount64() + 5000, out);
    };
    assert(target("10.0.0.2", 22) && !out.vpn && out.direct.size() == 1);
    assert(target("10.0.0.2", 443) && out.vpn == base + 2);
    assert(target("server.test", 22) && out.vpn == 0xc0000201);
    assert(target("a.dept.test", 80) && out.vpn == 0xc0000202);

    // No displayable IPs is harmless for the domain-based SOCKS matcher.
    assert(list.parse(R"(<Resource><Rcs><Rc host="server.test" port="22"/></Rcs>
        <Dns data="1:server.test:10.0.0.3"/></Resource>)", error));
    assert(!list.plan(local, {base + 3}, nullptr, error, false) && list.prefixes.empty());
    assert(target("server.test", 22) && out.vpn == base + 3);
}

void resourceFilter() {
    ec::Resources list;
    std::string error;
    assert(list.parse(R"(<Resource><Rcs>
        <Rc host="10.0.0.0/28" port="443"/>
        <Rc proto="0" host="10.0.0.4~10.0.0.7" port="80~82"/>
        <Rc proto="1" host="10.0.0.5" port="53"/>
        <Rc proto="2" host="10.0.0.6"/>
        <Rc proto="-1" host="10.0.0.7" port="1~65535"/>
        <Rc host="LocalHost.;localhost;*.dept.example.org" port="443;80;8080"/>
        </Rcs><Dns data="1:localhost:192.0.2.1;2:x.dept.example.org:192.0.2.2;3:other.example.org:192.0.2.3"/></Resource>)", error));
    assert(list.plan(local, {base + 2}, nullptr, error));
    struct Test { uint32_t dst; uint8_t proto; uint16_t port; bool want; };
    const Test tests[] = {
        {base + 1, 6, 443, false}, {base + 2, 6, 443, false}, {base + 3, 6, 80, false},
        {base + 4, 6, 80, true}, {base + 4, 6, 82, true}, {base + 4, 6, 83, false},
        {base + 5, 6, 443, true}, {base + 5, 6, 53, false}, {base + 5, 17, 53, true},
        {base + 5, 17, 443, false}, {base + 5, 1, 0, false}, {base + 6, 1, 0, true},
        {base + 6, 17, 53, false}, {base + 7, 6, 0, false}, {base + 7, 6, 65535, true},
        {base + 7, 17, 53, true}, {base + 7, 1, 0, true}, {base + 7, 47, 0, false},
        {base + 16, 6, 443, false}, {0xc0000201, 6, 443, true}, {0xc0000201, 6, 80, true},
        {0xc0000202, 6, 8080, true}, {0xc0000202, 6, 443, false}, {0xc0000203, 6, 80, false}
    };
    for (auto& t : tests) {
        auto p = packet(t.dst, t.proto, t.port);
        assert(list.allows(p.data(), p.size()) == t.want);
    }
    for (int offset : {0, 2, 6, 7, 8, 10, 12, 32, 36, 40}) {
        auto p = packet(base + 5, 6, 443);
        p[offset] ^= 0xff;
        if (offset == 8) p[8] = 0;
        if (offset < 10 || offset == 12) {
            put16(p.data() + 10, 0);
            put16(p.data() + 10, checksum(p.data(), 20));
        }
        assert(!list.allows(p.data(), p.size()));
    }
    auto p = packet(base + 5, 6, 443);
    for (size_t n = 0; n < p.size(); ++n) assert(!list.allows(p.data(), n));
    p = packet(base + 5, 17, 53);
    put16(p.data() + 26, 0);
    assert(list.allows(p.data(), p.size()));
    put16(p.data() + 24, 0);
    assert(!list.allows(p.data(), p.size()));
}

} // namespace

void test_resources() {
    resourceParsing();
    resourceTargets();
    resourcePrefixes();
    gatewayRoutes();
    socksDisplay();
    legacyTcpAck();
    resourceFilter();
}
