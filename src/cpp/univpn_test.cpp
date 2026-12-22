#include "univpn.hpp"
#include <cassert>
#include <cstring>

void test_univpn() {
    using namespace ec::nem;
    Frame frame;
    {
        unsigned char config[200]{10,1,2,3,255,255,255,0};
        config[23]=config[187]=1;
        const unsigned char rule[]={192,0,2,0,255,255,255,0};
        std::memcpy(config+188,rule,sizeof(rule));
        uint32_t ip=0;
        std::vector<ec::Prefix> prefixes;
        std::string error;
        auto read=[&](size_t n) { return ec::cswm::readConfig(config,n,ip,prefixes,error); };
        for(size_t n=0;n<sizeof(config);++n) assert(!read(n) && !ip && prefixes.empty());
        assert(read(sizeof(config)) && ip==0x0a010203 && prefixes.size()==1);
        assert(prefixes[0].ip==0xc0000200 && prefixes[0].bits==24);
        for (auto offset : {23,184,187,191,193,199}) {
            config[offset]^=1;
            if (offset==187) config[offset]=2;
            assert(!read(sizeof(config)) && prefixes.size()==1 && prefixes.front().bits==24);
            if (offset==187) config[offset]=1;
            else config[offset]^=1;
        }
        config[187]=0;
        assert(read(188) && prefixes.empty());
        assert(!ec::cswm::buildLogin(frame,"bad\r\nHost: fake","x","y"));
        assert(!ec::cswm::buildLogin(frame,"test.invalid","x",std::string("a\0b",3)));
    }
    assert(auth(frame,"127.0.0.1","test%+&中文","fixture&+%"));
    assert(frame.complete() && frame.command()==1);
    assert(std::memcmp(frame.payload(),"127.0.0.1",9)==0);
    for (int i=9; i<260; ++i) assert(!frame.payload()[i]);
    size_t length{};
    auto match = [&](unsigned type, const char* expected, size_t n) {
        auto p = frame.field(260,type,length);
        assert(p && length == n && !std::memcmp(p,expected,n));
    };
    match(1,"test%25%2B%26中文",sizeof("test%25%2B%26中文"));
    match(2,"fixture%26%2B%25",sizeof("fixture%26%2B%25"));
    match(3,"8EC5-A8FD-9FF8",14);
    assert(!frame.field(260,4,length));

    assert(auth(frame,std::string(256,'d'),"a",std::string(65246,'b')));
    assert(frame.size()==65535 && frame.bytes[6]==255 && frame.bytes[7]==255);
    assert(!auth(frame,std::string(257,'d'),"a","b"));
    assert(!auth(frame,"test.invalid","a",std::string(65247,'b')));
    assert(!auth(frame,"test.invalid","a",std::string(30000,'+')));
    assert(!auth(frame,"test.invalid","a",std::string("a\0b",3)));
    assert(!auth(frame,"test.invalid","","b"));

    auto p = frame.bytes.data();
    auto header = [&](int command, int size) {
        frame.reset();
        std::memcpy(p,"\xc1\x92\xa4\xd6\x01",5);
        p[5] = command;
        p[6] = size>>8;
        p[7] = size;
        std::memset(p+8,0,size);
    };
    header(0x65,0);
    assert(!frame.advance(9));
    assert(frame.advance(8) && frame.complete() && !frame.ipv4());
    header(0x65,0);
    p[0] ^= 1;
    assert(!frame.advance(8));
    header(0x65,0);
    p[4] = 2;
    assert(!frame.advance(8));

    // Both FirstConnect forms must produce the same 8-byte header and
    // 4-byte status even when each byte arrives separately. Never consume
    // any bytes from an adjacent frame.
    const unsigned char init[] = {0xfe,0xfc,0xef,0xbe,0xc1,0x92,0xa4,0xd6,
                                  1,0,0,4,0,0,0,0};
    for (bool wrapped : {false,true}) {
        for (size_t chunk=1; chunk<=16; ++chunk) {
            frame.reset();
            size_t offset=wrapped?0:4;
            while (!frame.complete()) {
                size_t want=frame.expected-frame.used;
                size_t take=chunk<want?chunk:want;
                assert(take && offset+take<=sizeof(init));
                std::memcpy(p+frame.used,init+offset,take);
                offset+=take;
                assert(frame.advance(take,true));
            }
            assert(offset==sizeof(init) && frame.prefixed==wrapped);
            assert(frame.command()==0 && frame.size()==4);
            assert(std::memcmp(p,init+4,sizeof(init)-4)==0);
        }
    }
    // The optional prefix is valid only once and only before the NEM magic.
    frame.reset();
    std::memcpy(p,init,8);
    assert(!frame.advance(8));
    for (int i=0; i<8; ++i) {
        frame.reset();
        std::memcpy(p,init,8);
        p[i] ^= 1;
        assert(!frame.advance(8,true) && !frame.prefixed);
    }
    frame.reset();
    std::memcpy(p,init,8);
    assert(frame.advance(8,true) && !frame.complete() && frame.used==4);
    std::memcpy(p+4,init+8,4);
    p[4]=2;
    assert(!frame.advance(4,true));
    frame.reset();
    std::memcpy(p,init,4);
    std::memcpy(p+4,init,4);
    assert(!frame.advance(8,true));

    // A token may contain any byte, including NUL. A valid field before
    // a truncated or ambiguous field must not make the frame acceptable.
    header(1,8+4+32+4);
    p[17] = 3;
    p[19] = 32;
    assert(frame.advance(3) && frame.advance(4) && !frame.complete());
    assert(frame.advance(1) && !frame.complete() && frame.size()==48);
    assert(frame.advance(44) && !frame.field(8,3,length));
    assert(frame.advance(4) && frame.complete());
    assert(frame.field(8,3,length)==p+20 && length==32);
    p[55] = 1;
    assert(!frame.field(8,3,length));
    p[55] = 0;
    p[53] = 3;
    assert(!frame.field(8,3,length));
    p[19] = 34;
    assert(!frame.field(8,3,length));

    {
        // A fragmented REQVIP can interleave the VIP, repeated route lists
        // and unrelated data. A route-shaped unknown field grants nothing.
        const unsigned char config[]{
            0,0,0,0,
            0,5,0,10, 192,0,2,0,24, 198,51,100,42,32,
            0,1,0,5, 10,1,2,3,24,
            0,6,0,5, 203,0,113,88,29,
            0,5,0,5, 172,16,0,0,12,
            0,69,0,5, 10,0,0,0,8
        };
        uint32_t vip{};
        std::vector<ec::Prefix> routes;
        std::string error;
        auto read = [&] { return frame.readConfig(vip,routes,error); };
        header(3,sizeof(config));
        assert(frame.advance(8));
        for (size_t i=0; i<sizeof(config); ++i) {
            assert(!read() && !vip && routes.empty());
            p[8+i] = config[i];
            assert(frame.advance(1));
        }
        assert(read() && vip==0x0a010203 && error.empty());
        const std::vector<ec::Prefix> expected{
            {0xc0000200,24}, {0xc633642a,32}, {0xcb007158,29}, {0xac100000,12}
        };
        assert(routes==expected);
        auto bad = [&](size_t i,unsigned char byte) {
            p[8+i] = byte;
            assert(!read() && !error.empty());
            assert(vip==0x0a010203 && routes==expected);
            p[8+i] = config[i];
        };
        bad(0,1);   // unsuccessful REQVIP
        bad(19,4);  // missing VIP
        bad(22,127);
        bad(46,1);  // duplicate VIP
        bad(48,6);  // truncated unrelated TLV
        bad(11,1);  // nonzero host bits
        bad(12,0);  // default route
        bad(35,33); // invalid type 6 prefix after valid type 5 entries
        bad(40,224);
        p[5] = 1;
        assert(!read()); // AUTH is never a source of routes
        p[5] = 3;
        // A valid TLV length that does not contain whole prefix entries.
        header(3,13+8);
        std::memcpy(p+12,config+18,9);
        p[22] = 6;
        p[24] = 4;
        assert(frame.advance(8) && frame.advance(21) && !read() && routes==expected);
        header(3,22);
        std::memcpy(p+12,config+18,9);
        p[22] = 5;
        p[24] = 5;
        assert(frame.advance(8) && frame.advance(22) && !read()); // 0.0.0.0/0
        constexpr unsigned tooMany = 4097*5;
        header(3,17+tooMany);
        std::memcpy(p+12,config+18,9);
        p[22] = 5;
        p[23] = tooMany >> 8;
        p[24] = tooMany & 255;
        for (unsigned i=0; i<tooMany; i+=5) std::memcpy(p+25+i,config+8,5);
        assert(frame.advance(8) && frame.advance(17+tooMany) && !read() && routes==expected);
        // A VIP alone is not a route, including when its fifth byte is /24.
        header(3,13);
        std::memcpy(p+12,config+18,9);
        assert(frame.advance(8) && frame.advance(13) && read());
        assert(vip==0x0a010203 && routes.empty());
    }

    header(0x66,28);
    p[16] = 0x45;
    p[19] = 20;
    for (int i=0; i<36; ++i) {
        assert(!frame.complete());
        assert(frame.advance(1));
    }
    assert(frame.complete() && frame.ipv4());
    p[19] = 21;
    assert(!frame.ipv4());
    p[19] = 20;
    for (unsigned byte : {0x46,0x44,0x65}) {
        p[16] = byte;
        assert(!frame.ipv4());
    }
}
