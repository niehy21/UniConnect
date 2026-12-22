#include "login.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#else
#include "tls_config.h"
#include <mbedtls/certs.h>
#include <mbedtls/pk.h>
#include <stdlib.h>
#endif
#include <cassert>
#include <cstring>

namespace {
using std::string;

struct FakeStream {
    string data;
    size_t block, pos = 0;
    int eof = 0;

    static int read(void* p, unsigned char* dst, int len) {
        auto& s = *static_cast<FakeStream*>(p);
        size_t available = s.data.size() - s.pos;
        if (!available) return s.eof;
        if (available > s.block) available = s.block;
        if (available > size_t(len)) available = len;
        std::memcpy(dst, s.data.data() + s.pos, available);
        s.pos += available;
        return static_cast<int>(available);
    }
};

string reply(const string& text) {
    return "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(text.size()) + "\r\n\r\n" + text;
}

void httpCases() {
    using ec::login_detail::parse;
    // A gzip member for "<Resource/>". Test without linking zlib's encoder.
    const unsigned char compressed[] = {
        0x1f,0x8b,8,0,0,0,0,0,0,0x0a,0xb3,9,0x4a,0x2d,0xce,0x2f,
        0x2d,0x4a,0x4e,0xd5,0xb7,3,0,0xeb,0x0b,0xcc,0xd1,0x0b,0,0,0
    };
    string raw = reply(string(50000, 'x')) +
        "HTTP/1.1 200 OK\r\nContent-Encoding: GZip\r\nTransfer-Encoding: chunked\r\n\r\n"
        "1F;ext=yes\r\n";
    raw.append(reinterpret_cast<const char*>(compressed), sizeof(compressed));
    raw += "\r\n0\r\nExample: trailer\r\n\r\n";
    string body, error;
    for (unsigned step : {1U, 7U, 8192U}) {
        FakeStream s{raw, step};
        assert(parse(true, &s, FakeStream::read, body, error));
        assert(error.empty() && body == "<Resource/>");
    }
    FakeStream s{"HTTP/1.0 200 OK\r\n\r\nbody", 2};
    assert(parse(false, &s, FakeStream::read, body, error) && body == "body");
    s.pos = 0;
    s.eof = -1;
    assert(!parse(false, &s, FakeStream::read, body, error));
    s.pos = 0;
    s.eof = 0;
    assert(!parse(true, &s, FakeStream::read, body, error));
    for (const char* bad : {
        "HTTP/1.1 302 Found\r\nLocation: https://example.invalid\r\n\r\n",
        "HTTP/1.1 403 secret\r\n\r\nsecret",
        "HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc",
        "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 5\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nfffffffffffffffffff\r\n",
        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nbad",
        "HTTP/1.1 200 OK\r\nMissingColon\r\n\r\n",
    }) {
        FakeStream invalid{bad, 10};
        assert(!parse(false, &invalid, FakeStream::read, body, error));
        assert(body.empty() && !error.empty() && error.find("secret") == string::npos);
    }
    FakeStream oversized{"HTTP/1.0 200 OK\r\n\r\n" + string((1 << 20) + 1, 'a'), 8192};
    assert(!parse(false, &oversized, FakeStream::read, body, error));
}

// Use a test-only key and a memory-backed gateway. No real credentials,
// network I/O or installed VPN configuration are required by these tests.
#ifdef _WIN32
BCRYPT_KEY_HANDLE key;
#else
mbedtls_pk_context key;
#endif
string modulus;
int expected, asked, exchanges;
bool missingSession, rejected, invalidCookie, failedAgent;

bool prompt(int kind, string& code) {
    assert(kind == expected && !asked);
    asked = kind;
    code = "012345";
    return true;
}

void checkForm(const string& form) {
    assert(form.find("svpn_name=user%2B%26+name") != string::npos);
    assert(form.find(expected ? "svpn_req_randcode=a%2Bb" : "svpn_req_randcode=&") != string::npos);
    assert(form.find("testpw") == string::npos);
    const string marker = "svpn_password=";
    size_t pos = form.find(marker);
    assert(pos != string::npos);
    pos += marker.size();
    assert(form.size() - pos == 512);
    unsigned char cipher[256], plain[256];
    auto nibble = [](char ch) {
        assert((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'));
        return ch <= '9' ? ch - '0' : ch - 'a' + 10;
    };
    for (unsigned i = 0; i < sizeof(cipher); ++i) {
        cipher[i] = static_cast<unsigned char>(nibble(form[pos]) * 16 + nibble(form[pos + 1]));
        pos += 2;
    }
#ifdef _WIN32
    ULONG n = 0;
    assert(BCryptDecrypt(key, cipher, sizeof(cipher), nullptr, nullptr, 0,
                         plain, sizeof(plain), &n, BCRYPT_PAD_PKCS1) >= 0);
#else
    auto random = [](void*, unsigned char* data, size_t size) {
        arc4random_buf(data, size);
        return 0;
    };
    size_t n = 0;
    assert(mbedtls_pk_decrypt(&key, cipher, sizeof(cipher), plain, &n,
                              sizeof(plain), random, nullptr) == 0);
#endif
    assert(string(reinterpret_cast<char*>(plain), n) == (expected ? "testpw_a+b" : "testpw"));
}

bool gateway(bool agent, const string& raw, ec::ConsumeHTTP consume, string& body,
             unsigned char* id, string& error) {
    ++exchanges;
    assert(consume);
    assert(raw.find("\r\nHost: example.test:443\r\n") != string::npos);
    const string cookie = "Cookie: TWFID=0123456789abcdef\r\n";
    string response;
    if (agent) {
        assert(id);
        assert(raw.find("GET /por/conf.csp HTTP/1.1") == 0);
        size_t split = raw.find("\r\n\r\nGET /por/rclist.csp HTTP/1.1");
        assert(split != string::npos);
        const string updated = "Cookie: TWFID=abcdef0123456789\r\n";
        assert(raw.find(updated) < split && raw.find(updated, split) != string::npos);
        for (int i = 0; i < 16; ++i) id[i] = static_cast<unsigned char>(i);
        response = failedAgent ? "HTTP/1.1 403 Forbidden\r\n\r\n" : reply("<Config/>") + reply("<Resource/>");
    } else if (raw.find("GET /por/login_auth.csp?apiversion=1 ") == 0) {
        assert(!id && raw.find("Cookie:") == string::npos);
        string start = invalidCookie ? "<TwfID>abc\r\nInjected: 1</TwfID>" :
                                       "<TwfID>0123456789abcdef</TwfID>";
        response = reply(start + string(50000, ' ') +
                         "<RSA_ENCRYPT_KEY>00" + modulus + "</RSA_ENCRYPT_KEY>" +
                         (expected ? "<RSA_ENCRYPT_EXP>65537</RSA_ENCRYPT_EXP>"
                                     "<CSRF_RAND_CODE>a+b</CSRF_RAND_CODE>" : ""));
    } else {
        assert(!id && raw.find(cookie) != string::npos);
        auto boundary = raw.find("\r\n\r\n");
        assert(boundary != string::npos);
        string form = raw.substr(boundary + 4);
        assert(raw.find("Content-Length: " + std::to_string(form.size()) + "\r\n") != string::npos);
        if (raw.find("POST /por/login_psw.csp?") == 0) {
            checkForm(form);
            response = reply(expected == 1 ? "<NextAuth>2</NextAuth>" :
                             expected == 2 ? "<NextService>auth/token</NextService>" :
                             "<Result>1</Result><TwfID>abcdef0123456789</TwfID>");
        } else if (raw.find("POST /por/login_sms.csp?") == 0) {
            assert(expected == 1 && form.empty());
            response = reply("<USER_PHONE>***</USER_PHONE>");
        } else {
            assert(asked && asked == expected);
            if (asked == 1) {
                assert(raw.find("POST /por/login_sms1.csp?") == 0);
                assert(form == "svpn_inputsms=012345");
            } else {
                assert(raw.find("POST /por/login_token.csp ") == 0);
                assert(form == "svpn_inputtoken=012345");
            }
            string verify = rejected ? (asked == 1 ? "<Result>0</Result>Auth sms suc" : "unsuccessful") :
                            asked == 1 ? "Auth sms suc" : "<Message><![CDATA[suc]]></Message>";
            if (!missingSession) verify += "<TwfID>abcdef0123456789</TwfID>";
            response = reply(verify);
        }
    }
    FakeStream stream{response, 13};
    return ec::login_detail::parse(agent, &stream, FakeStream::read, body, error);
}

void challenges() {
#ifdef _WIN32
    BCRYPT_ALG_HANDLE rsa;
    assert(BCryptOpenAlgorithmProvider(&rsa, BCRYPT_RSA_ALGORITHM, nullptr, 0) >= 0);
    assert(BCryptGenerateKeyPair(rsa, &key, 2048, 0) >= 0);
    assert(BCryptFinalizeKeyPair(key, 0) >= 0);
    UCHAR blob[512];
    ULONG count = 0;
    assert(BCryptExportKey(key, nullptr, BCRYPT_RSAPUBLIC_BLOB, blob, sizeof(blob), &count, 0) >= 0);
    assert(count >= 256);
#else
    mbedtls_pk_init(&key);
    assert(mbedtls_pk_parse_key(&key, mbedtls_test_srv_key_rsa_der, mbedtls_test_srv_key_rsa_der_len,
                                 nullptr, 0) == 0);
    unsigned char blob[256];
    constexpr size_t count = sizeof(blob);
    assert(mbedtls_rsa_export_raw(mbedtls_pk_rsa(key), blob, count, nullptr, 0,
                                  nullptr, 0, nullptr, 0, nullptr, 0) == 0);
#endif
    constexpr char digits[] = "0123456789ABCDEF";
    modulus.clear();
    for (size_t i = count - 256; i < count; ++i) {
        modulus += digits[blob[i] >> 4];
        modulus += digits[blob[i] & 15];
    }
    string xml, error, password, authenticatedID;
    unsigned char token[48];
    auto attempt = [&](const string& host) {
        asked = exchanges = 0;
        password = "testpw";
        bool ok = ec::login_detail::run(gateway, host, "user+& name", password, prompt,
                                        authenticatedID, token, xml, error);
        assert(password.empty());
        if (ok || failedAgent) assert(authenticatedID == "abcdef0123456789");
        else assert(authenticatedID.empty());
        if (!ok) {
            for (auto c : token) assert(c == 0);
            assert(!error.empty() && xml.empty());
            assert(error.find("testpw") == string::npos && error.find("012345") == string::npos);
        }
        return ok;
    };
    string host = "example.test:443";
    assert(!attempt(host + "\r\nInjected: 1") && !exchanges);
    invalidCookie = true;
    assert(!attempt(host) && exchanges == 1);
    invalidCookie = false;
    for (expected = 0; expected <= 2; ++expected) {
        missingSession = rejected = false;
        assert(attempt(host));
        assert(asked == expected && exchanges == (expected == 0 ? 3 : expected == 1 ? 5 : 4));
        assert(xml == "<Resource/>" && error.empty());
        assert(!std::memcmp(token, "000102030405060708090a0b0c0d0e0\0abcdef0123456789", 48));
        failedAgent = true;
        assert(!attempt(host));
        failedAgent = false;
        if (expected) {
            missingSession = true;
            assert(!attempt(host));
            missingSession = false;
            rejected = true;
            assert(!attempt(host));
        }
    }
    modulus.clear();
    assert(!attempt(host) && exchanges == 1);
    modulus = "123\r\n";
    assert(!attempt(host) && exchanges == 1);
#ifdef _WIN32
    BCryptDestroyKey(key);
    BCryptCloseAlgorithmProvider(rsa, 0);
#else
    mbedtls_pk_free(&key);
#endif
}
} // namespace

void test_login() {
    httpCases();
    challenges();
}
