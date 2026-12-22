#include "login.hpp"
#include "transport.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#else
#include <mbedtls/rsa.h>
#include <stdlib.h>
#endif
#include <zlib.h>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string_view>
#include <vector>

namespace ec {
namespace {
using std::string;
using View = std::string_view;
constexpr char hex[] = "0123456789abcdef";

void wipe(string& value) {
    if (!value.empty()) SecureZeroMemory(value.data(), value.size());
    value.clear();
}

struct Wipe {
    string& value;
    ~Wipe() { wipe(value); }
};

bool fail(string& error, const char* message) {
    error = message;
    return false;
}

View trim(View s) {
    constexpr char spaces[] = " \t\r\n";
    auto first = s.find_first_not_of(spaces);
    if (first == View::npos) return {};
    return s.substr(first, s.find_last_not_of(spaces) + 1 - first);
}

int digit(unsigned char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

bool number(View s, unsigned base, unsigned limit, unsigned& result) {
    if (s.empty()) return false;
    unsigned n = 0;
    for (unsigned char ch : s) {
        unsigned v = digit(ch);
        if (v >= base || v > limit || n > (limit - v) / base) return false;
        n = n * base + v;
    }
    result = n;
    return true;
}

bool gunzip(string& data, size_t limit) {
    z_stream zs{};
    zs.next_in = reinterpret_cast<Bytef*>(data.data());
    zs.avail_in = static_cast<uInt>(data.size());
    if (inflateInit2(&zs, 16 + MAX_WBITS) != Z_OK) return false;
    string plain;
    Wipe clean{plain};
    unsigned char buf[8192];
    int rc;
    do {
        zs.next_out = buf;
        zs.avail_out = sizeof(buf);
        rc = inflate(&zs, Z_NO_FLUSH);
        size_t n = sizeof(buf) - zs.avail_out;
        if (n > limit - plain.size()) {
            rc = Z_DATA_ERROR;
            break;
        }
        plain.append(reinterpret_cast<char*>(buf), n);
    } while (rc == Z_OK);
    bool valid = rc == Z_STREAM_END && !zs.avail_in;
    inflateEnd(&zs);
    if (valid) data.swap(plain);
    return valid;
}

// Keep unread bytes across both agent responses, even if TLS returned part
// or all of the next response in the same read.
struct Reader {
    void* stream;
    decltype(&read_stream) read;
    char buf[8192];
    size_t pos = 0, end = 0;

    ~Reader() { SecureZeroMemory(buf, sizeof(buf)); }

    int fill() {
        if (pos < end) return 1;
        int n = read(stream, reinterpret_cast<unsigned char*>(buf), sizeof(buf));
        if (n <= 0) return n;
        if (size_t(n) > sizeof(buf)) return -1;
        pos = 0;
        end = n;
        return 1;
    }

    bool line(string& text, size_t& budget) {
        text.clear();
        while (fill() > 0) {
            const char* lf = static_cast<const char*>(std::memchr(buf + pos, '\n', end - pos));
            size_t length = lf ? size_t(lf - (buf + pos)) + 1 : end - pos;
            if (length > budget) return false;
            budget -= length;
            text.append(buf + pos, length);
            pos += length;
            if (lf) {
                if (text.size() < 2 || text[text.size() - 2] != '\r') return false;
                text.resize(text.size() - 2);
                return text.find_first_of("\0\r", 0, 2) == string::npos;
            }
        }
        return false;
    }

    bool take(string& data, size_t count) {
        while (count) {
            if (fill() <= 0) return false;
            size_t n = std::min(end - pos, count);
            data.append(buf + pos, n);
            pos += n;
            count -= n;
        }
        return true;
    }

    bool chunks(string& body, unsigned limit) {
        string text;
        size_t budget = 1 << 20; // includes chunk extensions, delimiters and trailers
        for (;;) {
            unsigned n;
            if (!line(text, budget) ||
                !number(trim(View(text).substr(0, text.find(';'))), 16, limit, n)) return false;
            if (!n) {
                do {
                    if (!line(text, budget)) return false;
                } while (!text.empty());
                return true;
            }
            if (n > limit - body.size() || !take(body, n) || !line(text, budget) || !text.empty())
                return false;
        }
    }

    bool response(bool last, unsigned limit, string& body, string& error) {
        size_t budget = 65536;
        string text;
        if (!line(text, budget) || text.size() < 12 ||
            (text.compare(0, 9, "HTTP/1.1 ") && text.compare(0, 9, "HTTP/1.0 ")) ||
            (text.size() > 12 && text[12] != ' ')) return false;
        unsigned status;
        if (!number(View(text).substr(9, 3), 10, 999, status)) return false;
        if (status != 200) {
            error = "VPN 网关返回 HTTP " + std::to_string(status);
            return false;
        }
        bool chunked = false, encoded = false, gzip = false, known = false;
        unsigned length = 0;
        for (;;) {
            if (!line(text, budget)) return false;
            if (text.empty()) break;
            size_t colon = text.find(':');
            if (colon == string::npos || !colon || text.find_first_of(" \t") < colon) return false;
            for (char& ch : text) if (ch >= 'A' && ch <= 'Z') ch += 'a' - 'A';
            auto key = View(text).substr(0, colon);
            auto value = trim(View(text).substr(colon + 1));
            if (key == "content-length") {
                if (known || chunked || !number(value, 10, limit, length)) return false;
                known = true;
            } else if (key == "transfer-encoding") {
                if (known || chunked || value != "chunked") return false;
                chunked = true;
            } else if (key == "content-encoding") {
                if (encoded || (value != "gzip" && value != "identity")) return false;
                gzip = value == "gzip";
                encoded = true;
            }
        }
        wipe(body);
        if (chunked) {
            if (!chunks(body, limit)) return false;
        } else if (known) {
            if (!take(body, length)) return false;
        } else {
            if (!last) return false; // No way to locate the next response.
            int rc;
            while ((rc = fill()) > 0) {
                if (end - pos > limit - body.size() || !take(body, end - pos)) return false;
            }
            if (rc < 0) return false;
        }
        return !gzip || gunzip(body, limit);
    }
};

bool webResponse(void* stream, string& data, string& error) {
    return login_detail::parse(false, stream, read_stream, data, error);
}

bool agentResponse(void* stream, string& data, string& error) {
    return login_detail::parse(true, stream, read_stream, data, error);
}

// Login replies can be XML fragments mixed with status text.
View field(View reply, const char* name, bool* present = nullptr) {
    if (present) *present = false;
    string tag = string("<") + name + ">";
    size_t start = reply.find(tag);
    if (start == View::npos) return {};
    reply.remove_prefix(start + tag.size());
    size_t end = reply.find(string("</") + name + ">");
    if (end == View::npos) return {};
    if (present) *present = true;
    return trim(reply.substr(0, end));
}

bool validCookie(View s) {
    if (s.empty() || s.size() > 256) return false;
    for (unsigned char ch : s) {
        if (ch < 0x21 || ch >= 0x7f || ch == '"' || ch == ',' || ch == ';' || ch == '\\')
            return false;
    }
    return true;
}

void formEncode(string& form, View value) {
    constexpr char upper[] = "0123456789ABCDEF";
    for (unsigned char c : value) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-' || c == '~')
            form += c;
        else if (c == ' ') form += '+';
        else {
            form += '%';
            form += upper[c >> 4];
            form += upper[c & 15];
        }
    }
}

// The gateway requires RSA PKCS#1 v1.5 and lower-case hexadecimal ciphertext.
bool encryptPassword(View reply, const string& password, string& form) {
    View modulus = field(reply, "RSA_ENCRYPT_KEY");
    while (!modulus.empty() && modulus.front() == '0') modulus.remove_prefix(1);
    if (modulus.size() < 128 || modulus.size() > 4096 || modulus.size() % 2) return false;
    unsigned bytes = static_cast<unsigned>(modulus.size() / 2);
    bool present;
    auto exp = field(reply, "RSA_ENCRYPT_EXP", &present);
    unsigned exponent = 65537;
    if (present && (!number(exp, 10, 0x7fffffff, exponent) || exponent < 3 || !(exponent & 1)))
        return false;
    unsigned expBytes = 1;
    for (unsigned high = exponent >> 8; high; high >>= 8) ++expBytes;
#ifdef _WIN32
    BCRYPT_RSAKEY_BLOB header{BCRYPT_RSAPUBLIC_MAGIC, bytes * 8, expBytes, bytes, 0, 0};
    std::vector<UCHAR> blob(sizeof(header) + expBytes + bytes);
    std::memcpy(blob.data(), &header, sizeof(header));
    UCHAR* out = blob.data() + sizeof(header);
#else
    std::vector<unsigned char> blob(expBytes + bytes);
    auto* out = blob.data();
#endif
    for (unsigned i = expBytes; i; --i) {
        out[i - 1] = static_cast<unsigned char>(exponent);
        exponent >>= 8;
    }
    for (unsigned i = 0; i < bytes; ++i) {
        int hi = digit(modulus[i * 2]), lo = digit(modulus[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[expBytes + i] = static_cast<unsigned char>(hi * 16 + lo);
    }
    auto csrf = field(reply, "CSRF_RAND_CODE", &present);
    if (password.size() + (present ? csrf.size() + 1 : 0) > bytes - 11) return false;
    string clear;
    Wipe clean{clear};
    clear.reserve(bytes);
    clear = password;
    if (present) {
        clear += '_';
        clear += csrf;
    }
    std::vector<unsigned char> cipher(bytes);
#ifdef _WIN32
    BCRYPT_ALG_HANDLE rsa = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    if (BCryptOpenAlgorithmProvider(&rsa, BCRYPT_RSA_ALGORITHM, nullptr, 0) < 0) return false;
    ULONG n = 0;
    bool ok = BCryptImportKeyPair(rsa, nullptr, BCRYPT_RSAPUBLIC_BLOB, &key, blob.data(),
                                  static_cast<ULONG>(blob.size()), 0) >= 0 &&
              BCryptEncrypt(key, reinterpret_cast<PUCHAR>(clear.data()), static_cast<ULONG>(clear.size()),
                            nullptr, nullptr, 0, cipher.data(), bytes, &n, BCRYPT_PAD_PKCS1) >= 0;
    if (key) BCryptDestroyKey(key);
    BCryptCloseAlgorithmProvider(rsa, 0);
    if (!ok || n != bytes) return false;
#else
    // Import the big-endian modulus and exponent into the TLS library already
    // linked by the client. Use the OS random source for the padding.
    auto random = [](void*, unsigned char* data, size_t size) {
        arc4random_buf(data, size);
        return 0;
    };
    mbedtls_rsa_context rsa;
    mbedtls_rsa_init(&rsa, MBEDTLS_RSA_PKCS_V15, 0);
    bool ok = mbedtls_rsa_import_raw(&rsa, out + expBytes, bytes, nullptr, 0, nullptr, 0,
                                     nullptr, 0, out, expBytes) == 0 &&
              mbedtls_rsa_complete(&rsa) == 0 && mbedtls_rsa_check_pubkey(&rsa) == 0 &&
              mbedtls_rsa_get_len(&rsa) == bytes &&
              mbedtls_rsa_pkcs1_encrypt(&rsa, random, nullptr, MBEDTLS_RSA_PUBLIC, clear.size(),
                  reinterpret_cast<const unsigned char*>(clear.data()), cipher.data()) == 0;
    mbedtls_rsa_free(&rsa);
    if (!ok) return false;
#endif
    form += "&svpn_rand_code=&svpn_req_randcode=";
    formEncode(form, csrf);
    form += "&svpn_password=";
    for (auto c : cipher) {
        form += hex[c >> 4];
        form += hex[c & 15];
    }
    return true;
}

void appendRequest(string& raw, const string& host, const char* path, const string& cookie,
                   const string* post, bool last) {
    raw += post ? "POST " : "GET ";
    raw += path;
    raw += " HTTP/1.1\r\nHost: ";
    raw += host;
    raw += "\r\nUser-Agent: UniConnect/1.2\r\n";
    if (!cookie.empty()) {
        raw += "Cookie: TWFID=";
        raw += cookie;
        raw += "\r\n";
    }
    if (post) {
        raw += "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: ";
        raw += std::to_string(post->size());
        raw += "\r\n";
    }
    if (last) raw += "Connection: close\r\n";
    raw += "\r\n";
    if (post) raw += *post;
}

bool verificationSuccess(View reply, int kind) {
    bool found;
    View result = field(reply, "Result", &found);
    if (found && result != "1") return false;
    if (kind == 1) return reply.find("Auth sms suc") != View::npos;
    // Accept the gateway's "suc" marker without matching "unsuccessful".
    for (size_t pos = reply.find("suc"); pos != View::npos; pos = reply.find("suc", pos + 3)) {
        if (!pos) return true;
        char before = reply[pos - 1];
        if (!(before >= 'a' && before <= 'z') && !(before >= 'A' && before <= 'Z')) return true;
    }
    return false;
}
} // namespace

bool login_detail::parse(bool agent, void* stream, decltype(&read_stream) read,
                         string& body, string& error) {
    Reader r{stream, read, {}};
    constexpr unsigned maxLogin = 1 << 20, maxAgent = 8 << 20;
    error.clear();
    if ((!agent || r.response(false, maxAgent, body, error)) &&
        r.response(true, agent ? maxAgent : maxLogin, body, error)) return true;
    wipe(body);
    if (error.empty())
        error = agent ? "VPN 资源响应无效、过大或不完整" : "VPN 登录响应无效、过大或不完整";
    return false;
}

bool login_detail::run(decltype(&request) send, const string& host, const string& username,
                       string& password, PromptCode prompt, string& authenticatedID, unsigned char token[48],
                       string& xml, string& error) {
    Wipe clearPassword{password};
    wipe(authenticatedID);
    SecureZeroMemory(token, 48);
    xml.clear();
    error.clear();
    if (host.empty() || host.size() > 1024 ||
        host.find_first_of("/\\?#@") != string::npos)
        return fail(error, "VPN 服务器地址无效");
    for (unsigned char ch : host)
        if (ch <= 0x20 || ch == 0x7f) return fail(error, "VPN 服务器地址无效");

    string reply, cookie, form;
    Wipe clearReply{reply}, clearCookie{cookie}, clearForm{form};
    auto web = [&](const char* path, const string* post) {
        string raw;
        Wipe clean{raw};
        raw.reserve(512 + host.size() + cookie.size() + (post ? post->size() : 0));
        appendRequest(raw, host, path, cookie, post, true);
        wipe(reply);
        wipe(form);
        return send(false, raw, webResponse, reply, nullptr, error);
    };
    if (!web("/por/login_auth.csp?apiversion=1", nullptr)) return false;
    cookie = field(reply, "TwfID");
    if (!validCookie(cookie)) return fail(error, "VPN 网关未返回有效的登录会话");
    form = "mitm=&svpn_name=";
    formEncode(form, username);
    if (!encryptPassword(reply, password, form))
        return fail(error, "登录密钥无效或密码加密失败");
    wipe(password);
    if (!web("/por/login_psw.csp?anti_replay=1&encrypt=1&type=cs", &form)) return false;
    bool hasNext;
    auto next = field(reply, "NextAuth", &hasNext);
    auto service = field(reply, "NextService");
    int kind = 0;
    if (service == "auth/sms" || next == "2") {
        if (!web("/por/login_sms.csp?apiversion=1", &form)) return false;
        if (reply.find("验证码已发送到您的手机") == string::npos &&
            reply.find("<USER_PHONE>") == string::npos)
            return fail(error, "VPN 网关未确认发送短信验证码");
        kind = 1;
    } else if (service == "auth/token" || field(reply, "NextServiceSubType") == "totp") {
        kind = 2;
    } else if (hasNext && next != "-1") {
        return fail(error, "VPN 网关要求其他验证方式");
    }

    if (kind) {
        string code;
        Wipe clean{code};
        if (!prompt || !prompt(kind, code) || code.empty()) return fail(error, "已取消验证");
        form.reserve(32 + code.size() * 3);
        form = kind == 1 ? "svpn_inputsms=" : "svpn_inputtoken=";
        formEncode(form, code);
        wipe(code);
        if (!web(kind == 1 ? "/por/login_sms1.csp?apiversion=1" : "/por/login_token.csp", &form))
            return false;
        if (!verificationSuccess(reply, kind)) return fail(error, "验证失败，请检查验证码");
    } else if (field(reply, "Result") != "1") {
        return fail(error, "VPN 登录失败，请检查账号和密码");
    }
    auto updated = field(reply, "TwfID");
    if (kind || !updated.empty()) cookie = updated;
    if (cookie.size() != 16 || !validCookie(cookie))
        return fail(error, "VPN 网关未返回有效的会话标识");

    // Track the final ID only. A temporary ID during MFA is not a completed
    // login. From here on, even a failed resource request needs cleanup.
    authenticatedID = cookie;
    string raw;
    Wipe clean{raw};
    raw.reserve(512 + 2 * host.size());
    appendRequest(raw, host, "/por/conf.csp", cookie, nullptr, false);
    appendRequest(raw, host, "/por/rclist.csp", cookie, nullptr, true);
    unsigned char session[16]{};
    bool ok = send(true, raw, agentResponse, xml, session, error);
    if (ok) {
        // Agent prefix is exactly 31 hex digits plus a NUL, followed by TWFID.
        for (unsigned i = 0; i < 16; ++i) {
            token[2 * i] = hex[session[i] >> 4];
            token[2 * i + 1] = hex[session[i] & 15];
        }
        token[31] = 0;
        std::memcpy(token + 32, cookie.data(), 16);
    }
    SecureZeroMemory(session, sizeof(session));
    return ok;
}

bool login(const string& hostPort, const string& username, string& password, PromptCode prompt,
           string& authenticatedID, unsigned char token[48], string& xml, string& error) {
    return login_detail::run(request, hostPort, username, password, prompt, authenticatedID, token, xml, error);
}

bool logout(const Gateway& gateway, const string& hostPort, string& authenticatedID) {
    Wipe clearID{authenticatedID};
    if (authenticatedID.size() != 16 || !validCookie(authenticatedID) ||
        gateway.peer.ss_family == AF_UNSPEC || gateway.webPin == decltype(gateway.webPin){})
        return false;

    // The session's cancellation event is already set. Use a fresh event
    // and a single two-second budget for dial, TLS, send and response. Only
    // the original peer and web certificate are eligible. No DNS, redirects,
    // interactive trust prompts or automatic retries during shutdown.
    const auto end = GetTickCount64() + 2000;
    Gateway peer;
    peer.host = gateway.host;
    peer.peer = gateway.peer;
    peer.webPin = gateway.webPin;
    peer.stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!peer.stop) return false;

    // Keep the session ID in the same cookie used by the control plane.
    // Never place it in a request URL or an access log.
    string raw, reply, error;
    Wipe clearRaw{raw}, clearReply{reply};
    raw.reserve(512 + hostPort.size());
    appendRequest(raw, hostPort, "/por/logout.csp", authenticatedID, nullptr, true);
    Stream web;
    web.httpDeadline = end;
    bool confirmed = web.open(peer, Profile::Web, error, end) &&
        web.write(reinterpret_cast<const unsigned char*>(raw.data()), int(raw.size()), end) &&
        webResponse(&web, reply, error) && field(reply, "ErrorCode") == "1";
    CloseHandle(peer.stop);
    return confirmed;
}
} // namespace ec
