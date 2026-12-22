#include "resources.hpp"
#include "path_mtu.hpp"
#ifdef _WIN32
#include <shlwapi.h>
#include <xmllite.h>
#else
#include <libxml/xmlreader.h>
#include <memory>
#include <netdb.h>
#ifdef __APPLE__
#include <dns_sd.h>
#include <poll.h>
#include <cerrno>
#endif
#endif
#include <algorithm>
#include <cstring>
#include <cwchar>
#include <string_view>
#include <utility>

#ifdef __MINGW32__
// These Windows 8 APIs are in libws2_32 but absent in some MinGW headers.
extern "C" WINSOCK_API_LINKAGE int WSAAPI GetAddrInfoExCancel(LPHANDLE);
extern "C" WINSOCK_API_LINKAGE int WSAAPI GetAddrInfoExOverlappedResult(LPOVERLAPPED);
#endif

namespace ec {
namespace {

constexpr size_t maxRules = 65536;
constexpr size_t maxRoutes = 4096;
constexpr uint64_t maxAddresses = 1u << 26;

struct Span { uint64_t start, end; }; // half-open, including 2^32 as an end

void mergeSpans(std::vector<Span>& spans) {
    std::sort(spans.begin(), spans.end(), [](Span a, Span b) { return a.start < b.start; });
    size_t n = 0;
    for (auto span : spans) {
        if (!n || spans[n-1].end < span.start) spans[n++] = span;
        else spans[n-1].end = std::max(spans[n-1].end, span.end);
    }
    spans.resize(n);
}

bool stopped(HANDLE stop) {
    return stop && WaitForSingleObject(stop, 0) != WAIT_TIMEOUT;
}

std::string trim(std::string_view s) {
    size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
    return a == s.npos ? "" : std::string(s.substr(a, b - a + 1));
}

std::string normalize(std::string_view text) {
    auto s = trim(text);
    if (!s.empty() && s.back() == '.') s.pop_back();
    for (auto& c : s) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return s;
}

bool validName(const std::string& s) {
    return !s.empty() && s.size() <= 253 && s.front() != '.' && s.back() != '.' &&
        s.find("..") == s.npos && s.find_first_of("*:@ []\\/?#\r\n\t") == s.npos &&
        s.find('\0') == s.npos;
}

bool number(std::string_view text, uint16_t& value) {
    uint32_t n = 0;
    auto s = trim(text);
    if (s.empty()) return false;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        n = n * 10 + (c - '0');
        if (n > 65535) return false;
    }
    value = static_cast<uint16_t>(n);
    return true;
}

#ifdef _WIN32
std::string utf8(const wchar_t* value, int len) {
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value, len, nullptr, 0, nullptr, nullptr);
    std::string out(n, 0);
    if (n) WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value, len, out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring wide(const std::string& value, UINT page = CP_UTF8) {
    int len = static_cast<int>(value.size());
    int n = MultiByteToWideChar(page, MB_ERR_INVALID_CHARS, value.data(), len, nullptr, 0);
    std::wstring out(n, 0);
    if (n) MultiByteToWideChar(page, MB_ERR_INVALID_CHARS, value.data(), len, out.data(), n);
    return out;
}

#endif

uint16_t be16(const uint8_t* p) {
    return static_cast<uint16_t>((p[0] << 8) | p[1]);
}

uint32_t be32(const uint8_t* p) {
    return (uint32_t(be16(p)) << 16) | be16(p + 2);
}

bool checksum(const uint8_t* data, size_t len, uint32_t sum = 0) {
    while (len >= 2) {
        sum += be16(data);
        data += 2;
        len -= 2;
    }
    if (len) sum += *data << 8;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return sum == 0xffff;
}

} // namespace

bool Resources::IP::parse(const std::string& text) {
    *this = {};
    if (text.empty() || text.size() > INET6_ADDRSTRLEN || text.find('\0') != text.npos) return false;
    std::string s = text;
    if (s.front() == '[' && s.back() == ']') s = s.substr(1, s.size() - 2);
    if (inet_pton(AF_INET, s.c_str(), bytes.data()) == 1) {
        family = AF_INET;
        return true;
    }
    in6_addr raw{};
    if (inet_pton(AF_INET6, s.c_str(), &raw) != 1) return false;
    if (IN6_IS_ADDR_V4MAPPED(&raw)) {
        family = AF_INET;
        std::memcpy(bytes.data(), raw.s6_addr + 12, 4);
    } else {
        family = AF_INET6;
        std::memcpy(bytes.data(), raw.s6_addr, 16);
    }
    return true;
}

uint32_t Resources::IP::v4() const {
    return be32(bytes.data());
}

bool Resources::IP::usable() const {
    return family != AF_UNSPEC && bytes != std::array<uint8_t, 16>{};
}

sockaddr_storage Resources::IP::socketAddress(uint16_t port) const {
    sockaddr_storage out{};
    if (family == AF_INET) {
        auto* v4 = reinterpret_cast<sockaddr_in*>(&out);
#ifdef __APPLE__
        v4->sin_len = sizeof(*v4);
#endif
        v4->sin_family = AF_INET;
        v4->sin_port = htons(port);
        std::memcpy(&v4->sin_addr, bytes.data(), 4);
    } else {
        auto* v6 = reinterpret_cast<sockaddr_in6*>(&out);
#ifdef __APPLE__
        v6->sin6_len = sizeof(*v6);
#endif
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons(port);
        std::memcpy(&v6->sin6_addr, bytes.data(), 16);
    }
    return out;
}

bool Resources::Rule::parse(std::string host, const std::string& ports) {
    auto span = ports.find('~');
    if (!number(ports.substr(0, span), low)) return false;
    high = low;
    if (span != ports.npos && !number(ports.substr(span + 1), high)) return false;
    if (!high || low > high) return false;
    host = trim(host);
    span = host.find('~');
    if (span != host.npos) {
        return first.parse(trim(host.substr(0, span))) && last.parse(trim(host.substr(span + 1))) &&
               first.family == last.family && first.bytes <= last.bytes;
    }
    auto slash = host.find('/');
    uint16_t bits = 0;
    if (slash != host.npos && number(host.substr(slash + 1), bits) &&
        first.parse(host.substr(0, slash))) {
        unsigned bytes = first.family == AF_INET ? 4 : 16;
        if (bytes == 4 && host.find(':') < slash) {
            if (bits < 96) return false;
            bits -= 96;
        }
        if (bits > bytes * 8) return false;
        last = first;
        for (unsigned i = bits; i < bytes * 8; ++i) {
            uint8_t mask = 0x80u >> (i % 8);
            first.bytes[i / 8] &= ~mask;
            last.bytes[i / 8] |= mask;
        }
        return true;
    }
    auto scheme = host.find("://");
    if (scheme != host.npos) host.erase(0, scheme + 3);
    host = host.substr(0, host.find_first_of("/?#"));
    auto colon = host.rfind(':');
    if (colon != host.npos && (host.find(':') == colon || host.find("]:") == colon - 1)) {
        uint16_t port;
        if (!number(host.substr(colon + 1), port) || !port || port < low || port > high) return false;
        low = high = port;
        host.resize(colon);
    }
    if (first.parse(host)) {
        last = first;
        return true;
    }
    domain = normalize(host);
    return validName(domain.compare(0, 2, "*.") == 0 ? domain.substr(2) : domain);
}

bool Resources::Rule::matches(const std::string& name, const IP& ip, uint16_t port) const {
    if ((proto && proto != IPPROTO_TCP) || port < low || port > high) return false;
    if (domain.empty()) return first.family == ip.family && first.bytes <= ip.bytes && ip.bytes <= last.bytes;
    if (domain[0] != '*') return domain == name;
    size_t n = domain.size() - 1;
    return name.size() > n && name.compare(name.size() - n, n, domain, 1, n) == 0;
}

namespace {

#ifdef _WIN32
// XmlLite supports UTF-8/UTF-16. Normalize legacy gateway declarations using
// the installed Windows code pages before handing the document to the parser.
IStream* xmlStream(const std::string& xml) {
    auto stream = [](const std::string& data) {
        return SHCreateMemStream(reinterpret_cast<const BYTE*>(data.data()), static_cast<UINT>(data.size()));
    };
    if (xml.compare(0, 5, "<?xml") != 0) return stream(xml);
    auto end = xml.find("?>");
    if (end == xml.npos || end > 1024) return nullptr;
    auto enc = xml.find("encoding");
    if (enc >= end) return stream(xml);
    auto first = xml.find_first_of("\"'", enc);
    if (first >= end) return nullptr;
    auto last = xml.find(xml[first], first + 1);
    if (last >= end) return nullptr;
    auto label = normalize(xml.substr(first + 1, last - first - 1));
    UINT page;
    if (label == "utf-8" || label == "us-ascii") return stream(xml);
    if (label == "gb2312" || label == "gb_2312-80" || label == "gbk" ||
        label == "x-gbk" || label == "cp936" || label == "windows-936") page = 936;
    else if (label == "gb18030") page = 54936;
    else if (label == "big5" || label == "big5-hkscs" || label == "cp950") page = 950;
    else if (label == "iso-8859-1" || label == "windows-1252") page = 1252;
    else if (label == "shift_jis" || label == "shift-jis" || label == "sjis") page = 932;
    else if (label == "euc-kr") page = 949;
    else if (label == "ascii" || label == "utf8") page = CP_UTF8;
    else return nullptr;
    auto text = wide(xml, page);
    if (text.empty()) return nullptr;
    auto data = utf8(text.data(), static_cast<int>(text.size()));
    if (data.size() <= last) return nullptr;
    data.replace(first + 1, last - first - 1, "UTF-8");
    return stream(data);
}

std::string attr(IXmlReader* xml, const char* name) {
    if (xml->MoveToAttributeByName(wide(name).c_str(), nullptr) != S_OK) return {};
    const wchar_t* value = nullptr;
    UINT size = 0;
    HRESULT status = xml->GetValue(&value, &size);
    std::string result = status == S_OK && size ? utf8(value, static_cast<int>(size)) : "";
    xml->MoveToElement();
    return result;
}

#else
std::string attr(xmlTextReader* xml, const char* name) {
    xmlChar* value = xmlTextReaderGetAttribute(xml, reinterpret_cast<const xmlChar*>(name));
    if (!value) return {};
    std::string result(reinterpret_cast<const char*>(value));
    xmlFree(value);
    return result;
}
#endif

std::string nextToken(std::string_view& input) {
    auto split = input.find(';');
    auto token = input.substr(0, split);
    input.remove_prefix(split == input.npos ? input.size() : split + 1);
    return std::string(token);
}

} // namespace

bool Resources::parse(const std::string& xml, std::string& error) {
    *this = {};
    error.clear();
    if (xml.empty() || xml.size() > (8u << 20) || !read(xml)) {
        *this = {};
        error = "网关资源列表格式错误或超出限制";
    } else if (rules.empty()) {
        *this = {};
        error = "网关没有返回可用的 VPN 资源";
    }
    return error.empty();
}

bool Resources::fromGateway(const std::vector<Prefix>& networks, std::string& error) {
    error.clear();
    auto fail = [&](const char* message) {
        *this = {};
        error = message;
        return false;
    };
    if (networks.empty()) return fail("UniVPN 网关未下发 IPv4 路由");
    if (networks.size() > maxRules) return fail("UniVPN 网关下发的路由条目过多");
    std::vector<Span> grant;
    grant.reserve(networks.size());
    for (auto p : networks) {
        if (p.bits < 1 || p.bits > 32) return fail("UniVPN 网关下发的路由前缀长度无效");
        uint64_t width = 1ull << (32 - p.bits);
        if (p.ip & (width - 1)) return fail("UniVPN 网关下发的路由网络地址无效");
        grant.push_back({p.ip, p.ip + width});
    }
    // Count duplicate and nested networks only once before applying exclusions.
    mergeSpans(grant);
    *this = {};
    auto setIP = [](IP& ip, uint32_t host) {
        ip.family = AF_INET;
        uint32_t address = htonl(host);
        std::memcpy(ip.bytes.data(), &address, sizeof(address));
    };
    uint64_t total = 0;
    rules.reserve(grant.size());
    for (auto span : grant) {
        total += span.end - span.start;
        if (total > maxAddresses) return fail("UniVPN 网关下发的地址范围过大");
        Rule rule{};
        rule.low = 1;
        rule.high = 65535;
        setIP(rule.first, uint32_t(span.start));
        setIP(rule.last, uint32_t(span.end - 1));
        rules.push_back(std::move(rule));
    }
    plannedRoutes = true;
    return true;
}

bool Resources::read(const std::string& xml) {
    bool inRcs = false;
    size_t dnsCount = 0;
#ifdef _WIN32
    struct Reader {
        IXmlReader* ptr = nullptr;
        ~Reader() { if (ptr) ptr->Release(); }
    } reader;
    if (FAILED(CreateXmlReader(__uuidof(IXmlReader), reinterpret_cast<void**>(&reader.ptr), nullptr))) return false;
    auto* r = reader.ptr;
    if (FAILED(r->SetProperty(XmlReaderProperty_DtdProcessing, DtdProcessing_Prohibit)) ||
        FAILED(r->SetProperty(XmlReaderProperty_MaxElementDepth, 64))) return false;
    IStream* stream = xmlStream(xml);
    if (!stream) return false;
    auto status = r->SetInput(stream);
    stream->Release();
    if (FAILED(status)) return false;
    XmlNodeType kind;
    while ((status = r->Read(&kind)) == S_OK) {
        if (kind != XmlNodeType_Element) continue;
        const wchar_t* name = nullptr;
        UINT depth = 0, length = 0;
        if (r->GetLocalName(&name, &length) != S_OK || r->GetDepth(&depth) != S_OK) return false;
        auto tag = utf8(name, static_cast<int>(length));
#else
    // The system XML reader handles declared encodings, including GBK. Do
    // not load DTDs, substitute entities or fetch resources from the network.
    constexpr int options = XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING;
    std::unique_ptr<xmlTextReader, decltype(&xmlFreeTextReader)> reader(
        xmlReaderForMemory(xml.data(), int(xml.size()), nullptr, nullptr, options), xmlFreeTextReader);
    auto* r = reader.get();
    if (!r) return false;
    int status;
    while ((status = xmlTextReaderRead(r)) == 1) {
        const int kind = xmlTextReaderNodeType(r);
        if (kind == XML_READER_TYPE_DOCUMENT_TYPE || kind == XML_READER_TYPE_ENTITY_REFERENCE) return false;
        if (kind != XML_READER_TYPE_ELEMENT) continue;
        const auto* name = xmlTextReaderConstLocalName(r);
        int depth = xmlTextReaderDepth(r);
        if (!name || depth < 0 || depth >= 64) return false;
        std::string_view tag(reinterpret_cast<const char*>(name));
#endif
        if (depth == 0) {
            if (tag != "Resource") return false;
        } else if (depth == 1) {
            inRcs = tag == "Rcs";
            if (tag != "Dns") continue;
            auto records = attr(r, "data");
            std::string_view data(records);
            while (!data.empty()) {
                auto entry = nextToken(data);
                auto first = entry.find(':');
                if (first == entry.npos) continue;
                auto last = entry.find(':', first + 1);
                if (last == entry.npos) continue;
                auto name = normalize(entry.substr(first + 1, last - first - 1));
                IP ip;
                if (!validName(name) || !ip.parse(trim(entry.substr(last + 1))) || !ip.usable()) continue;
                if (++dnsCount > maxRules) return false;
                dns[name].push_back(ip);
            }
        } else if (depth == 2 && inRcs && tag == "Rc") {
            auto type = attr(r, "type"), protocol = attr(r, "proto");
            if (!type.empty() && type != "1" && type != "2") continue;
            int proto;
            if (protocol.empty() || protocol == "0") proto = IPPROTO_TCP;
            else if (protocol == "-1") proto = 0;
            else if (protocol == "1") proto = IPPROTO_UDP;
            else if (protocol == "2") proto = IPPROTO_ICMP;
            else continue;
            auto hosts = attr(r, "host"), ports = attr(r, "port");
            if (proto != IPPROTO_ICMP && std::count(hosts.begin(), hosts.end(), ';') !=
                                          std::count(ports.begin(), ports.end(), ';')) continue;
            std::string_view names(hosts), numbers(ports);
            while (!names.empty()) {
                Rule rule{};
                rule.proto = proto;
                if (!rule.parse(nextToken(names), proto == IPPROTO_ICMP ? "1~65535" : nextToken(numbers))) continue;
                if (rules.size() >= maxRules) return false;
                rules.push_back(std::move(rule));
            }
        }
    }
#ifdef _WIN32
    return status == S_FALSE;
#else
    return status == 0;
#endif
}

#ifdef _WIN32
// Every slot owns its event, OVERLAPPED, name and result until completion,
// including cancellation. Do not detach resolver threads on disconnect.
void Resources::resolve(Records& queries, int family, HANDLE stop, ULONGLONG deadline) {
    struct Slot {
        OVERLAPPED io{};
        HANDLE cancel = nullptr;
        std::wstring name;
        ADDRINFOEXW* result = nullptr;
        Addresses* into = nullptr;
        bool pending = false;

        void collect(int status) {
            if (!status) {
                for (auto* it = result; it; it = it->ai_next) {
                    if (!it->ai_addr) continue;
                    IP ip;
                    ip.family = it->ai_family;
                    if (ip.family == AF_INET && it->ai_addrlen >= sizeof(sockaddr_in)) {
                        auto& v4 = reinterpret_cast<const sockaddr_in*>(it->ai_addr)->sin_addr;
                        std::memcpy(ip.bytes.data(), &v4, 4);
                    } else if (ip.family == AF_INET6 && it->ai_addrlen >= sizeof(sockaddr_in6)) {
                        auto& v6 = reinterpret_cast<const sockaddr_in6*>(it->ai_addr)->sin6_addr;
                        if (IN6_IS_ADDR_V4MAPPED(&v6)) {
                            ip.family = AF_INET;
                            std::memcpy(ip.bytes.data(), v6.s6_addr + 12, 4);
                        } else {
                            std::memcpy(ip.bytes.data(), v6.s6_addr, 16);
                        }
                    } else continue;
                    if (ip.usable()) into->push_back(ip);
                }
            }
            if (result) FreeAddrInfoExW(result);
            result = nullptr;
            pending = false;
        }

        ~Slot() {
            if (pending) {
                WaitForSingleObject(io.hEvent, INFINITE);
                collect(WSA_OPERATION_ABORTED);
            }
            if (io.hEvent) CloseHandle(io.hEvent);
        }
    };
    ADDRINFOEXW hints{};
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    Slot slots[8];
    auto next = queries.begin();
    while (!stopped(stop) && GetTickCount64() < deadline) {
        HANDLE events[9]{};
        Slot* awaiting[9]{};
        DWORD count = 0;
        for (auto& slot : slots) {
            while (!slot.pending && next != queries.end() && !stopped(stop) && GetTickCount64() < deadline) {
                slot.name = wide(next->first);
                slot.into = &next->second;
                ++next;
                if (slot.name.empty()) continue;
                HANDLE event = slot.io.hEvent;
                if (!event) event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
                if (!event) break;
                ResetEvent(event);
                slot.io = {};
                slot.io.hEvent = event;
                slot.cancel = nullptr;
                int result = GetAddrInfoExW(slot.name.c_str(), nullptr, NS_DNS, nullptr, &hints, &slot.result,
                                            nullptr, &slot.io, nullptr, &slot.cancel);
                if (result == WSA_IO_PENDING) slot.pending = true;
                else slot.collect(result);
            }
            if (slot.pending) {
                awaiting[count] = &slot;
                events[count++] = slot.io.hEvent;
            }
        }
        ULONGLONG now = GetTickCount64();
        if (!count || now >= deadline) break;
        if (stop) events[count++] = stop;
        DWORD wait = WaitForMultipleObjects(count, events, FALSE, static_cast<DWORD>(deadline - now));
        if (wait >= count || !awaiting[wait]) break;
        Slot& slot = *awaiting[wait];
        slot.collect(GetAddrInfoExOverlappedResult(&slot.io));
    }
    for (auto& slot : slots) if (slot.pending) GetAddrInfoExCancel(&slot.cancel);
}

#else
void Resources::resolve(Records& queries, int family, HANDLE stop, ULONGLONG deadline) {
    struct Answer {
        Addresses* into{};
        void add(const sockaddr* address) const {
            IP ip;
            ip.family = address->sa_family;
            if (ip.family == AF_INET) {
                auto& v4 = reinterpret_cast<const sockaddr_in*>(address)->sin_addr;
                std::memcpy(ip.bytes.data(), &v4, 4);
            } else if (ip.family == AF_INET6) {
                auto& v6 = reinterpret_cast<const sockaddr_in6*>(address)->sin6_addr;
                if (IN6_IS_ADDR_V4MAPPED(&v6)) {
                    ip.family = AF_INET;
                    std::memcpy(ip.bytes.data(), v6.s6_addr + 12, 4);
                } else {
                    std::memcpy(ip.bytes.data(), v6.s6_addr, 16);
                }
            } else return;
            if (ip.usable()) into->push_back(ip);
        }
    };

#ifdef __APPLE__
    // Separate A and AAAA requests so a fast IPv6 answer cannot hide a VPN
    // match on IPv4. Poll only our own refs and cancel them before returning.
    struct Slot : Answer {
        DNSServiceRef ref{};
        bool done{};
        void close() {
            if (ref) DNSServiceRefDeallocate(ref);
            ref = nullptr;
        }
        ~Slot() { close(); }
        static void reply(DNSServiceRef, DNSServiceFlags flags, uint32_t, DNSServiceErrorType error,
                          const char*, const sockaddr* address, uint32_t, void* context) {
            auto& slot = *static_cast<Slot*>(context);
            slot.done = error != kDNSServiceErr_NoError || !(flags & kDNSServiceFlagsMoreComing);
            if (!error && address && (flags & kDNSServiceFlagsAdd)) slot.add(address);
        }
    };
    Slot slots[8];
    auto next = queries.begin();
    bool ipv6 = family == AF_INET6;
    while (!stopped(stop) && GetTickCount64() < deadline) {
        pollfd fds[9];
        Slot* pending[8];
        unsigned count = 0;
        for (auto& slot : slots) {
            while (!slot.ref && next != queries.end() && !stopped(stop) && GetTickCount64() < deadline) {
                const auto& name = next->first;
                slot.into = &next->second;
                slot.done = false;
                auto protocol = ipv6 ? kDNSServiceProtocol_IPv6 : kDNSServiceProtocol_IPv4;
                if (family == AF_UNSPEC && !ipv6) ipv6 = true;
                else { ++next; ipv6 = family == AF_INET6; }
                DNSServiceRef ref{};
                if (DNSServiceGetAddrInfo(&ref, kDNSServiceFlagsTimeout, kDNSServiceInterfaceIndexAny,
                                          protocol, name.c_str(), Slot::reply, &slot) == kDNSServiceErr_NoError)
                    slot.ref = ref;
            }
            if (!slot.ref) continue;
            int fd = DNSServiceRefSockFD(slot.ref);
            if (fd < 0) { slot.close(); continue; }
            pending[count] = &slot;
            fds[count++] = {fd, POLLIN, 0};
        }
        auto now = GetTickCount64();
        if (!count || now >= deadline) break;
        // Poll the cancellation pipe directly. No timer or detached worker
        // remains active while DNS is idle or after the session disconnects.
        fds[count] = {eventFd(stop), POLLIN, 0};
        int ready = poll(fds, count + 1, int(std::min<ULONGLONG>(deadline - now, INT_MAX)));
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0 || fds[count].revents) break;
        for (unsigned i = 0; i < count; ++i) {
            if (!fds[i].revents) continue;
            auto& slot = *pending[i];
            if (!(fds[i].revents & POLLIN) || DNSServiceProcessResult(slot.ref) || slot.done)
                slot.close();
        }
    }
#else
    addrinfo hints{};
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
    for (auto& entry : queries) {
        if (stopped(stop) || GetTickCount64() >= deadline) break;
        addrinfo* result = nullptr;
        if (getaddrinfo(entry.first.c_str(), nullptr, &hints, &result)) continue;
        for (auto* p = result; p; p = p->ai_next)
            if (p->ai_addr) Answer{&entry.second}.add(p->ai_addr);
        freeaddrinfo(result);
    }
#endif
}
#endif

bool resolveHost(const std::string& host, uint16_t port, HANDLE stop, ULONGLONG deadline,
                 std::vector<sockaddr_storage>& out) {
    out.clear();
    if (!port || stopped(stop) || GetTickCount64() >= deadline) return false;
    Resources::IP ip;
    if (ip.parse(host)) {
        if (ip.usable()) out.push_back(ip.socketAddress(port));
    } else if (validName(normalize(host))) {
        Resources::Records lookup;
        auto& addresses = lookup[host];
        Resources::resolve(lookup, AF_UNSPEC, stop, deadline);
        for (const auto& addr : addresses) out.push_back(addr.socketAddress(port));
    }
    return !out.empty() && !stopped(stop);
}

bool Resources::select(const std::string& name, const Addresses& candidates, uint16_t port, RouteTarget& out) const {
    out = {};
    bool needsVPN = false;
    for (const auto& ip : candidates) {
        if (!ip.usable()) continue;
        auto match = [&](const Rule& r) { return r.matches(name, ip, port); };
        // UniVPN routes cover all ports. Use the actual plan so SOCKS also
        // excludes the gateway, virtual address and reserved networks.
        if (plannedRoutes ? (ip.family == AF_INET && contains(ip.v4()))
                          : std::any_of(rules.begin(), rules.end(), match)) {
            if (ip.family == AF_INET) {
                out.direct.clear();
                out.vpn = ip.v4();
                return true;
            }
            needsVPN = true;
        } else {
            out.direct.push_back(ip.socketAddress(port));
        }
    }
    if (needsVPN) out.direct.clear(); // Never fall back from unsupported VPN IPv6 to direct.
    return !out.direct.empty();
}

bool Resources::target(const std::string& host, uint16_t port, HANDLE stop,
                       ULONGLONG deadline, RouteTarget& out) const {
    out = {};
    if (rules.empty() || (plannedRoutes && prefixes.empty()) || !port ||
        stopped(stop) || GetTickCount64() >= deadline) return false;
    IP ip;
    if (ip.parse(host)) return select({}, {ip}, port, out);
    auto name = normalize(host);
    if (!validName(name)) return false;
    auto found = dns.find(name);
    if (found != dns.end()) {
        if (!select(name, found->second, port, out)) return false;
        if (out.vpn) return true;
        out.direct.clear(); // Never use gateway DNS records for a local connection.
    }
    Records lookup;
    auto& addresses = lookup[host];
    resolve(lookup, AF_UNSPEC, stop, deadline);
    return !stopped(stop) && select(name, addresses, port, out);
}

bool Resources::plan(uint32_t address, const std::vector<uint32_t>& exclude, HANDLE stop,
                     std::string& error, bool resolveNames) {
    local = address;
    filter.clear();
    prefixes.clear();
    error.clear();
    if (!build(exclude, stop, error, resolveNames)) {
        filter.clear();
        prefixes.clear();
        if (error.empty()) error = "已取消路由配置";
        return false;
    }
    return true;
}

bool Resources::build(const std::vector<uint32_t>& exclude, HANDLE stop, std::string& error,
                      bool resolveNames) {
    if (stopped(stop)) return false;
    if (!(local >> 24) || (local >> 24) == 127 || (local >> 16) == 0xa9fe || (local >> 24) >= 224) {
        error = "网关分配了无效的 IPv4 地址";
        return false;
    }
    auto add = [&](const Rule& rule, uint32_t first, uint32_t last) {
        if (filter.size() >= maxRules) {
            error = "VPN 资源条目过多";
            return false;
        }
        filter.push_back({first, uint64_t(last) + 1, 0, rule.low, rule.high, rule.proto});
        return true;
    };

    // Index by name, then visit only the suffixes of each record. Avoid
    // comparing every wildcard rule to every name on a large gateway.
    std::map<std::string, std::vector<const Rule*>> names;
    Records system;
    for (const auto& rule : rules) {
        if (!rule.domain.empty()) {
            names[rule.domain].push_back(&rule);
            if (resolveNames && rule.domain[0] != '*') system.try_emplace(rule.domain);
        } else if (rule.first.family == AF_INET && !add(rule, rule.first.v4(), rule.last.v4())) {
            return false;
        }
    }
    if (!system.empty()) resolve(system, AF_INET, stop, GetTickCount64() + 8000);
    auto include = [&](const Records& records) {
        for (const auto& entry : records) {
            if (stopped(stop)) return false;
            auto expand = [&](const std::string& key) {
                auto found = names.find(key);
                if (found != names.end()) {
                    for (const auto& ip : entry.second) {
                        if (ip.family != AF_INET) continue;
                        for (auto* rule : found->second) if (!add(*rule, ip.v4(), ip.v4())) return false;
                    }
                }
                return true;
            };
            const auto& name = entry.first;
            if (entry.second.empty()) continue;
            if (!expand(name)) return false;
            for (size_t dot = name.find('.'); dot != name.npos; dot = name.find('.', dot + 1)) {
                if (!expand("*" + name.substr(dot))) return false;
            }
        }
        return true;
    };
    if (!include(dns) || !include(system) || stopped(stop)) return false;

    // Merge half-open intervals only for routing. The original ranges and
    // per-rule protocol/port checks stay separate in the packet filter.
    auto byStart = [](const auto& a, const auto& b) { return a.start < b.start; };
    std::sort(filter.begin(), filter.end(), byStart);
    std::vector<Span> spans;
    for (auto& r : filter) {
        if (spans.empty() || spans.back().end < r.start) spans.push_back({r.start, r.end});
        else spans.back().end = std::max(spans.back().end, r.end);
        r.maxEnd = spans.back().end;
    }
    std::vector<Span> blocked = {
        {0, 0x01000000}, {0x7f000000, 0x80000000}, {0xa9fe0000, 0xa9ff0000},
        {0xe0000000, 1ull << 32}, {local, uint64_t(local) + 1}
    };
    for (uint32_t ip : exclude) blocked.push_back({ip, uint64_t(ip) + 1});
    std::sort(blocked.begin(), blocked.end(), byStart);
    auto emit = [&](uint64_t start, uint64_t end) {
        while (start < end) {
            if (prefixes.size() >= maxRoutes) {
                error = "VPN 分流路由过多";
                return false;
            }
            int bits = 32;
            uint64_t block = 1;
            while (block * 2 <= end - start && !(start & block)) {
                block *= 2;
                --bits;
            }
            prefixes.push_back({static_cast<uint32_t>(start), bits});
            start += block;
        }
        return true;
    };
    uint64_t total = 0;
    for (auto span : spans) {
        if (stopped(stop)) return false;
        total += span.end - span.start;
        if (total > maxAddresses) {
            error = "网关下发的地址范围过大，已停止配置分流";
            return false;
        }
        for (const auto& hole : blocked) {
            if (hole.start >= span.end) break;
            if (hole.end <= span.start) continue;
            if (!emit(span.start, hole.start)) return false;
            span.start = hole.end;
        }
        if (!emit(span.start, span.end)) return false;
    }
    if (prefixes.empty()) error = plannedRoutes ? "UniVPN 路由中没有可用的 IPv4 地址" : "网关没有可分流的 IPv4 资源";
    return !prefixes.empty();
}

bool Resources::contains(uint32_t ip) const {
    auto it = std::upper_bound(prefixes.begin(), prefixes.end(), ip,
                               [](uint32_t n, Prefix p) { return n < p.ip; });
    if (it == prefixes.begin()) return false;
    --it;
    return ip - it->ip < (1ull << (32 - it->bits));
}

bool Resources::allows(const unsigned char* packet, size_t len) const {
    // Require an unfragmented IPv4 packet from the virtual address. IP
    // options and fragments could otherwise defeat destination/port checks.
    if (!packet || len < 28 || len > maxPacketSize || packet[0] != 0x45 || be16(packet + 2) != len ||
        (be16(packet + 6) & 0xbfff) || !packet[8] || !checksum(packet, 20) ||
        be32(packet + 12) != local) return false;
    uint32_t dst = be32(packet + 16);
    if (!contains(dst)) return false;
    int proto = packet[9];
    auto* body = packet + 20;
    size_t size = len - 20;
    uint16_t port = be16(body + 2);
    if (proto == IPPROTO_ICMP) {
        if (!checksum(body, size)) return false;
    } else {
        if (!port) return false;
        if (proto == IPPROTO_TCP) {
            if (size < 20 || body[12] < 0x50 || size_t(body[12] >> 4) * 4 > size) return false;
        } else if (proto == IPPROTO_UDP) {
            if (be16(body + 4) != size) return false;
        } else return false;
        // Source and destination bytes precede the payload. Add the rest
        // of the pseudo-header to the one's complement sum.
        if ((proto == IPPROTO_TCP || be16(body + 6)) &&
            !checksum(packet + 12, len - 12, uint32_t(proto + size))) return false;
    }
    auto it = std::upper_bound(filter.begin(), filter.end(), dst,
                               [](uint32_t ip, const PacketRule& r) { return ip < r.maxEnd; });
    for (; it != filter.end() && it->start <= dst; ++it) {
        if (dst >= it->end || (it->proto && it->proto != proto)) continue;
        if (proto == IPPROTO_ICMP || (port >= it->low && port <= it->high)) return true;
    }
    return false;
}

} // namespace ec
