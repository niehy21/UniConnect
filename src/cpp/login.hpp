#pragma once
#include <string>

namespace ec {
struct Gateway;

using PromptCode = bool (*)(int kind, std::string& code);
using ConsumeHTTP = bool (*)(void* stream, std::string& body, std::string& error);

// Synchronous transport. Agent requests share one TLS connection, and the
// transport supplies the first 16 bytes of that connection's server session ID.
bool request(bool agent, const std::string& rawRequest, ConsumeHTTP consume,
             std::string& body, unsigned char sessionID[16], std::string& error);
int read_stream(void* stream, unsigned char* buf, int len);

// Clears password on every return. Once authentication has succeeded, the
// caller owns authenticatedID even if fetching resources subsequently fails.
bool login(const std::string& hostPort, const std::string& username, std::string& password,
           PromptCode prompt, std::string& authenticatedID, unsigned char token[48],
           std::string& xml, std::string& error);
// Consumes the authenticated session ID. Returns true only on explicit acknowledgement.
bool logout(const Gateway& gateway, const std::string& hostPort, std::string& authenticatedID);

namespace login_detail {
// Keep the HTTP parser and state machine independent of the TLS transport so
// regression tests can exercise both against a fragmented in-memory gateway.
bool parse(bool agent, void* stream, decltype(&read_stream) read,
           std::string& body, std::string& error);
bool run(decltype(&request) send, const std::string& hostPort, const std::string& username,
         std::string& password, PromptCode prompt, std::string& authenticatedID, unsigned char token[48],
         std::string& xml, std::string& error);
} // namespace login_detail
} // namespace ec
