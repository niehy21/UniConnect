#ifndef UNICONNECT_UI_H
#define UNICONNECT_UI_H

#ifdef __cplusplus
extern "C" {
#endif

enum { VPN_MAX_SESSIONS = 32 };

void ui_run(void);
void ui_status(int slot, int state, const char *text);
void ui_routes(int slot, int count, const char *text);
void ui_prompt(int slot, int kind);
enum { VPN_CERT_WEB, VPN_CERT_AGENT, VPN_CERT_TUNNEL };
typedef struct {
    char host[1024];
    int port, uni, channel, verified;
    unsigned char sha256[32];
} VpnCertificate;
void ui_confirm(int slot, const VpnCertificate *certificate);
void ui_error(int slot, const char *text);

// The UI owns each slot until vpn_shutdown(slot) joins its worker.
void vpn_connect(int slot, char *host, int port, char *username, char *password, int useTun, int proxyPort, int debug);
void vpn_connect_uni(int slot, char *host, int port, char *username, char *password, int useTun, int proxyPort, int debug);
void vpn_code(int slot, char *code);
void vpn_disconnect(int slot);
void vpn_shutdown(int slot);

#ifdef __cplusplus
}
#endif
#endif
