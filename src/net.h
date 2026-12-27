#ifndef AMISMB_NET_H
#define AMISMB_NET_H

#include <stdint.h>
#include <stddef.h>

typedef struct net_ctx net_ctx_t;

/* Per-process network context (each AmigaOS Process gets its own bsdsocket base) */
net_ctx_t *net_open(void);
void net_close_ctx(net_ctx_t *ctx);

/* TCP connection */
int net_connect(net_ctx_t *ctx, const char *host, uint16_t port, int timeout_sec);
void net_disconnect(net_ctx_t *ctx);
int net_is_connected(const net_ctx_t *ctx);

/* Exact-length send/recv; return 0 on success, -1 on error */
int net_send_all(net_ctx_t *ctx, const uint8_t *buf, size_t len);
int net_recv_all(net_ctx_t *ctx, uint8_t *buf, size_t len);

/* Random bytes (for NTLM client challenge / SMB client GUID) */
void net_random_bytes(uint8_t *out, size_t len);

/* Current time as Unix seconds since 1970-01-01 00:00:00 UTC */
uint64_t net_unix_time(void);

/* Last network error string */
const char *net_last_error(const net_ctx_t *ctx);

#endif /* AMISMB_NET_H */
