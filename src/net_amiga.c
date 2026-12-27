#include "net.h"

#ifdef AMIGA

#include <proto/exec.h>
#include <proto/dos.h>
#include <proto/bsdsocket.h>
#include <exec/types.h>
#include <exec/memory.h>
#include <dos/dos.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <netdb.h>
#include <errno.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* AmigaOS epoch (1978-01-01) minus Unix epoch (1970-01-01) in seconds */
#define AMIGA_TO_UNIX_EPOCH 252460800ULL

struct net_ctx {
    struct Library *SocketBase;
    LONG sock;
    char err[128];
    uint32_t rng_state;
};

static void set_err(net_ctx_t *ctx, const char *msg)
{
    size_t n;
    if (!ctx) return;
    if (!msg) { ctx->err[0] = '\0'; return; }
    n = strlen(msg);
    if (n >= sizeof(ctx->err)) n = sizeof(ctx->err) - 1;
    memcpy(ctx->err, msg, n);
    ctx->err[n] = '\0';
}

net_ctx_t *net_open(void)
{
    net_ctx_t *ctx = (net_ctx_t *)AllocVec(sizeof(net_ctx_t), MEMF_PUBLIC | MEMF_CLEAR);
    if (!ctx) return NULL;
    ctx->sock = -1;
    ctx->SocketBase = OpenLibrary((CONST_STRPTR)"bsdsocket.library", 4);
    if (!ctx->SocketBase) {
        set_err(ctx, "Could not open bsdsocket.library v4+");
    }

    struct DateStamp ds;
    DateStamp(&ds);
    ctx->rng_state = (uint32_t)(ds.ds_Days * 86400U + ds.ds_Minute * 60U + ds.ds_Tick) ^
                     (uint32_t)(uintptr_t)FindTask(NULL);
    if (ctx->rng_state == 0) ctx->rng_state = 0xA5A55A5AU;
    return ctx;
}

void net_close_ctx(net_ctx_t *ctx)
{
    if (!ctx) return;
    net_disconnect(ctx);
    if (ctx->SocketBase) {
        CloseLibrary(ctx->SocketBase);
        ctx->SocketBase = NULL;
    }
    FreeVec(ctx);
}

int net_is_connected(const net_ctx_t *ctx)
{
    return (ctx && ctx->SocketBase && ctx->sock >= 0) ? 1 : 0;
}

void net_disconnect(net_ctx_t *ctx)
{
    if (!ctx || !ctx->SocketBase || ctx->sock < 0) return;
    struct Library *SocketBase = ctx->SocketBase;
    CloseSocket(ctx->sock);
    ctx->sock = -1;
}

int net_connect(net_ctx_t *ctx, const char *host, uint16_t port, int timeout_sec)
{
    struct sockaddr_in sa;
    LONG s;
    struct Library *SocketBase;

    if (!ctx) return -1;
    if (!ctx->SocketBase) {
        ctx->SocketBase = OpenLibrary((CONST_STRPTR)"bsdsocket.library", 4);
        if (!ctx->SocketBase) {
            set_err(ctx, "TCP/IP stack not running (no bsdsocket.library)");
            return -1;
        }
    }
    SocketBase = ctx->SocketBase;

    net_disconnect(ctx);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);

    ULONG ip = inet_addr((STRPTR)host);
    if (ip != INADDR_NONE) {
        sa.sin_addr.s_addr = ip;
    } else {
        struct hostent *he = gethostbyname((STRPTR)host);
        if (!he || !he->h_addr_list || !he->h_addr_list[0]) {
            set_err(ctx, "DNS lookup failed");
            return -1;
        }
        memcpy(&sa.sin_addr.s_addr, he->h_addr_list[0], 4);
    }

    s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) {
        set_err(ctx, "socket() failed");
        return -1;
    }

    if (timeout_sec > 0) {
        struct timeval tv;
        tv.tv_sec = timeout_sec;
        tv.tv_usec = 0;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }

    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        snprintf(ctx->err, sizeof(ctx->err), "connect() failed (errno %ld)", (long)Errno());
        CloseSocket(s);
        return -1;
    }

    ctx->sock = s;
    set_err(ctx, "");
    return 0;
}

int net_send_all(net_ctx_t *ctx, const uint8_t *buf, size_t len)
{
    struct Library *SocketBase;
    size_t sent = 0;

    if (!net_is_connected(ctx)) {
        set_err(ctx, "Not connected");
        return -1;
    }
    SocketBase = ctx->SocketBase;

    while (sent < len) {
        LONG n = send(ctx->sock, (APTR)(buf + sent), (LONG)(len - sent), 0);
        if (n <= 0) {
            snprintf(ctx->err, sizeof(ctx->err), "send() failed (errno %ld)", (long)Errno());
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

int net_recv_all(net_ctx_t *ctx, uint8_t *buf, size_t len)
{
    struct Library *SocketBase;
    size_t got = 0;

    if (!net_is_connected(ctx)) {
        set_err(ctx, "Not connected");
        return -1;
    }
    SocketBase = ctx->SocketBase;

    while (got < len) {
        LONG n = recv(ctx->sock, (APTR)(buf + got), (LONG)(len - got), 0);
        if (n <= 0) {
            snprintf(ctx->err, sizeof(ctx->err), "recv() failed (errno %ld)", (long)Errno());
            return -1;
        }
        got += (size_t)n;
    }
    return 0;
}

void net_random_bytes(uint8_t *out, size_t len)
{
    struct DateStamp ds;
    static uint32_t s = 0x13579BDFU;
    size_t i;

    DateStamp(&ds);
    s ^= (uint32_t)ds.ds_Tick ^ ((uint32_t)ds.ds_Minute << 11) ^ (uint32_t)(uintptr_t)out;
    for (i = 0; i < len; i++) {
        /* xorshift32 */
        s ^= s << 13;
        s ^= s >> 17;
        s ^= s << 5;
        out[i] = (uint8_t)(s & 0xFFU);
    }
}

uint64_t net_unix_time(void)
{
    struct DateStamp ds;
    DateStamp(&ds);
    return AMIGA_TO_UNIX_EPOCH +
           (uint64_t)ds.ds_Days * 86400ULL +
           (uint64_t)ds.ds_Minute * 60ULL +
           (uint64_t)(ds.ds_Tick / TICKS_PER_SECOND);
}

const char *net_last_error(const net_ctx_t *ctx)
{
    return ctx ? ctx->err : "network error";
}

#endif /* AMIGA */
