#include "net.h"

#ifndef AMIGA

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>

struct net_ctx {
    int fd;
    char err[128];
};

net_ctx_t *net_open(void)
{
    net_ctx_t *ctx = (net_ctx_t *)calloc(1, sizeof(net_ctx_t));
    if (ctx) ctx->fd = -1;
    return ctx;
}

void net_close_ctx(net_ctx_t *ctx)
{
    if (!ctx) return;
    net_disconnect(ctx);
    free(ctx);
}

int net_is_connected(const net_ctx_t *ctx)
{
    return (ctx && ctx->fd >= 0) ? 1 : 0;
}

void net_disconnect(net_ctx_t *ctx)
{
    if (ctx && ctx->fd >= 0) {
        close(ctx->fd);
        ctx->fd = -1;
    }
}

int net_connect(net_ctx_t *ctx, const char *host, uint16_t port, int timeout_sec)
{
    struct sockaddr_in sa;
    int fd;

    net_disconnect(ctx);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);

    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) {
        struct hostent *he = gethostbyname(host);
        if (!he || !he->h_addr_list || !he->h_addr_list[0]) {
            snprintf(ctx->err, sizeof(ctx->err), "DNS lookup failed");
            return -1;
        }
        memcpy(&sa.sin_addr, he->h_addr_list[0], 4);
    }

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        snprintf(ctx->err, sizeof(ctx->err), "socket failed: %s", strerror(errno));
        return -1;
    }
    if (timeout_sec > 0) {
        struct timeval tv;
        tv.tv_sec = timeout_sec;
        tv.tv_usec = 0;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        snprintf(ctx->err, sizeof(ctx->err), "connect failed: %s", strerror(errno));
        close(fd);
        return -1;
    }
    ctx->fd = fd;
    ctx->err[0] = '\0';
    return 0;
}

int net_send_all(net_ctx_t *ctx, const uint8_t *buf, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(ctx->fd, buf + sent, len - sent, 0);
        if (n <= 0) {
            snprintf(ctx->err, sizeof(ctx->err), "send failed: %s", strerror(errno));
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

int net_recv_all(net_ctx_t *ctx, uint8_t *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(ctx->fd, buf + got, len - got, 0);
        if (n <= 0) {
            snprintf(ctx->err, sizeof(ctx->err), "recv failed: %s", strerror(errno));
            return -1;
        }
        got += (size_t)n;
    }
    return 0;
}

void net_random_bytes(uint8_t *out, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++) {
        out[i] = (uint8_t)(i * 37U + 0x5AU);
    }
}

uint64_t net_unix_time(void)
{
    return (uint64_t)time(NULL);
}

const char *net_last_error(const net_ctx_t *ctx)
{
    return ctx ? ctx->err : "network error";
}

#endif /* !AMIGA */
