
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <errno.h>
#include "mbframe.h"
#include "byte_order.h"
//Read exactly 'need' bytes from fd into buf, looping until complete.
//TCP is a byte stream so single recv() may return partial frame.

static int recv_exact(int fd, uint8_t *buf, size_t need) {
    size_t got = 0;
    while (got < need) {
        ssize_t n = recv(fd, buf + got, need - got, 0);
        if (n == 0) {
            fprintf(stderr, "connection closed mid-frame\n");
            return -1;
        }
        if (n < 0) {
            if (errno == EINTR) {
                continue;//Interrupted by a signal, not a real error
            }
            perror("recv");
            return -1;
        }
        got += (size_t)n;
    }
    return 0;
}
/* Sends req (req_len bytes, already built by an mb_build_* call) and reads back
 * and hex-dumps the response. Returns 0 on success, -1 on any failure. */
static int send_and_dump(int fd, const uint8_t *req, int req_len) {
    if (req_len < 0) {
        fprintf(stderr, "mb_build_* failed\n");
        return -1;
    }
    if (send(fd, req, (size_t)req_len, 0) < 0) {
        perror("send");
        return -1;
    }

    uint8_t resp[MB_MAX_ADU];
    /* MBAP: tid(2) + proto(2) + len(2) — fixed size, read it first */
    if (recv_exact(fd, resp, 6) < 0) return -1;

    const uint16_t len = read_u16_be(resp + 4);
    /* Length comes from the wire — never trust it */
    if (len < MB_MIN_LENGTH_FIELD || len > MB_MAX_LENGTH_FIELD) {
        fprintf(stderr, "invalid MBAP length: %u\n", len);
        return -1;
    }

    if (recv_exact(fd, resp + 6, len) < 0) return -1;

    const size_t total = 6 + (size_t)len;
    for (size_t i = 0; i < total; i++) printf("%02X ", resp[i]);
    printf("\n");
    return 0;
}

int main(void) {

    printf("mbgen: start\n");
    uint8_t req[MB_MAX_ADU];

    /* 2. Create a TCP socket (AF_INET, SOCK_STREAM). */
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror ("socket");
        return 1;
    }
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(5020);
    if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1) {
        perror ("inet_pton failed\n");
        close(fd);
        return 1;
    }
    /* 3. Connect the socket to the target Modbus server (address, port 502/5020). */

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) <0){
        perror ("connect");
        close(fd);
        return 1;
    }

    /* Read Holding Registers (FC 03): registers 0-1. */
    int req_len = mb_build_read_holding(req, sizeof(req), 1, 1, 0, 2);
    if (send_and_dump(fd, req, req_len) < 0) { close(fd); return 1; }

    /* Read Coils (FC 01): coils 0-7. */
    req_len = mb_build_read_coils(req, sizeof(req), 2, 1, 0, 8);
    if (send_and_dump(fd, req, req_len) < 0) { close(fd); return 1; }

    /* Write Single Register (FC 06): set register 5 to 1234. */
    req_len = mb_build_write_single_reg(req, sizeof(req), 3, 1, 5, 1234);
    if (send_and_dump(fd, req, req_len) < 0) { close(fd); return 1; }

    /* Write Single Coil (FC 05): switch coil 3 on. */
    req_len = mb_build_write_single_coil(req, sizeof(req), 4, 1, 3, 1);
    if (send_and_dump(fd, req, req_len) < 0) { close(fd); return 1; }

    /* Write Multiple Coils (FC 15): coils 10-13 = on, off, on, on. */
    const uint8_t coils[4] = {1, 0, 1, 1};
    req_len = mb_build_write_multiple_coils(req, sizeof(req), 5, 1, 10, 4, coils);
    if (send_and_dump(fd, req, req_len) < 0) { close(fd); return 1; }

    /* Write Multiple Registers (FC 16): registers 20-22 = 111, 222, 333. */
    const uint16_t values[3] = {111, 222, 333};
    req_len = mb_build_write_multiple_regs(req, sizeof(req), 6, 1, 20, 3, values);
    if (send_and_dump(fd, req, req_len) < 0) { close(fd); return 1; }

    close(fd);
    return 0;
}