/*
 * Sends one small UDP datagram every 50 ms through the AF_XDP path.
 * Used by af_xdp_neigh_test.sh.
 */
#include "picoquic_af_xdp.h"
#include <arpa/inet.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

uint64_t picoquic_current_time(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return ((uint64_t)tv.tv_sec) * 1000000ull + (uint64_t)tv.tv_usec;
}

static int set_addr(struct sockaddr_storage* s, const char* text, uint16_t port)
{
    struct sockaddr_in* a4 = (struct sockaddr_in*)s;
    struct sockaddr_in6* a6 = (struct sockaddr_in6*)s;

    memset(s, 0, sizeof(*s));
    if (inet_pton(AF_INET, text, &a4->sin_addr) == 1) {
        a4->sin_family = AF_INET;
        a4->sin_port = htons(port);
        return 0;
    }
    if (inet_pton(AF_INET6, text, &a6->sin6_addr) == 1) {
        a6->sin6_family = AF_INET6;
        a6->sin6_port = htons(port);
        return 0;
    }
    return -1;
}

int main(int argc, char** argv)
{
    struct sockaddr_storage dest;
    struct sockaddr_storage from;
    char reason[160] = "";
    char data[64] = "picoquic";
    int tx_method = 0;
    int nb_xdp = 0;
    int nb_other = 0;
    int ifindex;
    int fd;
    void* xdp;

    if (argc != 5 || (ifindex = (int)if_nametoindex(argv[1])) == 0 ||
        set_addr(&dest, argv[2], 4433) != 0 || set_addr(&from, argv[3], 5555) != 0) {
        fprintf(stderr, "Usage: %s interface dest from seconds\n", argv[0]);
        return 1;
    }
    fd = socket(dest.ss_family, SOCK_DGRAM, 0);
    xdp = picoquic_af_xdp_create(1, ifindex, fd, &tx_method, reason, sizeof(reason));
    if (xdp == NULL) {
        fprintf(stderr, "Cannot use AF_XDP: %s\n", reason);
        return 1;
    }
    for (int i = 0; i < 20 * atoi(argv[4]); i++) {
        int sock_err = 0;
        if (picoquic_af_xdp_send(xdp, (struct sockaddr*)&dest, (struct sockaddr*)&from, ifindex,
            data, (int)sizeof(data), 0, &sock_err) > 0) {
            nb_xdp++;
        } else {
            nb_other++;
        }
        usleep(50000);
    }
    printf("sent %d, not sent %d\n", nb_xdp, nb_other);
    picoquic_af_xdp_delete(xdp);
    close(fd);
    return 0;
}
