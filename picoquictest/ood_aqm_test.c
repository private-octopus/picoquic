/*
* Author: Christian Huitema
* Copyright (c) 2026, Private Octopus, Inc.
* All rights reserved.
*
* Permission to use, copy, modify, and distribute this software for any
* purpose with or without fee is hereby granted, provided that the above
* copyright notice and this permission notice appear in all copies.
*
* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
* ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
* WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
* DISCLAIMED. IN NO EVENT SHALL Private Octopus, Inc. BE LIABLE FOR ANY
* DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
* (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
* LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
* ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
* (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
* SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

#include <stdlib.h>
#include <string.h>
#include "picoquic_internal.h"
#include "picoquic_utils.h"
#include "picoquictest_internal.h"
#include "picoquic_cubic.h"
#include "picoquic_bbr.h"
#include "picoquic_prague.h"
#include "picoquic_c4.h"
#include "picoquictest_ood.h"

#define OOD_TEST_LATENCY 10000

/* Submit a packet holding its number */
static int ood_test_submit(picoquictest_sim_link_t* link, uint64_t number, size_t length, uint64_t current_time)
{
    int ret = 0;
    picoquictest_sim_packet_t* packet = picoquictest_sim_link_create_packet();

    if (packet == NULL) {
        ret = -1;
    }
    else {
        packet->length = length;
        memcpy(packet->bytes, &number, sizeof(number));
        picoquictest_sim_link_submit(link, packet, current_time);
    }
    return ret;
}

/* Process the admission and arrival events until the next arrival or the time limit. Returns 1 if a packet arrived. */
static int ood_test_next_arrival(picoquictest_sim_link_t* link, uint64_t* current_time, uint64_t time_limit, uint64_t* number)
{
    int is_received = 0;
    int nb_steps = 0;

    while (!is_received && nb_steps < 100000) {
        uint64_t arrival = picoquictest_sim_link_next_arrival(link, time_limit);
        uint64_t admission = picoquictest_sim_link_next_admission(link, *current_time, arrival);
        nb_steps++;

        if (admission < arrival) {
            *current_time = admission;
            picoquictest_sim_link_admit_pending(link, admission);
        }
        else {
            picoquictest_sim_packet_t* packet = picoquictest_sim_link_dequeue(link, arrival);
            *current_time = arrival;
            if (packet == NULL) {
                break;
            }
            memcpy(number, packet->bytes, sizeof(*number));
            free(packet);
            is_received = 1;
        }
    }
    return is_received;
}

/* One packet every 250 us, one out of 8 held for 1100 us. The packets held are passed by the next 4. */
int reorder_aqm_test(void)
{
    int ret = 0;
    const uint64_t nb_packets = 1000;
    uint64_t current_time = 0;
    uint64_t nb_sent = 0;
    uint64_t nb_received = 0;
    uint64_t nb_late = 0;
    uint64_t nb_passing = 0;
    uint64_t next_in_order = 0;
    uint64_t number = 0;
    picoquictest_sim_link_t* link = picoquictest_sim_link_create(1.0, OOD_TEST_LATENCY, NULL, 0, current_time);

    if (link == NULL) {
        ret = -1;
    }
    else {
        ret = reorder_aqm_configure(link, 8, 1100);
        while (ret == 0) {
            uint64_t next_send = (nb_sent < nb_packets) ? 250 * nb_sent : UINT64_MAX;

            if (ood_test_next_arrival(link, &current_time, next_send, &number)) {
                uint64_t transit = current_time - 250 * number;
                int is_late = (transit >= OOD_TEST_LATENCY + 1100);

                /* If previous packets are missing, they were held, and this packet passed them */
                nb_passing += (!is_late && number > nb_received);
                nb_received++;
                nb_late += is_late;
                /* The packets that are not held stay in order. The transmission time is 8 us */
                if ((!is_late && (number < next_in_order || transit > OOD_TEST_LATENCY + 50)) ||
                    transit > OOD_TEST_LATENCY + 1150 || (is_late && next_in_order > number + 5)) {
                    DBG_PRINTF("Packet %" PRIu64 " arrives at %" PRIu64 ", expected %" PRIu64, number, current_time, next_in_order);
                    ret = -1;
                }
                if (number >= next_in_order) {
                    next_in_order = number + 1;
                }
            }
            else if (nb_sent < nb_packets) {
                ret = ood_test_submit(link, nb_sent, 1000, next_send);
                nb_sent++;
            }
            else {
                break;
            }
        }
        if (ret == 0 && (nb_received != nb_packets || nb_late < 75 || nb_late > 175)) {
            DBG_PRINTF("Received %" PRIu64 ", late %" PRIu64, nb_received, nb_late);
            ret = -1;
        }
        if (ret == 0 && ood_aqm_packets_reordered(link) != nb_passing) {
            DBG_PRINTF("Counted %" PRIu64 " packets reordered, expected %" PRIu64, ood_aqm_packets_reordered(link), nb_passing);
            ret = -1;
        }
        if (ret == 0) {
            /* Release the link with packets still held */
            for (uint64_t i = 0; ret == 0 && i < 100; i++) {
                ret = ood_test_submit(link, i, 1000, 1000000);
            }
        }
        picoquictest_sim_link_delete(link);
    }

    return ret;
}

/* All packets are sent together. The first one is already being transmitted when the short ones arrive. */
int short_first_aqm_test(void)
{
    int ret = 0;
    const size_t lengths[] = { 1200, 1200, 1200, 1200, 64, 65, 40 };
    const uint64_t expected[] = { 0, 4, 6, 1, 2, 3, 5 };
    const size_t nb_packets = sizeof(lengths) / sizeof(size_t);
    uint64_t current_time = 0;
    uint64_t number = 0;
    picoquictest_sim_link_t* link = picoquictest_sim_link_create(0.01, OOD_TEST_LATENCY, NULL, 6000, current_time);

    if (link == NULL) {
        ret = -1;
    }
    else {
        ret = short_first_aqm_configure(link, 64);

        for (size_t i = 0; ret == 0 && i < nb_packets; i++) {
            ret = ood_test_submit(link, i, lengths[i], current_time);
        }
        for (size_t i = 0; ret == 0 && i < nb_packets; i++) {
            if (!ood_test_next_arrival(link, &current_time, UINT64_MAX, &number) || number != expected[i]) {
                DBG_PRINTF("Arrival %zu at %" PRIu64 ": packet %" PRIu64 ", expected %" PRIu64, i, current_time, number, expected[i]);
                ret = -1;
            }
        }
        if (ret == 0 && ood_aqm_packets_reordered(link) != 2) {
            DBG_PRINTF("Counted %" PRIu64 " packets reordered, expected 2", ood_aqm_packets_reordered(link));
            ret = -1;
        }
        /* 5033 bytes at 10 Mbps */
        if (ret == 0 && (current_time < OOD_TEST_LATENCY + 3950 || current_time > OOD_TEST_LATENCY + 4100)) {
            DBG_PRINTF("Last arrival at %" PRIu64, current_time);
            ret = -1;
        }
        /* Seven packets of 960 us exceed the 6 ms limit. After that, short packets are dropped too. */
        for (uint64_t i = 0; ret == 0 && i < 10; i++) {
            ret = ood_test_submit(link, i, (i < 9) ? 1200 : 40, current_time);
        }
        if (ret == 0 && link->packets_dropped != 3) {
            DBG_PRINTF("Queue full, %" PRIu64 " packets dropped", link->packets_dropped);
            ret = -1;
        }
        picoquictest_sim_link_delete(link);
    }

    return ret;
}

/* Transfers with out of order delivery from server to client. No packet is dropped, so all the losses are spurious. */
static test_api_stream_desc_t test_scenario_ood[] = {
    { 4, 0, 257, 1000000 },
    { 8, 4, 257, 1000000 },
    { 12, 8, 257, 1000000 },
    { 16, 12, 257, 1000000 }
};

typedef struct st_ood_test_spec_t {
    picoquic_congestion_algorithm_t* ccalgo;
    uint64_t max_completion_time;
} ood_test_spec_t;

static int ood_transfer_test_one(ood_test_spec_t* spec, uint8_t test_id, uint64_t reorder_delay, size_t short_packet_max,
    uint64_t nb_reordered_min, uint64_t nb_losses_min, uint64_t nb_losses_max)
{
    uint64_t simulated_time = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_connection_id_t initial_cid = { {0x00, 0xd0, 0xde, 0x04, 0, 0, 0, 0}, 8 };
    int ret;

    initial_cid.id[4] = spec->ccalgo->congestion_algorithm_number;
    initial_cid.id[5] = test_id;

    ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1, PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    if (ret == 0) {
        picoquic_set_default_congestion_algorithm(test_ctx->qserver, spec->ccalgo);
        picoquic_set_congestion_algorithm(test_ctx->cnx_client, spec->ccalgo);
        ret = (short_packet_max > 0) ? short_first_aqm_configure(test_ctx->s_to_c_link, short_packet_max) :
            reorder_aqm_configure(test_ctx->s_to_c_link, 20, reorder_delay);
    }

    if (ret == 0) {
        ret = tls_api_one_scenario_body(test_ctx, &simulated_time,
            test_scenario_ood, sizeof(test_scenario_ood), 0, 0, 0, 0, spec->max_completion_time);
    }

    if (ret == 0) {
        if (test_ctx->cnx_server == NULL) {
            ret = -1;
        }
        else {
            uint64_t nb_losses = test_ctx->cnx_server->nb_retransmission_total;
            uint64_t nb_spurious = test_ctx->cnx_server->nb_spurious;
            uint64_t nb_reordered = ood_aqm_packets_reordered(test_ctx->s_to_c_link);

            /* Up to 1/3 of undetected spurious losses: a repeated packet is not tracked if the original arrived. */
            if (test_ctx->s_to_c_link->packets_dropped != 0 || nb_losses < nb_losses_min || nb_losses > nb_losses_max ||
                3 * nb_spurious < 2 * nb_losses || nb_reordered < nb_reordered_min) {
                DBG_PRINTF("%s: %" PRIu64 " losses, %" PRIu64 " spurious, %" PRIu64 " packets dropped, %" PRIu64 " reordered",
                    spec->ccalgo->congestion_algorithm_id, nb_losses, nb_spurious, test_ctx->s_to_c_link->packets_dropped, nb_reordered);
                ret = -1;
            }
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

/* At 10 Mbps, a packet takes 1.2 ms. With a 2 ms delay, the packets held are within the reordering threshold.
 * This is only true if the sender paces the packets, so Cubic is not tested. */
int reorder_threshold_test(void)
{
    int ret = 0;
    ood_test_spec_t specs[] = {
        { picoquic_bbr_algorithm, 3700000 },
        { c4_algorithm, 3700000 }
    };

    for (size_t i = 0; ret == 0 && i < sizeof(specs) / sizeof(ood_test_spec_t); i++) {
        ret = ood_transfer_test_one(&specs[i], 1, 2000, 0, 100, 0, 2);
    }
    return ret;
}

/* With a 10 ms delay, 8 packets pass the packet held, which is declared lost. */
int reorder_late_test(void)
{
    int ret = 0;
    ood_test_spec_t specs[] = {
        { picoquic_cubic_algorithm, 3900000 },
        { picoquic_bbr_algorithm, 4000000 },
        { c4_algorithm, 4300000 }
    };

    for (size_t i = 0; ret == 0 && i < sizeof(specs) / sizeof(ood_test_spec_t); i++) {
        ret = ood_transfer_test_one(&specs[i], 2, 10000, 0, 500, 100, 200);
    }
    return ret;
}

/* The short packets, mostly ACKs, pass the packets waiting in the queue.
 * BBR and C4 are not tested, because they keep the queue almost empty. */
int short_first_transfer_test(void)
{
    int ret = 0;
    ood_test_spec_t specs[] = {
        { picoquic_cubic_algorithm, 4000000 },
        { picoquic_prague_algorithm, 4500000 }
    };

    for (size_t i = 0; ret == 0 && i < sizeof(specs) / sizeof(ood_test_spec_t); i++) {
        ret = ood_transfer_test_one(&specs[i], 3, 0, 64, 1, 0, 400);
    }
    return ret;
}
