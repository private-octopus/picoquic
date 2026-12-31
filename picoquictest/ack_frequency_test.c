/*
* Author: Christian Huitema
* Copyright (c) 2020, Private Octopus, Inc.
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
#include "picoquic.h"
#include "picoquic_internal.h"
#include "picoquictest_internal.h"
#include "tls_api.h"
#include "picoquic_qlog.h"
#include "logreader.h"

#include "picoquic_newreno.h"
#include "picoquic_cubic.h"
#include "picoquic_bbr.h"
#include "picoquic_bbr1.h"
#include "picoquic_fastcc.h"

/* Verify that the ack frequency is correctly set.
 */

typedef enum {
    ackfrq_test_basic = 0
} ackfrq_test_enum;

typedef struct st_ackfrq_test_spec_t {
    ackfrq_test_enum test_id;
    uint64_t latency;
    uint64_t picosec_per_byte_down;
    uint64_t picosec_per_byte_up;
    picoquic_congestion_algorithm_t* ccalgo;
    uint64_t target_time;
    uint64_t max_ack_delay_remote;
    uint64_t max_ack_gap_remote;
    uint64_t min_ack_delay_remote;
    uint64_t target_interval;
} ackfrq_test_spec_t;

static test_api_stream_desc_t test_scenario_ackfrq[] = {
    { 4, 0, 257, 1000000 }
};

static int ackfrq_test_one(ackfrq_test_spec_t * spec)
{
    uint64_t simulated_time = 0;
    picoquic_connection_id_t initial_cid = { {0xac, 0xf8, 0, 0, 0, 0, 0, 0}, 8 };
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    uint64_t loss_mask = 0;
    int ret = 0;

    initial_cid.id[2] = spec->test_id;

    ret = tls_api_one_scenario_init_ex(&test_ctx, &simulated_time, PICOQUIC_INTERNAL_TEST_VERSION_1, NULL, NULL, &initial_cid);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    if (ret == 0) {
        picoquic_set_default_congestion_algorithm(test_ctx->qserver, spec->ccalgo);
        picoquic_set_congestion_algorithm(test_ctx->cnx_client, spec->ccalgo);

        test_ctx->c_to_s_link->microsec_latency = spec->latency;
        test_ctx->s_to_c_link->microsec_latency = spec->latency;

        if (spec->picosec_per_byte_down > 0) {
            test_ctx->s_to_c_link->picosec_per_byte = spec->picosec_per_byte_down;
        }
        if (spec->picosec_per_byte_up > 0) {
            test_ctx->c_to_s_link->picosec_per_byte = spec->picosec_per_byte_up;
        }

        /* set the binary logs on both sides */
        picoquic_set_qlog(test_ctx->qclient, ".");
        picoquic_set_qlog(test_ctx->qserver, ".");
        picoquic_set_log_level(test_ctx->qserver, 1);
        picoquic_set_log_level(test_ctx->qclient, 1);
        test_ctx->qclient->use_long_log = 1;
        test_ctx->qserver->use_long_log = 1;
        /* Initialize the client connection */
        picoquic_start_client_cnx(test_ctx->cnx_client);
    }

    /* establish the connection */
    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }

    /* wait until the client (and thus the server) is ready */
    if (ret == 0) {
        ret = wait_client_connection_ready(test_ctx, &simulated_time);
    }

    /* Prepare to send data */
    if (ret == 0) {
        ret = test_api_init_send_recv_scenario(test_ctx, test_scenario_ackfrq, sizeof(test_scenario_ackfrq));

        if (ret != 0)
        {
            DBG_PRINTF("Init send receive scenario returns %d\n", ret);
        }
    }

    if (ret == 0) {
        ret = tls_api_data_sending_loop(test_ctx, &loss_mask, &simulated_time, 0);
    }

    /* Check that the transmission succeeded */
    if (ret == 0) {
        ret = tls_api_one_scenario_body_verify(test_ctx, &simulated_time, spec->target_time);
    }


    /* Verify that both peers sent ACK_FREQUENCY frames */
    if (ret == 0 && test_ctx->cnx_client->ack_frequency_sequence_remote == UINT64_MAX) {
        DBG_PRINTF("%s", "No Ack Frequency frame received at client");
        ret = -1;
    }

    if (ret == 0 && test_ctx->cnx_server->ack_frequency_sequence_remote == UINT64_MAX) {
        DBG_PRINTF("%s", "No Ack Frequency frame received at server");
        ret = -1;
    }
    /* Verify that the ack gap and ack delay are what we expected */
    if (ret == 0 && test_ctx->cnx_client->max_ack_delay_remote > spec->max_ack_delay_remote) {
        DBG_PRINTF("Max Ack Delay %" PRIu64 " > " PRIu64, test_ctx->cnx_client->max_ack_delay_remote, spec->max_ack_delay_remote);
        ret = -1;
    }
    if (ret == 0 && test_ctx->cnx_client->min_ack_delay_remote > spec->min_ack_delay_remote) {
        DBG_PRINTF("Min Ack Delay %" PRIu64 " < " PRIu64, test_ctx->cnx_client->min_ack_delay_remote, spec->min_ack_delay_remote);
        ret = -1;
    }
    if (ret == 0 && test_ctx->cnx_client->max_ack_gap_remote > spec->max_ack_gap_remote) {
        DBG_PRINTF("Max Ack Gap %" PRIu64 " > " PRIu64, test_ctx->cnx_client->max_ack_gap_remote, spec->max_ack_gap_remote);
        ret = -1;
    }

    if (ret == 0) {
        uint64_t duration = simulated_time - test_ctx->cnx_server->start_time;
        uint64_t interval = duration / test_ctx->cnx_server->nb_packets_received;
        uint64_t interval_min = interval - (interval >> 2);
        uint64_t interval_max = interval + (interval >> 2);

        if (spec->target_interval < interval_min || spec->target_interval > interval_max) {
            DBG_PRINTF("Interval %" PRIu64 " <> " PRIu64, interval, spec->target_interval);
            ret = -1;
        }
    }

    /* Verify that the average time between ACK is close to expectations */
    /* Delete the context */
    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }

    return ret;
}

int ackfrq_basic_test(void)
{
    ackfrq_test_spec_t spec = { 0 };
    spec.test_id = ackfrq_test_basic;
    spec.latency = 10000;
    spec.picosec_per_byte_up = 80000;
    spec.picosec_per_byte_down = 80000;
    spec.ccalgo = picoquic_cubic_algorithm;
    spec.max_ack_delay_remote = 6000;
    spec.max_ack_gap_remote = 40;
    spec.min_ack_delay_remote = 1000;
    spec.target_interval = 4000;

    return ackfrq_test_one(&spec);
}

int ackfrq_short_test(void)
{
    ackfrq_test_spec_t spec = { 0 };
    spec.test_id = ackfrq_test_basic;
    spec.latency = 10;
    spec.picosec_per_byte_up = 80000;
    spec.picosec_per_byte_down = 80000;
    spec.ccalgo = picoquic_cubic_algorithm;
    spec.max_ack_delay_remote = 1000;
    spec.max_ack_gap_remote = 32;
    spec.min_ack_delay_remote = 1000;
    spec.target_interval = 1000;

    return ackfrq_test_one(&spec);
}

/* Verify that the ack delay computed for the ACK_FREQUENCY frame is never
 * lower than the min_ack_delay advertised by the peer, even when the
 * correction for slow return paths applies the PICOQUIC_ACK_DELAY_MAX cap.
 */
int ackfrq_min_delay_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    uint64_t remote_min_ack_delay = 25000;
    uint64_t ack_gap = 0;
    uint64_t ack_delay_max = 0;
    struct sockaddr_in addr;
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = picoquic_create(8, NULL, NULL, NULL, NULL, NULL, NULL,
        NULL, NULL, NULL, simulated_time, &simulated_time, NULL, NULL, 0);

    if (quic == NULL) {
        ret = -1;
    }
    else {
        memset(&addr, 0, sizeof(struct sockaddr_in));
        addr.sin_family = AF_INET;
        addr.sin_port = 4433;
        cnx = picoquic_create_cnx(quic, picoquic_null_connection_id, picoquic_null_connection_id,
            (struct sockaddr*)&addr, simulated_time, 0, NULL, NULL, 1);
        if (cnx == NULL) {
            ret = -1;
        }
    }

    if (ret == 0) {
        cnx->path[0]->rtt_min = 20000;
        cnx->path[0]->smoothed_rtt = 40000;
        /* ACK transmission time = 115 bytes / 2000 B/s = 57.5 ms */
        cnx->path[0]->receive_rate_max = 2000;

        picoquic_compute_ack_gap_and_delay(cnx, cnx->path[0]->rtt_min, remote_min_ack_delay,
            cnx->path[0]->peak_bandwidth_estimate, 1, &ack_gap, &ack_delay_max);

        if (ack_delay_max < remote_min_ack_delay) {
            DBG_PRINTF("Ack delay max %" PRIu64 " < remote min ack delay %" PRIu64,
                ack_delay_max, remote_min_ack_delay);
            ret = -1;
        }
    }

    if (quic != NULL) {
        picoquic_free(quic);
    }

    return ret;
}

/* The min_ack_delay parameter is unilateral: a peer that sends it accepts ACK_FREQUENCY and
 * IMMEDIATE_ACK frames, even if the other peer does not. */
static int ackfrq_unilateral_one(int client_accepts, int server_accepts)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_connection_id_t initial_cid = { {0xac, 0xf8, 1, 0, 0, 0, 0, 0}, 8 };
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_tp_t server_parameters;
    int ret = 0;

    initial_cid.id[3] = (uint8_t)(2 * client_accepts + server_accepts);
    ret = tls_api_one_scenario_init_ex(&test_ctx, &simulated_time, PICOQUIC_INTERNAL_TEST_VERSION_1, NULL, NULL, &initial_cid);

    if (ret == 0) {
        picoquic_init_transport_parameters(&server_parameters);
        server_parameters.min_ack_delay = (server_accepts) ? PICOQUIC_ACK_DELAY_MIN : 0;
        test_ctx->cnx_client->local_parameters.min_ack_delay = (client_accepts) ? PICOQUIC_ACK_DELAY_MIN : 0;
        if ((ret = picoquic_set_default_tp(test_ctx->qserver, &server_parameters)) == 0) {
            ret = picoquic_start_client_cnx(test_ctx->cnx_client);
        }
    }
    if (ret == 0 && (ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time)) == 0 &&
        (ret = test_api_init_send_recv_scenario(test_ctx, test_scenario_ackfrq, sizeof(test_scenario_ackfrq))) == 0 &&
        (ret = tls_api_data_sending_loop(test_ctx, &loss_mask, &simulated_time, 0)) == 0 &&
        !test_ctx->test_finished) {
        ret = -1;
    }

    /* Frames are received if and only if the endpoint accepts them, and the requested values are not overwritten */
    for (int i = 0; ret == 0 && i < 2; i++) {
        picoquic_cnx_t* cnx = (i == 0) ? test_ctx->cnx_client : test_ctx->cnx_server;
        picoquic_cnx_t* peer = (i == 0) ? test_ctx->cnx_server : test_ctx->cnx_client;
        int is_accepting = (i == 0) ? client_accepts : server_accepts;

        if ((cnx->ack_frequency_sequence_remote != UINT64_MAX) != is_accepting ||
            (peer->ack_frequency_sequence_local != UINT64_MAX) != is_accepting ||
            (is_accepting && cnx->ack_frequency_sequence_remote == peer->ack_frequency_sequence_local &&
                (cnx->ack_gap_remote != peer->ack_gap_local || cnx->ack_delay_remote != peer->ack_frequency_delay_local))) {
            DBG_PRINTF("%s accepts: %d, received seq %" PRIu64 ", gap %" PRIu64 ", delay %" PRIu64 ", sent %" PRIu64 ", %" PRIu64 ", %" PRIu64,
                (i == 0) ? "Client" : "Server", is_accepting, cnx->ack_frequency_sequence_remote, cnx->ack_gap_remote, cnx->ack_delay_remote,
                peer->ack_frequency_sequence_local, peer->ack_gap_local, peer->ack_frequency_delay_local);
            ret = -1;
        }
    }

    /* Without a request from the peer, the client sets the frequency of its own ACKs */
    if (ret == 0 && !client_accepts && test_ctx->cnx_client->ack_gap_remote <= 2) {
        DBG_PRINTF("Client ack gap %" PRIu64 " was not computed locally", test_ctx->cnx_client->ack_gap_remote);
        ret = -1;
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

int ackfrq_unilateral_test(void)
{
    int ret = 0;

    for (int i = 0; ret == 0 && i < 4; i++) {
        if ((ret = ackfrq_unilateral_one(i >> 1, i & 1)) != 0) {
            DBG_PRINTF("Unilateral ack frequency fails, client accepts: %d, server accepts: %d", i >> 1, i & 1);
        }
    }
    return ret;
}

/* The requested ACK gap increases with CWIN, but is only lowered if the new value is at most half the current one. */
typedef struct st_ackfrq_gap_case_t {
    const char* name;
    uint64_t nb_packets; /* CWIN, in packets. The desired gap is one fourth of that, at least 2 */
    uint64_t rtt; /* The desired ACK delay is one fourth of that */
    int is_sent;
    uint64_t expected_gap;
} ackfrq_gap_case_t;

static const ackfrq_gap_case_t ackfrq_gap_cases[] = {
    { "initial", 40, 40000, 1, 10 },
    { "unchanged", 40, 40000, 0, 10 },
    { "small decrease", 24, 40000, 0, 10 },
    { "halved", 20, 40000, 1, 5 },
    { "increase", 24, 40000, 1, 6 },
    { "shorter delay, small decrease", 16, 20000, 1, 6 },
    { "shorter delay, halved", 12, 8000, 1, 3 },
    { "shorter delay, increase", 16, 4000, 1, 4 },
    { "minimum gap", 1, 4000, 1, 2 },
    { "stay at minimum", 1, 4000, 0, 2 }
};

int ackfrq_gap_test(void)
{
    int ret = 0;
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = NULL;

    if (picoquic_test_set_minimal_cnx(&quic, &cnx) != 0) {
        ret = -1;
    }
    else {
        cnx->path[0]->is_ssthresh_initialized = 1;
    }

    for (size_t i = 0; ret == 0 && i < sizeof(ackfrq_gap_cases) / sizeof(ackfrq_gap_case_t); i++) {
        const ackfrq_gap_case_t* test_case = &ackfrq_gap_cases[i];
        uint8_t frame[32];
        uint8_t* bytes;
        int more_data = 0;
        uint64_t expected_seq = cnx->ack_frequency_sequence_local + (test_case->is_sent ? 1 : 0);
        uint64_t type = 0;
        uint64_t seq = 0;
        uint64_t gap = 0;

        cnx->path[0]->cwin = test_case->nb_packets * cnx->path[0]->send_mtu;
        cnx->path[0]->rtt_min = test_case->rtt;
        cnx->path[0]->smoothed_rtt = test_case->rtt;
        cnx->is_ack_frequency_updated = 1;

        bytes = picoquic_format_ack_frequency_frame(cnx, frame, frame + sizeof(frame), &more_data);

        if (bytes == NULL || (bytes > frame) != test_case->is_sent || more_data || cnx->is_ack_frequency_updated ||
            cnx->ack_gap_local != test_case->expected_gap || cnx->ack_frequency_sequence_local != expected_seq) {
            ret = -1;
        }
        else if (test_case->is_sent) {
            const uint8_t* parsed = frame;
            if ((parsed = picoquic_frames_varint_decode(parsed, bytes, &type)) == NULL ||
                (parsed = picoquic_frames_varint_decode(parsed, bytes, &seq)) == NULL ||
                (parsed = picoquic_frames_varint_decode(parsed, bytes, &gap)) == NULL ||
                type != picoquic_frame_type_ack_frequency || seq != expected_seq || gap != test_case->expected_gap) {
                ret = -1;
            }
        }
        if (ret != 0) {
            DBG_PRINTF("Case %s: expected gap %" PRIu64 ", sent: %d, got gap %" PRIu64 ", sent: %d",
                test_case->name, test_case->expected_gap, test_case->is_sent, cnx->ack_gap_local, bytes != NULL && bytes > frame);
        }
    }

    if (cnx != NULL) {
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/* Verify the correction of the RTT samples by the ack delay: the delay is subtracted,
 * but the reported delay cannot bring the RTT below the min RTT. */
typedef struct st_rtt_ack_delay_test_t {
    uint32_t peer_max_ack_delay; /* Transport parameter of the peer */
    uint64_t requested_delay; /* Value sent in an ACK_FREQUENCY frame, 0 if not sent */
    uint64_t rtt; /* Time between sending the packet and receiving the ack */
    uint64_t ack_delay;
    uint64_t expected_sample;
    uint64_t expected_min;
} rtt_ack_delay_test_t;

static const rtt_ack_delay_test_t rtt_ack_delay_cases[] = {
    { 10000, 0, 40000, 5000, 40000, 40000 }, /* First sample: the ack delay is ignored */
    { 10000, 0, 50000, 6000, 44000, 40000 }, /* Above the min RTT after correction */
    { 10000, 0, 46001, 6000, 40001, 40000 }, /* Just above the min RTT */
    { 10000, 0, 46000, 6000, 40000, 40000 }, /* Equal to the min RTT */
    { 10000, 0, 45999, 6000, 40000, 40000 }, /* Just below the min RTT */
    { 10000, 0, 41000, 9000, 40000, 40000 }, /* The peer reports more than the actual delay */
    { 10000, 0, 40000, 6000, 40000, 40000 }, /* No room for correction */
    { 10000, 0, 39000, 6000, 39000, 39000 }, /* The min RTT decreases, without correction */
    { 10000, 0, 45500, 6000, 39500, 39000 }, /* Correction with the new min RTT */
    { 10000, 0, 45000, 0, 45000, 39000 }, /* No ack delay */
    { 10000, 0, 60000, 20000, 50000, 39000 }, /* Limited to the transport parameter of the peer */
    { 25000, 0, 65000, 24000, 41000, 39000 }, /* The peer uses the default limit, larger than the local one */
    { 25000, 0, 80000, 30000, 55000, 39000 }, /* Limited to the default value */
    { 5000, 15000, 60000, 12000, 48000, 39000 }, /* The requested delay is larger than the transport parameter */
    { 5000, 15000, 60000, 20000, 45000, 39000 }, /* Limited to the requested delay */
    { 25000, 10000, 65000, 24000, 41000, 39000 } /* The peer may not have received the request yet */
};

int rtt_ack_delay_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 1000000;
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = NULL;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];

        cnx->cnx_state = picoquic_state_ready;
        /* The local parameter should have no effect */
        cnx->local_parameters.max_ack_delay = 1000;

        for (size_t i = 0; ret == 0 && i < sizeof(rtt_ack_delay_cases) / sizeof(rtt_ack_delay_test_t); i++) {
            const rtt_ack_delay_test_t* test = &rtt_ack_delay_cases[i];

            simulated_time += 100000;
            cnx->remote_parameters.max_ack_delay = test->peer_max_ack_delay;
            if (test->requested_delay > 0) {
                cnx->ack_frequency_delay_max = test->requested_delay;
            }
            picoquic_update_path_rtt(cnx, path_x, picoquic_epoch_1rtt, simulated_time - test->rtt, simulated_time, test->ack_delay, 0);
            if (path_x->rtt_sample != test->expected_sample || path_x->rtt_min != test->expected_min) {
                DBG_PRINTF("Case %zu, sample %" PRIu64 " instead of %" PRIu64 ", min %" PRIu64 " instead of %" PRIu64,
                    i, path_x->rtt_sample, test->expected_sample, path_x->rtt_min, test->expected_min);
                ret = -1;
            }
        }
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/* Verify that the timers use the delay requested in ACK_FREQUENCY frames if it is larger than the transport
 * parameter of the peer. A smaller request only replaces a larger one when the peer acknowledges it. */
typedef struct st_ackfrq_pto_case_t {
    const char* name;
    uint64_t rtt_min; /* If not 0, send a frame. The requested delay is one fourth of that */
    int acked_frame; /* If not -1, index of the frame acknowledged by the peer */
    int is_rtt_updated;
    uint64_t expected_delay;
    uint64_t expected_pto_delay; /* Part of the retransmit timer above the RTT and its variation */
} ackfrq_pto_case_t;

static const ackfrq_pto_case_t ackfrq_pto_cases[] = {
    { "transport parameter", 0, -1, 1, 5000, 5000 },
    { "larger delay in flight", 40000, -1, 0, 10000, 10000 },
    { "larger delay acknowledged", 0, 0, 1, 10000, 10000 },
    { "smaller delay in flight", 8000, -1, 1, 10000, 10000 },
    { "smaller delay acknowledged", 0, 1, 1, 5000, 5000 },
    { "first of two frames", 32000, -1, 0, 8000, 8000 },
    { "second of two frames", 24000, -1, 0, 8000, 8000 },
    { "only the first is acknowledged", 0, 2, 1, 8000, 8000 },
    { "the second is acknowledged", 0, 3, 1, 6000, 6000 },
    { "late acknowledgement of the first", 0, 2, 1, 6000, 6000 }
};

int ackfrq_pto_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 1000000;
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = NULL;
    uint8_t frames[4][32];
    size_t frame_length[4] = { 0, 0, 0, 0 };
    int nb_frames = 0;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        cnx->cnx_state = picoquic_state_ready;
        cnx->remote_parameters.max_ack_delay = 5000;
        cnx->remote_parameters.min_ack_delay = 1000;
    }

    for (size_t i = 0; ret == 0 && i < sizeof(ackfrq_pto_cases) / sizeof(ackfrq_pto_case_t); i++) {
        const ackfrq_pto_case_t* test_case = &ackfrq_pto_cases[i];
        picoquic_path_t* path_x = cnx->path[0];

        if (test_case->rtt_min > 0) {
            int more_data = 0;
            uint64_t rtt_min = path_x->rtt_min;
            uint8_t* bytes;

            path_x->rtt_min = test_case->rtt_min;
            bytes = picoquic_format_ack_frequency_frame(cnx, frames[nb_frames], frames[nb_frames] + sizeof(frames[nb_frames]), &more_data);
            path_x->rtt_min = rtt_min;
            if (bytes == NULL || bytes == frames[nb_frames]) {
                DBG_PRINTF("Case %s, no frame sent", test_case->name);
                ret = -1;
                break;
            }
            frame_length[nb_frames] = bytes - frames[nb_frames];
            nb_frames++;
        }
        if (test_case->acked_frame >= 0) {
            picoquic_packet_t packet = { 0 };

            packet.ptype = picoquic_packet_1rtt_protected;
            packet.send_path = path_x;
            packet.length = frame_length[test_case->acked_frame];
            memcpy(packet.bytes, frames[test_case->acked_frame], packet.length);
            picoquic_process_ack_of_frames(cnx, &packet, 0);
        }
        if (test_case->is_rtt_updated) {
            simulated_time += 100000;
            picoquic_update_path_rtt(cnx, path_x, picoquic_epoch_1rtt, simulated_time - 40000, simulated_time, 0, 0);
        }
        if (picoquic_peer_max_ack_delay(cnx) != test_case->expected_delay ||
            path_x->retransmit_timer != path_x->smoothed_rtt + 3 * path_x->rtt_variant + test_case->expected_pto_delay) {
            DBG_PRINTF("Case %s, delay %" PRIu64 " instead of %" PRIu64 ", timer %" PRIu64 ", RTT %" PRIu64 ", variant %" PRIu64,
                test_case->name, picoquic_peer_max_ack_delay(cnx), test_case->expected_delay,
                path_x->retransmit_timer, path_x->smoothed_rtt, path_x->rtt_variant);
            ret = -1;
        }
    }

    if (cnx != NULL) {
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/* Verify that isolated packets are not repeated if the peer announces a small max_ack_delay, but is asked for a larger one. */
int ackfrq_idle_pto_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_connection_id_t initial_cid = { {0xac, 0xf9, 1, 0, 0, 0, 0, 0}, 8 };
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_tp_t server_parameters;
    uint8_t data[100] = { 0 };
    int ret = tls_api_one_scenario_init_ex(&test_ctx, &simulated_time, PICOQUIC_INTERNAL_TEST_VERSION_1, NULL, NULL, &initial_cid);

    if (ret == 0) {
        picoquic_init_transport_parameters(&server_parameters);
        server_parameters.min_ack_delay = PICOQUIC_ACK_DELAY_MIN;
        server_parameters.max_ack_delay = PICOQUIC_ACK_DELAY_MIN;
        test_ctx->c_to_s_link->microsec_latency = 20000;
        test_ctx->s_to_c_link->microsec_latency = 20000;
        if ((ret = picoquic_set_default_tp(test_ctx->qserver, &server_parameters)) == 0) {
            ret = picoquic_start_client_cnx(test_ctx->cnx_client);
        }
    }
    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }
    /* Isolated packets, acknowledged after the requested delay */
    for (int i = 0; ret == 0 && i < 300; i++) {
        if ((ret = picoquic_add_to_stream(test_ctx->cnx_client, 0, data, sizeof(data), 0)) == 0) {
            ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, 200000);
        }
    }
    if (ret == 0 && (test_ctx->cnx_client->ack_frequency_delay_local <= test_ctx->cnx_client->remote_parameters.max_ack_delay ||
        test_ctx->cnx_client->nb_retransmission_total != 0)) {
        DBG_PRINTF("Requested delay %" PRIu64 ", transport parameter %" PRIu64 ", repeats %" PRIu64 ", spurious %" PRIu64,
            test_ctx->cnx_client->ack_frequency_delay_local, (uint64_t)test_ctx->cnx_client->remote_parameters.max_ack_delay,
            test_ctx->cnx_client->nb_retransmission_total, test_ctx->cnx_client->nb_spurious);
        ret = -1;
    }
    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}
