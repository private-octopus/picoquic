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


    /* TODO: verify that the ack frequency option is negotiated */
    if (ret == 0 && !test_ctx->cnx_client->is_ack_frequency_negotiated){
        DBG_PRINTF("%s", "Ack Frequency not negotiated at client");
        ret = -1;
    }

    if (ret == 0 && !test_ctx->cnx_server->is_ack_frequency_negotiated) {
        DBG_PRINTF("%s", "Ack Frequency not negotiated at server");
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
        cnx->is_ack_frequency_negotiated = 1;
        cnx->path[0]->rtt_min = 20000;
        cnx->path[0]->smoothed_rtt = 40000;
        /* ACK transmission time = 115 bytes / 2000 B/s = 57.5 ms */
        cnx->path[0]->receive_rate_max = 2000;

        picoquic_compute_ack_gap_and_delay(cnx, cnx->path[0]->rtt_min, remote_min_ack_delay,
            cnx->path[0]->peak_bandwidth_estimate, &ack_gap, &ack_delay_max);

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
        cnx->is_ack_frequency_negotiated = 1;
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

/* The min_ack_delay transport parameter is a unilateral indication of support.
 * If the client sent it and the server did not, the server may still send
 * ACK_FREQUENCY and IMMEDIATE_ACK frames. Verify that the client accepts them,
 * and that the requested values are not replaced by locally computed ones.
 */
int ackfrq_unilateral_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    const uint64_t requested_gap = 7;
    const uint64_t requested_delay = 7777;
    picoquic_connection_id_t initial_cid = { {0xac, 0xf8, 0x01, 0, 0, 0, 0, 0}, 8 };
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_tp_t server_parameters;
    int ret = 0;

    memset(&server_parameters, 0, sizeof(picoquic_tp_t));
    picoquic_init_transport_parameters(&server_parameters);
    server_parameters.min_ack_delay = 0;

    ret = tls_api_one_scenario_init_ex(&test_ctx, &simulated_time, PICOQUIC_INTERNAL_TEST_VERSION_1, NULL, &server_parameters, &initial_cid);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    if (ret == 0) {
        ret = picoquic_start_client_cnx(test_ctx->cnx_client);
    }

    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }

    if (ret == 0) {
        ret = wait_client_connection_ready(test_ctx, &simulated_time);
    }

    if (ret == 0 && (test_ctx->cnx_client->local_parameters.min_ack_delay == 0 ||
        test_ctx->cnx_client->remote_parameters.min_ack_delay != 0)) {
        DBG_PRINTF("%s", "Expected min_ack_delay from the client only");
        ret = -1;
    }

    /* Send the frames from the server. Picoquic would not do that by itself, so queue them explicitly */
    if (ret == 0) {
        uint8_t frames[64];
        uint8_t* bytes_max = frames + sizeof(frames);
        uint8_t* bytes = frames;
        int more_data = 0;

        if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, picoquic_frame_type_ack_frequency)) == NULL ||
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, 0)) == NULL ||
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, requested_gap)) == NULL ||
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, requested_delay)) == NULL ||
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, 1)) == NULL) {
            ret = -1;
        }
        else {
            ret = picoquic_queue_misc_frame(test_ctx->cnx_server, frames, bytes - frames, 0,
                picoquic_packet_context_application);
        }
        if (ret == 0) {
            bytes = picoquic_format_immediate_ack_frame(frames, bytes_max, &more_data);
            ret = picoquic_queue_misc_frame(test_ctx->cnx_server, frames, bytes - frames, 0,
                picoquic_packet_context_application);
        }
    }

    /* Receive enough data for the client to update its RTT and receive rate estimates */
    if (ret == 0) {
        ret = test_api_init_send_recv_scenario(test_ctx, test_scenario_ackfrq, sizeof(test_scenario_ackfrq));
    }

    if (ret == 0) {
        ret = tls_api_data_sending_loop(test_ctx, &loss_mask, &simulated_time, 0);
    }

    if (ret == 0 && (test_ctx->cnx_client->cnx_state != picoquic_state_ready ||
        test_ctx->cnx_server->cnx_state != picoquic_state_ready)) {
        DBG_PRINTF("Connection closed, client error 0x%" PRIx64, test_ctx->cnx_client->local_error);
        ret = -1;
    }

    if (ret == 0 && (test_ctx->cnx_client->ack_gap_remote != requested_gap ||
        test_ctx->cnx_client->ack_delay_remote != requested_delay)) {
        DBG_PRINTF("Expected gap %" PRIu64 ", delay %" PRIu64 ", got %" PRIu64 ", %" PRIu64,
            requested_gap, requested_delay,
            test_ctx->cnx_client->ack_gap_remote, test_ctx->cnx_client->ack_delay_remote);
        ret = -1;
    }

    /* The server did not ask for ACK_FREQUENCY frames, so the client must not send any */
    if (ret == 0 && test_ctx->cnx_client->ack_frequency_sequence_local != UINT64_MAX) {
        DBG_PRINTF("%s", "Client sent ACK_FREQUENCY to a server that did not support it");
        ret = -1;
    }

    if (ret == 0) {
        ret = tls_api_one_scenario_body_verify(test_ctx, &simulated_time, 2000000);
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }

    return ret;
}
