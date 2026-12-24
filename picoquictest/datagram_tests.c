/*
* Author: Christian Huitema
* Copyright (c) 2021, Private Octopus, Inc.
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

/*
* Datagram communication tests.
*/


#include "picoquic_internal.h"
#include "picoquic_utils.h"
#include "tls_api.h"
#include "picoquictest_internal.h"
#ifdef _WINDOWS
#include "wincompat.h"
#pragma warning(disable:4204)
#endif
#include <picotls.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "picoquic_qlog.h"
#include "picoquictest.h"
#include "picoquic_bbr.h"
/*
 * Test whether datagrams are sent and received properly
 */


uint64_t test_datagram_next_time_ready(test_datagram_send_recv_ctx_t* dg_ctx)
{
    uint64_t next_time = 0;

    for (int client_mode = 0; client_mode < 2; client_mode++) {
        if (!dg_ctx->is_ready[client_mode] && dg_ctx->dg_sent[client_mode] < dg_ctx->dg_target[client_mode]
            && (dg_ctx->next_gen_time[client_mode] < next_time || next_time == 0)) {
            next_time = dg_ctx->next_gen_time[client_mode];
        }
    }
    return next_time;
}

int test_datagram_check_ready(test_datagram_send_recv_ctx_t* dg_ctx, int client_mode, uint64_t current_time)
{
    if (!dg_ctx->is_ready[client_mode] && dg_ctx->dg_sent[client_mode] < dg_ctx->dg_target[client_mode] &&
        current_time >= dg_ctx->next_gen_time[client_mode]) {
        dg_ctx->is_ready[client_mode] = 1;
        dg_ctx->dg_time_ready[client_mode] = current_time;
    }
    return dg_ctx->is_ready[client_mode];
}

int test_datagram_send(picoquic_cnx_t* cnx, uint64_t unique_path_id,
    uint8_t* bytes, size_t length, void* datagram_ctx)
{
    int ret = 0;
    int skipping = 0;
    int is_active = 1;
    size_t available = 0;
    test_datagram_send_recv_ctx_t* dg_ctx = datagram_ctx;
    uint64_t current_time = picoquic_get_quic_time(picoquic_get_quic_ctx(cnx));

    if (!cnx->client_mode && length > dg_ctx->dg_max_size) {
        ret = -1;
    }
    else if (length < 24) {
        ret = 0;
    }
    else if (dg_ctx->do_skip_test[cnx->client_mode] && !dg_ctx->is_skipping[cnx->client_mode]){
        dg_ctx->is_skipping[cnx->client_mode] = 1;
        skipping = 1;
        if (dg_ctx->use_extended_provider_api) {
            is_active = test_datagram_check_ready(dg_ctx, cnx->client_mode, current_time);
            (void)picoquic_provide_datagram_buffer_ex(bytes, 0, (is_active && !dg_ctx->one_datagram_per_packet));
        }
    }
    else if (!dg_ctx->is_ready[cnx->client_mode] || (dg_ctx->test_affinity && unique_path_id != 0)) {
        /* Datagram callback when the client was not ready. */
        is_active = 0;
        (void)picoquic_provide_datagram_buffer_ex(bytes, 0, (picoquic_datagram_active_enum)0);
    }
    else {
        uint8_t* buffer = NULL;

        dg_ctx->is_skipping[cnx->client_mode] = 0;
        available = length - (size_t)(dg_ctx->dg_sent[cnx->client_mode]%6) - 8;

        if (dg_ctx->dg_small_size > 0){
            if (available >= dg_ctx->dg_small_size) {
                available = dg_ctx->dg_small_size;
            }
            else {
                available = 0;
            }
        }
        if (dg_ctx->use_extended_provider_api) {
            picoquic_datagram_active_enum is_active = picoquic_datagram_active_any_path;
            if (dg_ctx->test_affinity) {
                is_active = picoquic_datagram_active_this_path_only;
            }
            is_active &= !dg_ctx->one_datagram_per_packet;
            buffer = picoquic_provide_datagram_buffer_ex(bytes, available, is_active);
            dg_ctx->is_ready[cnx->client_mode] = is_active;
        }
        else {
            buffer = picoquic_provide_datagram_buffer(bytes, available);
        }
        if (buffer != NULL) {
            uint8_t* buffer_bytes;
            uint64_t send_time = (dg_ctx->dg_sent[cnx->client_mode] == 0) ? current_time : dg_ctx->dg_time_ready[cnx->client_mode];
            dg_ctx->dg_sent[cnx->client_mode]++;

            if ((buffer_bytes = picoquic_frames_uint64_encode(buffer, buffer + available,
                dg_ctx->dg_sent[cnx->client_mode])) == NULL ||
                (buffer_bytes = picoquic_frames_uint64_encode(buffer_bytes, buffer + available,
                    send_time)) == NULL) {
                ret = -1;
            }
            else {
                memset(buffer_bytes, 'd', available - (buffer_bytes - buffer));
                if (dg_ctx->batch_size[cnx->client_mode] == 0 ||
                    (dg_ctx->dg_sent[cnx->client_mode] % dg_ctx->batch_size[cnx->client_mode]) == 0) {
                    dg_ctx->next_gen_time[cnx->client_mode] += dg_ctx->send_delay;
                    dg_ctx->is_ready[cnx->client_mode] = 0;
                }
            }
        }
        else {
            ret = -1;
        }
    }

    if (ret == 0 && !skipping && !dg_ctx->use_extended_provider_api) {
        (void)test_datagram_check_ready(dg_ctx, cnx->client_mode, current_time);
        if (dg_ctx->test_affinity) {
            picoquic_mark_datagram_ready_path(cnx, 0, dg_ctx->is_ready[cnx->client_mode]);
        }
        else {
            picoquic_mark_datagram_ready(cnx, dg_ctx->is_ready[cnx->client_mode]);
        }
    }
    return ret;
}

int test_datagram_recv(picoquic_cnx_t* cnx, uint64_t unique_path_id,
    uint8_t* bytes, size_t length, void* datagram_ctx)
{
    test_datagram_send_recv_ctx_t* dg_ctx = datagram_ctx;
    dg_ctx->dg_recv[cnx->client_mode] += 1;

    if (length > 16) {
        uint64_t current_time = picoquic_get_quic_time(picoquic_get_quic_ctx(cnx));
        const uint8_t* dg_bytes;
        uint64_t time_sent;
        uint64_t number_sent;

        if (unique_path_id == 0) {
            dg_ctx->nb_recv_path_0[cnx->client_mode] += 1;
        }
        else {
            dg_ctx->nb_recv_path_other[cnx->client_mode] += 1;
        }

        if ((dg_bytes = picoquic_frames_uint64_decode(bytes, bytes + length, &number_sent)) != NULL &&
            (dg_bytes = picoquic_frames_uint64_decode(dg_bytes, bytes + length, &time_sent)) != NULL &&
             time_sent <= current_time ) {
            uint64_t latency = current_time - time_sent;
            
            if (latency > dg_ctx->dg_latency_max[cnx->client_mode]) {
                dg_ctx->dg_latency_max[cnx->client_mode] = latency;
            }
            if (number_sent >= dg_ctx->dg_received_last[cnx->client_mode]) {
                dg_ctx->dg_received_last[cnx->client_mode] = number_sent;
            }
            else {
                uint64_t number_delta = dg_ctx->dg_received_last[cnx->client_mode] - number_sent;
                if (number_delta > dg_ctx->dg_number_delta_max[cnx->client_mode]) {
                    dg_ctx->dg_number_delta_max[cnx->client_mode] = number_sent;
                }
            }
        }
    }
    return 0;
}

int test_datagram_ack(picoquic_cnx_t* cnx,
    picoquic_call_back_event_t d_event, uint8_t* UNUSED(bytes), size_t UNUSED(length), uint64_t UNUSED(sent_time), void* datagram_ctx)
{
    int ret = 0;
    test_datagram_send_recv_ctx_t* dg_ctx = datagram_ctx;
    switch (d_event) {
    case picoquic_callback_datagram_acked:
        dg_ctx->dg_acked[cnx->client_mode] += 1;
        break;
    case picoquic_callback_datagram_lost:
        dg_ctx->dg_nacked[cnx->client_mode] += 1;
        break;
    case picoquic_callback_datagram_spurious:
        dg_ctx->dg_spurious[cnx->client_mode] += 1;
        break;
    default:
        ret = -1;
        break;
    }
    return ret;
}

static void test_datagram_monitor_app_limited_samples(
    test_datagram_send_recv_ctx_t* dg_ctx, picoquic_cnx_t* cnx)
{
    if (cnx != NULL && cnx->path[0] != NULL) {
        int side = cnx->client_mode;
        picoquic_path_t* path_x = cnx->path[0];

        if (path_x->delivered_last != 0 &&
            path_x->delivered_last != dg_ctx->last_bw_sample_delivered[side]) {
            dg_ctx->last_bw_sample_delivered[side] = path_x->delivered_last;
            dg_ctx->nb_bw_samples[side]++;
            if (path_x->last_bw_estimate_path_limited) {
                dg_ctx->nb_app_limited_bw_samples[side]++;
            }
        }
    }
}


/* Datagram too long tests.
* we want to test what happens if the application uses the "queue" API
* to queue datagrams that are too long. We need to test several conditions:
*
* - max packet size -- should be rejected immediately
* - more than MTU+29 -- should be rejected immediately
* - faking it: set the MTU larger than necessary to bypass the test,
*   then reset it. Datagram should be deleted in the send loop
*   and the send loop should proceed.
* - exactly + 29 -- should be accepted and should succeed
*/

int test_datagram_too_long(picoquic_cnx_t* cnx)
{
    int ret = 0;
    int q_ret = 0;
    uint8_t buffer[PICOQUIC_MAX_PACKET_SIZE];
    size_t pmtu = cnx->path[0]->send_mtu;

    memset(buffer, 0xda, PICOQUIC_MAX_PACKET_SIZE);
    if ((q_ret = picoquic_queue_datagram_frame(cnx, PICOQUIC_MAX_PACKET_SIZE, buffer)) == 0) {
        DBG_PRINTF("Submit packet of size %d is accepted, ret = %x", PICOQUIC_MAX_PACKET_SIZE, q_ret);
        ret = -1;
    }

    if (ret == 0) {
        memset(buffer, 0xdb, PICOQUIC_MAX_PACKET_SIZE);
        if ((q_ret = picoquic_queue_datagram_frame(cnx, pmtu, buffer)) == 0) {
            DBG_PRINTF("Submit packet of size %d is accepted, ret = %x", pmtu, q_ret);
            ret = -1;
        }
    }

    if (ret == 0) {
        memset(buffer, 0xdc, PICOQUIC_MAX_PACKET_SIZE);
        if ((q_ret = picoquic_queue_datagram_frame(cnx, pmtu - 20 - cnx->quic->local_cnxid_length, buffer)) == 0) {
            DBG_PRINTF("Submit packet of size %d is accepted, ret = %x", pmtu - 28, q_ret);
            ret = -1;
        }
    }

    if (ret == 0) {
        memset(buffer, 0xdd, PICOQUIC_MAX_PACKET_SIZE);
        cnx->path[0]->send_mtu = 1500;
        if ((q_ret = picoquic_queue_datagram_frame(cnx, 1450, buffer)) != 0) {
            DBG_PRINTF("Submit packet of size %d is not accepted, ret = %x", 1450, q_ret);
            ret = -1;
        }
        cnx->path[0]->send_mtu = pmtu;
    }

    if (ret == 0) {
        size_t dg_overhead = 1 + cnx->quic->local_cnxid_length + 1 + 1 + 16;
        memset(buffer, 0xde, PICOQUIC_MAX_PACKET_SIZE);
        cnx->path[0]->send_mtu = 1500;
        if ((q_ret = picoquic_queue_datagram_frame(cnx, pmtu - dg_overhead, buffer)) != 0) {
            DBG_PRINTF("Submit packet of size %d is not accepted, ret = %x", pmtu - dg_overhead, q_ret);
            ret = -1;
        }
        cnx->path[0]->send_mtu = pmtu;
    }

    if (ret == 0) {
        size_t dg_overhead = 1 + cnx->quic->local_cnxid_length + 1 + 1 + 16;
        memset(buffer, 0xde, PICOQUIC_MAX_PACKET_SIZE);
        cnx->path[0]->send_mtu = 1500;
        if ((q_ret = picoquic_queue_datagram_frame(cnx, pmtu - dg_overhead - 1, buffer)) != 0) {
            DBG_PRINTF("Submit packet of size %d is not accepted, ret = %x", pmtu - dg_overhead - 1, q_ret);
            ret = -1;
        }
        cnx->path[0]->send_mtu = pmtu;
    }

    if (ret == 0) {
        size_t dg_overhead = 1 + cnx->quic->local_cnxid_length + 4 + 1 + 16;
        if ((q_ret = picoquic_queue_datagram_frame(cnx, pmtu - dg_overhead - 1, buffer)) != 0) {
            DBG_PRINTF("Submit packet of size %d is not accepted, ret = %x", pmtu - dg_overhead - 1, q_ret);
        }
        cnx->path[0]->send_mtu = pmtu;
    }

    return ret;
}

int datagram_test_one(uint8_t test_id, test_datagram_send_recv_ctx_t *dg_ctx, uint64_t loss_mask_init)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t all_sent_time = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_connection_id_t initial_cid = { {0xda, 0xda, 0x01, 0, 0, 0, 0, 0}, 8 };
    picoquic_congestion_algorithm_t* ccalgo = picoquic_bbr_algorithm;
    /* picoquic_tp_t server_parameters; */
    picoquic_tp_t client_parameters;
    int nb_trials = 0;
    int nb_inactive = 0;
    int ret;
    int wifi_todo = dg_ctx->test_wifi;
    uint64_t wifi_test_time = 1000000;
    uint64_t wifi_interval = 250000;
    int nb_trial_max = (dg_ctx->nb_trials_max == 0) ? 2048 : dg_ctx->nb_trials_max;


    initial_cid.id[3] = test_id;

    ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0,
        &initial_cid);
    
    if (ret == 0) {
        /* Set the test contexts for sending and receiving datagrams */
        test_ctx->datagram_ctx = dg_ctx;
        test_ctx->datagram_recv_fn = test_datagram_recv;
        test_ctx->datagram_send_fn = test_datagram_send;
        test_ctx->datagram_ack_fn = test_datagram_ack;
        /* Set the congestion control  */
        picoquic_set_default_congestion_algorithm(test_ctx->qserver, ccalgo);
        picoquic_set_congestion_algorithm(test_ctx->cnx_client, ccalgo);
        /* request logs */
        test_ctx->qserver->use_long_log = 1;
        picoquic_set_qlog(test_ctx->qserver, ".");
        test_ctx->qclient->use_long_log = 1;
        picoquic_set_qlog(test_ctx->qclient, ".");
        /* set latency to non default, if desired */
        if (dg_ctx->link_latency != 0) {
            test_ctx->c_to_s_link->microsec_latency = dg_ctx->link_latency;
            test_ctx->s_to_c_link->microsec_latency = dg_ctx->link_latency;
        }
        if (dg_ctx->picosec_per_byte != 0) {
            test_ctx->c_to_s_link->picosec_per_byte = dg_ctx->picosec_per_byte;
            test_ctx->s_to_c_link->picosec_per_byte = dg_ctx->picosec_per_byte;
        }
        /* Set parameters */
        picoquic_init_transport_parameters(&client_parameters);
        client_parameters.max_datagram_frame_size = dg_ctx->dg_max_size;
        picoquic_set_transport_parameters(test_ctx->cnx_client, &client_parameters);
        ret = picoquic_start_client_cnx(test_ctx->cnx_client);
    }

    if (ret == 0) {
        /* Perform a connection loop to verify it goes OK 
         * If testing WiFi spike, set the queue delay max to a high value.
         */
        ret = tls_api_connection_loop(test_ctx, &loss_mask,
            2 * test_ctx->c_to_s_link->microsec_latency + 
            (dg_ctx->test_wifi)?275000:0, &simulated_time);

        if (ret != 0)
        {
            DBG_PRINTF("Connection loop returns %d\n", ret);
        }
        else {
            /* Verify datagrams are negotiated */
            if (test_ctx->cnx_client->remote_parameters.max_datagram_frame_size != PICOQUIC_MAX_PACKET_SIZE ||
                test_ctx->cnx_server->remote_parameters.max_datagram_frame_size != dg_ctx->dg_max_size) {
                DBG_PRINTF("Datagram size badly negotiated: %zu, %zu",
                    test_ctx->cnx_client->remote_parameters.max_datagram_frame_size,
                    test_ctx->cnx_server->remote_parameters.max_datagram_frame_size);
                ret = -1;
            }
        }
    }

    if (ret == 0 && dg_ctx->test_too_long) {
        ret = test_datagram_too_long(test_ctx->cnx_client);
    }

    /* Mark that datagrams are ready */
    if (ret == 0) {
        picoquic_mark_datagram_ready(test_ctx->cnx_client, 1);
        picoquic_mark_datagram_ready(test_ctx->cnx_server, 1);
        dg_ctx->is_ready[0] = 1;
        dg_ctx->is_ready[1] = 1;
        dg_ctx->dg_time_ready[0] = simulated_time;
        dg_ctx->dg_time_ready[1] = simulated_time;
    }

    /* Set the loss mask */
    if (ret == 0) {
        loss_mask = loss_mask_init;
    }

    /* Send datagrams for specified time */
    while (ret == 0 && nb_trials < nb_trial_max && nb_inactive < 16) {
        int was_active = 0;
        uint64_t time_out = test_datagram_next_time_ready(dg_ctx);

        nb_trials++;

        if (wifi_todo) {
            if (simulated_time >= wifi_test_time) {
                uint64_t resume_time = simulated_time + wifi_interval;
                picoquic_test_simlink_suspend(test_ctx->c_to_s_link, resume_time, 0);
                picoquic_test_simlink_suspend(test_ctx->s_to_c_link, resume_time, 1);
                wifi_todo = 0;
            }
            else if (time_out > wifi_test_time) {
                time_out = wifi_test_time;
            }
        }

        ret = tls_api_one_sim_round(test_ctx, &simulated_time, time_out, &was_active);

        test_datagram_monitor_app_limited_samples(dg_ctx, test_ctx->cnx_client);
        test_datagram_monitor_app_limited_samples(dg_ctx, test_ctx->cnx_server);

        if (was_active) {
            nb_inactive = 0;
        }
        else {
            nb_inactive++;
        }
        if (dg_ctx->dg_recv[0] == dg_ctx->dg_target[1] &&
            dg_ctx->dg_recv[1] == dg_ctx->dg_target[0] &&
            test_ctx->cnx_client->first_datagram == NULL) {
            break;
        }
        else if ((loss_mask_init != 0 || dg_ctx->test_wifi != 0) &&
            dg_ctx->dg_sent[0] == dg_ctx->dg_target[0] &&
            dg_ctx->dg_sent[1] == dg_ctx->dg_target[1]) {
            if (all_sent_time == 0) {
                /* Queue a Ping frame to trigger acks */
                uint8_t ping_frame[] = { picoquic_frame_type_ping };
                picoquic_queue_misc_frame(test_ctx->cnx_client, ping_frame, sizeof(ping_frame), 0,
                    picoquic_packet_context_application);
                picoquic_queue_misc_frame(test_ctx->cnx_server, ping_frame, sizeof(ping_frame), 0,
                    picoquic_packet_context_application);
                loss_mask = 0;
                all_sent_time = simulated_time;
            }
            else if (picoquic_is_cnx_backlog_empty(test_ctx->cnx_server)  &&
                picoquic_is_cnx_backlog_empty(test_ctx->cnx_client) &&
                test_ctx->cnx_client->first_datagram == NULL)
            {
                break;
            }
        }
        /* Simulate wake up when data is ready for real time operation */
        if (!dg_ctx->is_ready[0] && test_datagram_check_ready(dg_ctx, 0, simulated_time)) {
            picoquic_mark_datagram_ready(test_ctx->cnx_server, 1);
        }
        if (!dg_ctx->is_ready[1] && test_datagram_check_ready(dg_ctx, 1, simulated_time)) {
            picoquic_mark_datagram_ready(test_ctx->cnx_client, 1);
        }

        if ((dg_ctx->is_ready[0] && !test_ctx->cnx_server->is_datagram_ready) ||
            (dg_ctx->is_ready[1] && !test_ctx->cnx_client->is_datagram_ready))
        {
            DBG_PRINTF("%s", "Datagram ready out of synch!");
        }
    }

    if (ret == 0) {
        if (loss_mask_init == 0  ||
            (dg_ctx->dg_recv[0] == dg_ctx->dg_target[1] &&
                dg_ctx->dg_recv[1] == dg_ctx->dg_target[0])) {
            /* Verify datagrams have been received */
            if (dg_ctx->dg_recv[0] != dg_ctx->dg_target[1] ||
                dg_ctx->dg_recv[1] != dg_ctx->dg_target[0]) {
                DBG_PRINTF("Did not receive expected datagrams after %d trials, %d inactive",
                    nb_trials, nb_inactive);
                for (int i = 0; i < 2; i++) {
                    DBG_PRINTF("dg_target[%d]=%d, dg_sent[%d]=%d, dg_recv[%d]=%d",
                        i, dg_ctx->dg_target[i], i, dg_ctx->dg_sent[i], 1 - i, dg_ctx->dg_recv[1 - i]);
                }
                ret = -1;
            }
            /* Verify that all NACK are counted spurious */
            if (ret == 0 && (
                dg_ctx->dg_nacked[0] != dg_ctx->dg_spurious[0] ||
                dg_ctx->dg_nacked[1] != dg_ctx->dg_spurious[1])) {
                for (int i = 0; i < 2; i++) {
                    DBG_PRINTF("dg_nacked[%d]=%d != dg_spurious[%d]=%d",
                        i, dg_ctx->dg_nacked[i], i, dg_ctx->dg_spurious[i]);
                    DBG_PRINTF("dg_nacked[%d]=%d != dg_spurious[%d]=%d",
                        i, dg_ctx->dg_nacked[i], i, dg_ctx->dg_spurious[i]);
                }
                ret = -1;
            }
            /* Verify that the number of packets is as expected */
            if (ret == 0 && dg_ctx->max_packets_received > 0) {
                if (test_ctx->cnx_client->nb_packets_received > (uint64_t)dg_ctx->max_packets_received) {
                    DBG_PRINTF("Expected at most %d packets for %d datagrams, batch by %d, got %d",
                        dg_ctx->max_packets_received, dg_ctx->dg_recv[1], dg_ctx->batch_size[0], (int)test_ctx->cnx_client->nb_packets_received);
                    ret = -1;
                }
            }

            if (ret == 0 && dg_ctx->duration_max > 0 && dg_ctx->duration_max < simulated_time) {
                DBG_PRINTF("Expected test complete in %" PRIu64 ", but simulation lasted until %" PRIu64,
                    dg_ctx->duration_max, simulated_time);
                ret = -1;

            }
        }
        else {
            /* In a loss test, check that ACK and NACK are as expected */
            if (dg_ctx->dg_recv[0] != (dg_ctx->dg_acked[1] + dg_ctx->dg_spurious[1]) ||
                dg_ctx->dg_recv[1] != (dg_ctx->dg_acked[0] + dg_ctx->dg_spurious[0])) {
                DBG_PRINTF("Did not receive expected datagrams ACKs after %d trials, %d inactive",
                    nb_trials, nb_inactive);
                for (int i = 0; i < 2; i++) {
                    DBG_PRINTF("dg_recv[%d]=%d, dg_acked[%d]=%d, dg_spurious[%d]=%d",
                        i, dg_ctx->dg_recv[i], 1 - i, dg_ctx->dg_acked[1 - i], 1 - i, dg_ctx->dg_spurious[1 - i]);
                }
                ret = -1;
            }

            if (ret == 0) {
                if (dg_ctx->dg_recv[0] + dg_ctx->dg_nacked[1] - dg_ctx->dg_spurious[1] != dg_ctx->dg_sent[1] ||
                    dg_ctx->dg_recv[1] + dg_ctx->dg_nacked[0] - dg_ctx->dg_spurious[0] != dg_ctx->dg_sent[0]) {
                    DBG_PRINTF("Did not receive expected datagrams NACKs after %d trials, %d inactive",
                        nb_trials, nb_inactive);
                    for (int i = 0; i < 2; i++) {
                        DBG_PRINTF("dg_recv[%d]=%d, dg_nacked[%d]=%d, dg_spurious[%d]=%d, dg_sent[%d]=%d",
                            i, dg_ctx->dg_recv[i], 1 - i, dg_ctx->dg_acked[1 - i],
                            1 - i, dg_ctx->dg_spurious[1 - i], 1 - i, dg_ctx->dg_sent[1 - i]);
                    }
                    ret = -1;
                }
            }
        }
        for (int i = 0; ret == 0 && i < 2; i++) {
            if (dg_ctx->dg_latency_target[i] > 0 &&
                dg_ctx->dg_latency_max[i] > dg_ctx->dg_latency_target[i]) {
                DBG_PRINTF("latency max[%d]=%" PRIu64 ", latency target[%d] = %" PRIu64,
                    i, dg_ctx->dg_latency_max[i], i, dg_ctx->dg_latency_target[i]);
                ret = -1;
            }
            if (dg_ctx->dg_number_delta_max[i] > dg_ctx->dg_number_delta_target[i]) {
                DBG_PRINTF("delta number max[%d]=%" PRIu64 ", delta number max[%d] = %" PRIu64,
                    i, dg_ctx->dg_number_delta_max[i], i, dg_ctx->dg_number_delta_target[i]);
            }
        }

        if (ret == 0 && dg_ctx->min_bw_samples != 0) {
            uint64_t nb_bw_samples = dg_ctx->nb_bw_samples[0] + dg_ctx->nb_bw_samples[1];

            if (nb_bw_samples < dg_ctx->min_bw_samples) {
                DBG_PRINTF("Datagram bw samples %" PRIu64 " instead of %" PRIu64,
                    nb_bw_samples, dg_ctx->min_bw_samples);
                ret = -1;
            }
        }

        if (ret == 0 && dg_ctx->min_app_limited_bw_samples != 0) {
            uint64_t nb_app_limited_bw_samples =
                dg_ctx->nb_app_limited_bw_samples[0] + dg_ctx->nb_app_limited_bw_samples[1];

            if (nb_app_limited_bw_samples < dg_ctx->min_app_limited_bw_samples) {
                DBG_PRINTF("Datagram app-limited bw samples %" PRIu64 " instead of %" PRIu64,
                    nb_app_limited_bw_samples, dg_ctx->min_app_limited_bw_samples);
                ret = -1;
            }
        }
    }

    /* And then free the resource */

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

int datagram_test(void)
{
    test_datagram_send_recv_ctx_t dg_ctx = { 0 };
    dg_ctx.dg_max_size = PICOQUIC_MAX_PACKET_SIZE;
    dg_ctx.dg_target[0] = 5;
    dg_ctx.dg_target[1] = 5;

    return datagram_test_one(1, &dg_ctx, 0);
}

int datagram_rt_test(void)
{
    test_datagram_send_recv_ctx_t dg_ctx = { 0 };
    dg_ctx.dg_max_size = PICOQUIC_MAX_PACKET_SIZE;
    dg_ctx.dg_target[0] = 100;
    dg_ctx.dg_target[1] = 100;
    dg_ctx.send_delay = 20000;
    dg_ctx.next_gen_time[0] = 100000;
    dg_ctx.next_gen_time[1] = 100000;
    dg_ctx.dg_latency_target[0] = 18000;
    dg_ctx.dg_latency_target[1] = 18000;

    return datagram_test_one(2, &dg_ctx, 0);
}

int datagram_rt_skip_test(void)
{
    test_datagram_send_recv_ctx_t dg_ctx = { 0 };
    dg_ctx.dg_max_size = PICOQUIC_MAX_PACKET_SIZE;
    dg_ctx.dg_target[0] = 100;
    dg_ctx.dg_target[1] = 10;
    dg_ctx.send_delay = 20000;
    dg_ctx.next_gen_time[0] = 100000;
    dg_ctx.next_gen_time[1] = 100000;
    dg_ctx.dg_latency_target[0] = 13000;
    dg_ctx.dg_latency_target[1] = 20000;
    dg_ctx.do_skip_test[0] = 1;
    dg_ctx.do_skip_test[1] = 1;

    return datagram_test_one(3, &dg_ctx, 0);
}

int datagram_rtnew_skip_test(void)
{
    test_datagram_send_recv_ctx_t dg_ctx = { 0 };
    dg_ctx.dg_max_size = PICOQUIC_MAX_PACKET_SIZE;
    dg_ctx.dg_target[0] = 100;
    dg_ctx.dg_target[1] = 10;
    dg_ctx.send_delay = 20000;
    dg_ctx.next_gen_time[0] = 100000;
    dg_ctx.next_gen_time[1] = 100000;
    dg_ctx.dg_latency_target[0] = 13000;
    dg_ctx.dg_latency_target[1] = 20000;
    dg_ctx.do_skip_test[0] = 1;
    dg_ctx.do_skip_test[1] = 1;
    dg_ctx.use_extended_provider_api = 1;

    return datagram_test_one(7, &dg_ctx, 0);
}


int datagram_loss_test(void)
{
    test_datagram_send_recv_ctx_t dg_ctx = { 0 };
    dg_ctx.dg_max_size = PICOQUIC_MAX_PACKET_SIZE;
    dg_ctx.dg_target[0] = 100;
    dg_ctx.dg_target[1] = 100;
    dg_ctx.send_delay = 20000;
    dg_ctx.next_gen_time[0] = 100000;
    dg_ctx.next_gen_time[1] = 100000;

    return datagram_test_one(4, &dg_ctx, 0x040080100200400ull);
}

int datagram_size_test(void)
{
    test_datagram_send_recv_ctx_t dg_ctx = { 0 };
    dg_ctx.dg_max_size = 512;
    dg_ctx.dg_target[0] = 100;
    dg_ctx.dg_target[1] = 100;
    dg_ctx.send_delay = 5000;

    return datagram_test_one(5, &dg_ctx, 0);
}

int datagram_small_test(void)
{
    test_datagram_send_recv_ctx_t dg_ctx = { 0 };
    dg_ctx.dg_max_size = 512;
    dg_ctx.dg_small_size = 64;
    dg_ctx.batch_size[0] = 4;
    dg_ctx.batch_size[1] = 4;
    dg_ctx.dg_target[0] = 100;
    dg_ctx.dg_target[1] = 100;
    dg_ctx.send_delay = 5000;
    dg_ctx.next_gen_time[0] = 50000;
    dg_ctx.next_gen_time[1] = 50000;
    dg_ctx.max_packets_received = 55;

    return datagram_test_one(6, &dg_ctx, 0);
}

int datagram_small_new_test(void)
{
    test_datagram_send_recv_ctx_t dg_ctx = { 0 };
    dg_ctx.dg_max_size = 512;
    dg_ctx.dg_small_size = 64;
    dg_ctx.batch_size[0] = 4;
    dg_ctx.batch_size[1] = 4;
    dg_ctx.dg_target[0] = 100;
    dg_ctx.dg_target[1] = 100;
    dg_ctx.send_delay = 5000;
    dg_ctx.next_gen_time[0] = 50000;
    dg_ctx.next_gen_time[1] = 50000;
    dg_ctx.max_packets_received = 55;
    dg_ctx.use_extended_provider_api = 1;

    return datagram_test_one(7, &dg_ctx, 0);
}

int datagram_wifi_test(void)
{
    test_datagram_send_recv_ctx_t dg_ctx = { 0 };
    dg_ctx.dg_max_size = PICOQUIC_MAX_PACKET_SIZE;
    dg_ctx.dg_target[0] = 1000;
    dg_ctx.dg_target[1] = 1000;
    dg_ctx.send_delay = 2000;
    dg_ctx.next_gen_time[0] = 100000;
    dg_ctx.next_gen_time[1] = 100000;
    dg_ctx.dg_latency_target[0] = 305000;
    dg_ctx.dg_latency_target[1] = 280000;
    dg_ctx.test_wifi = 1;
    dg_ctx.nb_trials_max = 64000;
    dg_ctx.link_latency = 25000;

    return datagram_test_one(8, &dg_ctx, 0);
}

int datagram_app_limited_bbr_test(void)
{
    test_datagram_send_recv_ctx_t dg_ctx = { 0 };
    dg_ctx.dg_max_size = PICOQUIC_MAX_PACKET_SIZE;
    dg_ctx.dg_target[0] = 8;
    dg_ctx.dg_target[1] = 8;
    dg_ctx.send_delay = 750000;
    dg_ctx.next_gen_time[0] = 500000;
    dg_ctx.next_gen_time[1] = 500000;
    dg_ctx.link_latency = 10000;
    dg_ctx.nb_trials_max = 64000;
    dg_ctx.min_bw_samples = 1;
    dg_ctx.min_app_limited_bw_samples = 1;

    return datagram_test_one(11, &dg_ctx, 0);
}

int datagram_small_packet_test(void)
{
    test_datagram_send_recv_ctx_t dg_ctx = { 0 };
    dg_ctx.dg_max_size = 512;
    dg_ctx.dg_small_size = 64;
    dg_ctx.dg_target[0] = 100;
    dg_ctx.dg_target[1] = 20000;
    dg_ctx.send_delay = 100;
    dg_ctx.next_gen_time[0] = 50000;
    dg_ctx.next_gen_time[1] = 50000;
    dg_ctx.link_latency = 10000;
    dg_ctx.picosec_per_byte = 20000; /* 400 Mbps */
    dg_ctx.dg_latency_target[0] = 20000;
    dg_ctx.dg_latency_target[1] = 13500;
    dg_ctx.use_extended_provider_api = 1;
    dg_ctx.one_datagram_per_packet = 1;
    dg_ctx.nb_trials_max = 200000;
    dg_ctx.duration_max = 2060000;

    return datagram_test_one(9, &dg_ctx, 0);
}

int datagram_too_long_test(void)
{
    test_datagram_send_recv_ctx_t dg_ctx = { 0 };
    dg_ctx.dg_max_size = PICOQUIC_MAX_PACKET_SIZE;
    dg_ctx.dg_target[0] = 5;
    dg_ctx.dg_target[1] = 5;
    dg_ctx.test_too_long = 1;

    return datagram_test_one(10, &dg_ctx, 0);
}

int datagram_unnegotiated_zero_test(void)
{
    typedef struct st_datagram_unnegotiated_case_t {
        uint32_t max_datagram_frame_size;
        uint8_t frame[8];
        size_t frame_length;
    } datagram_unnegotiated_case_t;

    const datagram_unnegotiated_case_t test_cases[] = {
        /* limit = 0, empty DATAGRAM frame */
        { 0, { picoquic_frame_type_datagram }, 1 },
        /* limit = 0, DATAGRAM_L frame with length 0 */
        { 0, { picoquic_frame_type_datagram_l, 0x00 }, 2 },
        /* limit = 4, DATAGRAM frame with payload == limit */
        { 4, { picoquic_frame_type_datagram, 0x01, 0x02, 0x03, 0x04 }, 5 },
        /* limit = 4, DATAGRAM_L frame with payload == limit */
        { 4, { picoquic_frame_type_datagram_l, 0x04, 0x01, 0x02, 0x03, 0x04 }, 6 }
    };
    const size_t nb_test_cases = sizeof(test_cases) / sizeof(test_cases[0]);
    int ret = 0;
    uint64_t simulated_time = 0;
    struct sockaddr_in saddr;
    picoquic_quic_t* quic = NULL;

    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_port = htons(4433);
    saddr.sin_addr.s_addr = htonl(0x0A000001);

    quic = picoquic_create(8, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
        simulated_time, &simulated_time, NULL, NULL, 0);

    if (quic == NULL) {
        DBG_PRINTF("%s", "Cannot create QUIC context\n");
        ret = -1;
    }
    else {
        for (size_t i = 0; ret == 0 && i < nb_test_cases; i++) {
            picoquic_cnx_t* cnx = picoquic_create_cnx(quic,
                picoquic_null_connection_id, picoquic_null_connection_id,
                (struct sockaddr*)&saddr, simulated_time, 0, "test-sni", "test-alpn", 0);

            if (cnx == NULL) {
                DBG_PRINTF("Cannot create connection for case %zu\n", i);
                ret = -1;
            }
            else {
                const uint8_t* bytes = test_cases[i].frame;
                const uint8_t* bytes_max = bytes + test_cases[i].frame_length;
                const uint8_t* next = NULL;

                cnx->local_parameters.max_datagram_frame_size = test_cases[i].max_datagram_frame_size;
                cnx->local_error = 0;

                next = picoquic_decode_datagram_frame(cnx, cnx->path[0], bytes, bytes_max);

                if (next != NULL) {
                    DBG_PRINTF("Case %zu: datagram frame accepted, limit = %u\n",
                        i, (unsigned int)test_cases[i].max_datagram_frame_size);
                    ret = -1;
                }
                else if (cnx->local_error != PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION) {
                    DBG_PRINTF("Case %zu: expected error 0x%x, got 0x%x\n",
                        i, (unsigned int)PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION,
                        (unsigned int)cnx->local_error);
                    ret = -1;
                }
            }

            if (cnx != NULL) {
                picoquic_delete_cnx(cnx);
            }
        }
    }

    if (quic != NULL) {
        picoquic_free(quic);
    }

    return ret;
}

/* Prepare datagram callback that fills all the space offered by the stack */
static int datagram_send_limit_callback(picoquic_cnx_t* UNUSED(cnx), uint64_t UNUSED(stream_id), uint8_t* bytes, size_t length,
    picoquic_call_back_event_t fin_or_event, void* UNUSED(callback_ctx), void* UNUSED(stream_ctx))
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(cnx);
    UNREFERENCED_PARAMETER(stream_id);
    UNREFERENCED_PARAMETER(callback_ctx);
    UNREFERENCED_PARAMETER(stream_ctx);
#endif
    if (fin_or_event == picoquic_callback_prepare_datagram) {
        uint8_t* buffer = picoquic_provide_datagram_buffer_ex(bytes, length, picoquic_datagram_not_active);
        if (buffer != NULL) {
            memset(buffer, 0xAA, length);
        }
    }
    return 0;
}

/* Check that a formatted frame is a DATAGRAM_L frame with the expected payload length */
static int datagram_send_limit_check_frame(const uint8_t* bytes, const uint8_t* bytes_end, uint64_t expected_length)
{
    int ret = 0;
    uint64_t length = 0;

    if (bytes >= bytes_end || bytes[0] != picoquic_frame_type_datagram_l ||
        (bytes = picoquic_frames_varint_decode(bytes + 1, bytes_end, &length)) == NULL ||
        length != expected_length || bytes + length != bytes_end) {
        ret = -1;
    }
    return ret;
}

/* Sent datagrams must stay below the peer limit, with both the ready and the queue API */
int datagram_send_limit_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    struct sockaddr_in saddr;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint8_t payload[PICOQUIC_DATAGRAM_QUEUE_CAUTIOUS_LENGTH];
    uint8_t packet[PICOQUIC_MAX_PACKET_SIZE];
    uint32_t ready_limits[3] = { 0, 2, 64 };

    memset(payload, 0x55, sizeof(payload));
    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_port = htons(4433);
    saddr.sin_addr.s_addr = htonl(0x0A000001);

    quic = picoquic_create(8, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
        simulated_time, &simulated_time, NULL, NULL, 0);
    if (quic == NULL ||
        (cnx = picoquic_create_cnx(quic, picoquic_null_connection_id, picoquic_null_connection_id,
            (struct sockaddr*)&saddr, simulated_time, 0, "test-sni", "test-alpn", 1)) == NULL) {
        DBG_PRINTF("%s", "Cannot create QUIC context or connection");
        ret = -1;
    }
    else {
        picoquic_set_callback(cnx, datagram_send_limit_callback, NULL);
    }

    /* Ready API: type, length and payload fit the peer limit, nothing is sent if the limit is 2 or less */
    for (int i = 0; ret == 0 && i < 3; i++) {
        int more_data = 0;
        int is_pure_ack = 1;
        int f_ret = 0;
        uint8_t* bytes_next = NULL;

        cnx->remote_parameters.max_datagram_frame_size = ready_limits[i];
        bytes_next = picoquic_format_ready_datagram_frame(cnx, cnx->path[0], packet, packet + sizeof(packet),
            &more_data, &is_pure_ack, &f_ret);
        if (f_ret != 0 || bytes_next == NULL) {
            DBG_PRINTF("Ready datagram, limit %u, error %d", ready_limits[i], f_ret);
            ret = -1;
        }
        else if (ready_limits[i] <= 2) {
            if (bytes_next != packet) {
                DBG_PRINTF("Ready datagram sent with limit %u", ready_limits[i]);
                ret = -1;
            }
        }
        else if (datagram_send_limit_check_frame(packet, bytes_next, ready_limits[i] - 2) != 0) {
            DBG_PRINTF("Ready datagram, limit %u, bad frame length %zu", ready_limits[i], (size_t)(bytes_next - packet));
            ret = -1;
        }
    }

    /* Queue API, peer limit known: frames above the limit are refused */
    if (ret == 0) {
        cnx->remote_parameters_received = 1;
        cnx->remote_parameters.max_datagram_frame_size = 64;
        if (picoquic_queue_datagram_frame(cnx, 64, payload) != PICOQUIC_ERROR_DATAGRAM_TOO_LONG ||
            picoquic_queue_datagram_frame(cnx, 63, payload) != PICOQUIC_ERROR_DATAGRAM_TOO_LONG ||
            picoquic_queue_datagram_frame(cnx, 62, payload) != 0 ||
            cnx->first_datagram == NULL) {
            DBG_PRINTF("%s", "Queue API does not check the peer limit");
            ret = -1;
        }
        while (cnx->first_datagram != NULL) {
            picoquic_delete_misc_or_dg(&cnx->first_datagram, &cnx->last_datagram, cnx->first_datagram);
        }
    }

    /* Queue API, peer limit unknown: long datagrams are dropped when the limit arrives */
    if (ret == 0) {
        cnx->remote_parameters_received = 0;
        cnx->remote_parameters.max_datagram_frame_size = 0;
        if (picoquic_queue_datagram_frame(cnx, 100, payload) != 0 ||
            picoquic_queue_datagram_frame(cnx, 120, payload) != 0 ||
            picoquic_queue_datagram_frame(cnx, 62, payload) != 0 ||
            picoquic_queue_datagram_frame(cnx, 63, payload) != 0 ||
            picoquic_queue_datagram_frame(cnx, 64, payload) != 0) {
            DBG_PRINTF("%s", "Cannot queue frames before the peer limit is known");
            ret = -1;
        }
        else {
            int more_data = 0;
            int is_pure_ack = 1;
            uint8_t* bytes_next = NULL;
            size_t tp_length = 0;
            size_t tp_consumed = 0;

            /* Deliver a peer limit of 64 through the transport parameter decoder, our own CID passes the HCID check */
            cnx->local_parameters.max_datagram_frame_size = 64;
            cnx->path[0]->first_tuple->p_remote_cnxid->cnx_id = cnx->path[0]->first_tuple->p_local_cnxid->cnx_id;
            if (picoquic_prepare_transport_extensions(cnx, 0, packet, sizeof(packet), &tp_length) != 0 ||
                picoquic_receive_transport_extensions(cnx, 0, packet, tp_length, &tp_consumed) != 0 ||
                cnx->remote_parameters.max_datagram_frame_size != 64) {
                DBG_PRINTF("%s", "Cannot deliver the peer transport parameters");
                ret = -1;
            }
            else if ((bytes_next = picoquic_format_first_datagram_frame(cnx, packet, packet + sizeof(packet), 1, &more_data, &is_pure_ack)) == NULL ||
                datagram_send_limit_check_frame(packet, bytes_next, 62) != 0 ||
                cnx->first_datagram != NULL || cnx->last_datagram != NULL) {
                DBG_PRINTF("%s", "Expected only the 62 bytes datagram, then an empty queue");
                ret = -1;
            }
        }
    }

    /* The longest payload accepted before the peer limit is known makes a frame 3 bytes longer */
    for (uint32_t extra = 0; ret == 0 && extra <= 3; extra++) {
        size_t tp_length = 0;
        size_t tp_consumed = 0;
        int is_kept = 0;

        cnx->remote_parameters_received = 0;
        cnx->remote_parameters.max_datagram_frame_size = 0;
        cnx->local_parameters.max_datagram_frame_size = PICOQUIC_DATAGRAM_QUEUE_CAUTIOUS_LENGTH + extra;
        if (picoquic_queue_datagram_frame(cnx, PICOQUIC_DATAGRAM_QUEUE_CAUTIOUS_LENGTH, payload) != 0 ||
            picoquic_prepare_transport_extensions(cnx, 0, packet, sizeof(packet), &tp_length) != 0 ||
            picoquic_receive_transport_extensions(cnx, 0, packet, tp_length, &tp_consumed) != 0 ||
            cnx->remote_parameters.max_datagram_frame_size != PICOQUIC_DATAGRAM_QUEUE_CAUTIOUS_LENGTH + extra) {
            DBG_PRINTF("Cannot queue the datagram or deliver the limit, extra %u", extra);
            ret = -1;
        }
        else if ((is_kept = (cnx->first_datagram != NULL)) != (extra == 3)) {
            DBG_PRINTF("Peer limit %u, long datagram %s", cnx->remote_parameters.max_datagram_frame_size, (is_kept) ? "kept" : "dropped");
            ret = -1;
        }
        while (cnx->first_datagram != NULL) {
            picoquic_delete_misc_or_dg(&cnx->first_datagram, &cnx->last_datagram, cnx->first_datagram);
        }
    }

    if (cnx != NULL) {
        picoquic_delete_cnx(cnx);
    }
    if (quic != NULL) {
        picoquic_free(quic);
    }
    return ret;
}

/* Prepare datagram callback that requests the offered space minus a shrink amount */
static int datagram_ready_fit_callback(picoquic_cnx_t* UNUSED(cnx), uint64_t UNUSED(stream_id), uint8_t* bytes, size_t length,
    picoquic_call_back_event_t fin_or_event, void* callback_ctx, void* UNUSED(stream_ctx))
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(cnx);
    UNREFERENCED_PARAMETER(stream_id);
    UNREFERENCED_PARAMETER(stream_ctx);
#endif
    size_t shrink = *(size_t*)callback_ctx;

    if (fin_or_event == picoquic_callback_prepare_datagram && length > shrink) {
        uint8_t* buffer = picoquic_provide_datagram_buffer_ex(bytes, length - shrink, picoquic_datagram_not_active);
        if (buffer != NULL) {
            memset(buffer, 0xAA, length - shrink);
        }
    }
    return 0;
}

/* Check one ready datagram frame: within the peer limit, and a frame without length ends the packet */
static int datagram_ready_fit_check(const uint8_t* packet, const uint8_t* bytes_next, const uint8_t* bytes_max,
    size_t packet_size, uint64_t limit)
{
    int ret = 0;
    const uint8_t* bytes = packet;
    const uint8_t* frame_start = NULL;
    uint64_t length = 0;

    for (size_t i = (size_t)(bytes_max - packet); ret == 0 && i < packet_size; i++) {
        if (packet[i] != 0xFF) {
            ret = -1;
        }
    }
    while (ret == 0 && bytes < bytes_next && *bytes == picoquic_frame_type_padding) {
        bytes++;
    }
    frame_start = bytes;
    if (ret != 0 || bytes_next > bytes_max) {
        ret = -1;
    }
    else if (bytes >= bytes_next) {
        /* No datagram sent */
    }
    else if (*bytes == picoquic_frame_type_datagram) {
        if (bytes_next != bytes_max) {
            ret = -1;
        }
    }
    else if (*bytes != picoquic_frame_type_datagram_l ||
        (bytes = picoquic_frames_varint_decode(bytes + 1, bytes_next, &length)) == NULL ||
        bytes + length != bytes_next) {
        ret = -1;
    }
    if (ret == 0 && (uint64_t)(bytes_next - frame_start) > limit) {
        ret = -2;
    }
    return ret;
}

/* Frames from the ready API stay within the peer limit, and a frame without length ends the packet */
int datagram_ready_fit_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    struct sockaddr_in saddr;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint8_t packet[1600];
    uint32_t limits[] = { 0, 1, 2, 3, 16, 63, 64, 65, 66, 100, 1200, 16384, 65535 };
    size_t shrinks[] = { 0, 1, 2, 64 };
    size_t fixed_spaces[] = { 1, 16, 17, 18, 63, 64, 65, 66, 1500 };
    int space_offsets[] = { -2, -1, 0, 1, 2, 3, 4 };
    size_t spaces[16];
    size_t nb_spaces = 0;
    size_t shrink = 0;
    int nb_over_limit = 0;

    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_port = htons(4433);
    saddr.sin_addr.s_addr = htonl(0x0A000001);

    quic = picoquic_create(8, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
        simulated_time, &simulated_time, NULL, NULL, 0);
    if (quic == NULL ||
        (cnx = picoquic_create_cnx(quic, picoquic_null_connection_id, picoquic_null_connection_id,
            (struct sockaddr*)&saddr, simulated_time, 0, "test-sni", "test-alpn", 1)) == NULL) {
        DBG_PRINTF("%s", "Cannot create QUIC context or connection");
        ret = -1;
    }
    else {
        picoquic_set_callback(cnx, datagram_ready_fit_callback, &shrink);
    }

    for (size_t i_l = 0; ret == 0 && i_l < sizeof(limits) / sizeof(uint32_t); i_l++) {
        cnx->remote_parameters.max_datagram_frame_size = limits[i_l];
        /* Packet space around the fixed thresholds and around the peer limit */
        nb_spaces = 0;
        for (size_t i = 0; i < sizeof(fixed_spaces) / sizeof(size_t); i++) {
            spaces[nb_spaces++] = fixed_spaces[i];
        }
        for (size_t i = 0; i < sizeof(space_offsets) / sizeof(int); i++) {
            int64_t space = (int64_t)limits[i_l] + space_offsets[i];
            if (space >= 1 && space <= 1500) {
                spaces[nb_spaces++] = (size_t)space;
            }
        }
        for (size_t i_s = 0; ret == 0 && i_s < sizeof(shrinks) / sizeof(size_t); i_s++) {
            shrink = shrinks[i_s];
            for (size_t i_p = 0; ret == 0 && i_p < nb_spaces; i_p++) {
                size_t space = spaces[i_p];
                int more_data = 0;
                int is_pure_ack = 1;
                int f_ret = 0;
                int c_ret = 0;
                uint8_t* bytes_next = NULL;

                memset(packet, 0xFF, sizeof(packet));
                bytes_next = picoquic_format_ready_datagram_frame(cnx, cnx->path[0], packet, packet + space,
                    &more_data, &is_pure_ack, &f_ret);
                if (f_ret != 0 || bytes_next == NULL) {
                    DBG_PRINTF("Limit %u, shrink %zu, space %zu, error %d", limits[i_l], shrink, space, f_ret);
                    ret = -1;
                }
                else if ((c_ret = datagram_ready_fit_check(packet, bytes_next, packet + space, sizeof(packet), limits[i_l])) == -2) {
                    if (nb_over_limit++ < 8) {
                        DBG_PRINTF("Limit %u, shrink %zu, space %zu, frame of %zu bytes over the limit",
                            limits[i_l], shrink, space, (size_t)(bytes_next - packet));
                    }
                }
                else if (c_ret != 0) {
                    DBG_PRINTF("Limit %u, shrink %zu, space %zu, bad frame of %zu bytes",
                        limits[i_l], shrink, space, (size_t)(bytes_next - packet));
                    ret = -1;
                }
            }
        }
    }
    if (ret == 0 && nb_over_limit > 0) {
        DBG_PRINTF("%d frames over the peer limit", nb_over_limit);
        ret = -1;
    }

    if (cnx != NULL) {
        picoquic_delete_cnx(cnx);
    }
    if (quic != NULL) {
        picoquic_free(quic);
    }
    return ret;
}

/* If the application returns an error from a datagram acked or lost callback, the connection is closed without delay. */
typedef struct st_datagram_callback_error_ctx_t {
    picoquic_call_back_event_t failing_event;
    int nb_failed;
} datagram_callback_error_ctx_t;

static int datagram_callback_error_callback(picoquic_cnx_t* UNUSED(cnx),
    uint64_t UNUSED(stream_id), uint8_t* UNUSED(bytes), size_t UNUSED(length),
    picoquic_call_back_event_t fin_or_event, void* callback_ctx, void* UNUSED(stream_ctx))
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(cnx);
    UNREFERENCED_PARAMETER(stream_id);
    UNREFERENCED_PARAMETER(bytes);
    UNREFERENCED_PARAMETER(length);
    UNREFERENCED_PARAMETER(stream_ctx);
#endif
    datagram_callback_error_ctx_t* error_ctx = (datagram_callback_error_ctx_t*)callback_ctx;
    int ret = 0;

    if (fin_or_event == error_ctx->failing_event) {
        error_ctx->nb_failed++;
        ret = -1;
    }
    return ret;
}

static int datagram_callback_error_one(picoquic_call_back_event_t failing_event)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t time_failed = 0;
    uint64_t time_out;
    int was_active = 0;
    datagram_callback_error_ctx_t error_ctx = { failing_event, 0 };
    uint8_t data[4] = { 1, 2, 3, 4 };
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_tp_t server_parameters;
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    if (ret == 0) {
        picoquic_init_transport_parameters(&server_parameters);
        server_parameters.max_datagram_frame_size = PICOQUIC_MAX_PACKET_SIZE;
        picoquic_set_default_tp(test_ctx->qserver, &server_parameters);
        test_ctx->cnx_client->local_parameters.max_datagram_frame_size = PICOQUIC_MAX_PACKET_SIZE;
        (void)picoquic_start_client_cnx(test_ctx->cnx_client);
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }

    if (ret == 0) {
        /* Wait until the connection is idle, then send a packet that only carries a datagram */
        picoquic_set_callback(test_ctx->cnx_client, datagram_callback_error_callback, &error_ctx);
        picoquic_set_callback(test_ctx->cnx_server, datagram_callback_error_callback, &error_ctx);
        ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, 1000000);
    }

    if (ret == 0) {
        loss_mask = (failing_event == picoquic_callback_datagram_lost) ? UINT64_MAX : 0;
        ret = picoquic_queue_datagram_frame(test_ctx->cnx_client, sizeof(data), data);
    }

    if (ret == 0) {
        ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, 1000);
        loss_mask = 0;
    }

    /* A loss is detected when the next packet is acknowledged */
    if (ret == 0 && failing_event == picoquic_callback_datagram_lost) {
        ret = picoquic_add_to_stream(test_ctx->cnx_client, 0, data, sizeof(data), 0);
    }

    time_out = simulated_time + 2000000;
    while (ret == 0 && simulated_time < time_out && test_ctx->cnx_server->cnx_state == picoquic_state_ready) {
        ret = tls_api_one_sim_round(test_ctx, &simulated_time, time_out, &was_active);
        if (error_ctx.nb_failed > 0 && time_failed == 0) {
            time_failed = simulated_time;
        }
    }

    if (ret == 0 && (error_ctx.nb_failed != 1 || test_ctx->cnx_server->remote_error != PICOQUIC_TRANSPORT_INTERNAL_ERROR ||
        simulated_time > time_failed + 2 * test_ctx->c_to_s_link->microsec_latency)) {
        DBG_PRINTF("Event %d failed %d times at %" PRIu64 ", server state %d, error 0x%" PRIx64 " at %" PRIu64,
            failing_event, error_ctx.nb_failed, time_failed, test_ctx->cnx_server->cnx_state,
            test_ctx->cnx_server->remote_error, simulated_time);
        ret = -1;
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }

    return ret;
}

int datagram_lost_error_test(void)
{
    return datagram_callback_error_one(picoquic_callback_datagram_lost);
}

int datagram_acked_error_test(void)
{
    return datagram_callback_error_one(picoquic_callback_datagram_acked);
}
