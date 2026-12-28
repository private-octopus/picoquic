/*
* Author: Christian Huitema
* Copyright (c) 2023, Private Octopus, Inc.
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

#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include "picoquic.h"
#include "picoquic_internal.h"
#include "picoquic_utils.h"
#include "picoquictest_internal.h"
#include "picoquic_qlog.h"
#include "h3zero.h"
#include "h3zero_common.h"
#include "demoserver.h"
#include "pico_webtransport.h"
#include "wt_baton.h"

#ifdef _WINDOWS
#include "wincompat.h"
#include <direct.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#endif

/*
* The web transport unit tests are based on the "baton" protocol
* which is also used for interop testing. 
* TODO: the current protocol is limited. It does not test sending
* large volume of data, sending large number of streams, or
* sending datagrams. Consider extensions!
*/
int picowt_connect_ex(picoquic_cnx_t* cnx, h3zero_callback_ctx_t* ctx, h3zero_stream_ctx_t* stream_ctx,
    const char* authority, const char* path, picohttp_post_data_cb_fn wt_callback, void* wt_ctx,
    char const* wt_available_protocols, uint8_t* extra, size_t extra_length);
int h3zero_check_connect_protocol(const picohttp_server_path_item_t* item, h3zero_stream_ctx_t* stream_ctx);
int h3zero_process_request_frame(picoquic_cnx_t* cnx, h3zero_stream_ctx_t* stream_ctx, h3zero_callback_ctx_t* app_ctx);
int picowt_process_pending_connect(picoquic_cnx_t* cnx, h3zero_callback_ctx_t* ctx);
int picowt_set_wt_protocol(h3zero_stream_ctx_t* stream_ctx, const char* selected_protocol);

wt_baton_app_ctx_t baton_test_ctx = {
    .nb_turns_required = 15
};

picohttp_server_path_item_t path_item_list[1] =
{
    {
        .path = "/baton",
        .path_length = 6,
        .path_callback = wt_baton_callback,
        .path_app_ctx = &baton_test_ctx,
        .connect_protocol = H3ZERO_WEBTRANSPORT_H3_PROTOCOL,
        .connect_protocol_length = sizeof(H3ZERO_WEBTRANSPORT_H3_PROTOCOL) - 1,
        .origin_validator = h3zero_origin_validator_allow_all
    }
};

static int picowt_baton_test_reset(wt_baton_ctx_t * baton_ctx, int* reset_needed)
{
    int ret = 0;

    /* Check whether there is already a lane assigned to that stream */
    for (size_t i = 0; i < baton_ctx->nb_lanes; i++) {
        if (baton_ctx->lanes[i].baton_state == wt_baton_state_sending) {
            /* Found a reset target, look for stream context */
            h3zero_stream_ctx_t* stream_ctx = h3zero_find_stream(baton_ctx->h3_ctx,
                baton_ctx->lanes[i].sending_stream_id);
            if (stream_ctx == NULL) {
                ret = -1;
            } else {
                ret = picowt_reset_stream(baton_ctx->cnx, stream_ctx, 12345);
                *reset_needed = 0;
            }
            break;
        }
    }
    return ret;
}


static int picowt_baton_test_bad_capsule(picoquic_cnx_t * cnx, uint64_t stream_id)
{
    int ret = 0;
    uint8_t bad_capsule[] = { 0x00, 0x10, 0, 0xc0, 0, 0, 0, 0xba, 0xdc, 0xa9, 0x56, 0, 0, 0, 0, 0, 0, 0, 0, 0 };

    ret = picoquic_add_to_stream(cnx, stream_id, bad_capsule, sizeof(bad_capsule), 0);
    return ret;
}

/* Open a new local WT stream and immediately FIN it without ever sending
 * the padding-length prefix and baton byte the peer expects on a baton
 * data stream. The peer should recognize this as "FIN before baton" and
 * close the session, instead of e.g. reading past the end of an empty
 * buffer -- see wt_baton_stream_data's is_receiving/is_fin handling. */
static int picowt_baton_test_fin_before_baton(picoquic_cnx_t* cnx, h3zero_callback_ctx_t* h3_ctx, uint64_t control_stream_id)
{
    int ret = 0;
    h3zero_stream_ctx_t* stream_ctx = picowt_create_local_stream(cnx, 0, h3_ctx, control_stream_id);

    if (stream_ctx == NULL) {
        ret = -1;
    }
    else {
        ret = picoquic_add_to_stream(cnx, stream_ctx->stream_id, NULL, 0, 1);
    }
    return ret;
}

/* Open a new local WT stream and write a partial baton message to it
 * (a padding length, but not yet the padding or the baton byte that
 * would complete it), without ever finishing it -- so the peer's one
 * incoming slot for this lane count stays occupied. The caller is
 * expected to invoke this twice, with only one lane configured (the
 * default): the first call should be accepted normally, and the second
 * should find every incoming slot already busy and get rejected as
 * "data on wrong stream" -- see wt_baton_stream_data's receive_id /
 * receive_available bookkeeping. */
static int picowt_baton_test_extra_incoming_stream(picoquic_cnx_t* cnx, h3zero_callback_ctx_t* h3_ctx, uint64_t control_stream_id)
{
    int ret = 0;
    uint8_t partial_baton_message[] = { 0x00 }; /* padding length = 0; the baton byte is deliberately withheld */
    h3zero_stream_ctx_t* stream_ctx = picowt_create_local_stream(cnx, 0, h3_ctx, control_stream_id);

    if (stream_ctx == NULL) {
        ret = -1;
    }
    else {
        ret = picoquic_add_to_stream(cnx, stream_ctx->stream_id, partial_baton_message, sizeof(partial_baton_message), 0);
    }
    return ret;
}


static int picowt_baton_test_one_ex(
    uint8_t test_id, const char* baton_path,
    uint64_t do_losses, uint64_t completion_target, const char* client_qlog_dir,
    const char* server_qlog_dir, picohttp_server_path_item_t* table, size_t table_nb)
{
    char const* alpn = "h3";
    uint64_t simulated_time = 0;
    uint64_t loss_mask = do_losses;
    uint64_t time_out;
    int nb_trials = 0;
    int was_active = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    wt_baton_ctx_t baton_ctx = { 0 };
    int ret = 0;
    picohttp_server_parameters_t server_param = { 0 };
    picoquic_connection_id_t initial_cid = { {0x77, 0x74, 0xba, 0, 0, 0, 0, 0}, 8 };
    h3zero_callback_ctx_t* h3zero_cb = NULL;
    h3zero_stream_ctx_t* control_stream_ctx = NULL;
    int reset_needed = (test_id == 9);
    int capsule_needed = (test_id == 10);
    int stop_then_reset_needed = (test_id == 11);
    int stop_reset_sent_trial = -1;
    int fin_before_baton_needed = (test_id == 15);
    int extra_incoming_stream_needed = (test_id == 16);
    int extra_incoming_stream_trial = -1;

    initial_cid.id[3] = test_id;

    if (ret == 0) {
        ret = tls_api_init_ctx_ex(&test_ctx,
            PICOQUIC_INTERNAL_TEST_VERSION_1,
            PICOQUIC_TEST_SNI, alpn, &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid);

        if (ret == 0 && server_qlog_dir != NULL) {
            picoquic_set_qlog(test_ctx->qserver, server_qlog_dir);
            test_ctx->qserver->use_long_log = 1;
        }

        if (ret == 0 && client_qlog_dir != NULL) {
            picoquic_set_qlog(test_ctx->qclient, client_qlog_dir);
        }

        if (ret == 0) {
            picowt_set_default_transport_parameters(test_ctx->qserver);
            picowt_set_transport_parameters(test_ctx->cnx_client);
        }
    }

    if (ret != 0) {
        DBG_PRINTF("Could not create the QUIC test contexts for V=%x\n", PICOQUIC_INTERNAL_TEST_VERSION_1);
    }
    else if (test_ctx == NULL || test_ctx->cnx_client == NULL) {
        DBG_PRINTF("%s", "Connections where not properly created!\n");
        ret = -1;
    }

    /* The default procedure creates connections using the test callback.
    * We want to replace that by the demo client callback */

    if (ret == 0) {
        /* Set the client callback context using as much as possible
        * the generic picowt calls. */
        ret = picowt_prepare_client_cnx(test_ctx->qclient, (struct sockaddr*)NULL,
            &test_ctx->cnx_client, &h3zero_cb, &control_stream_ctx, simulated_time, PICOQUIC_TEST_SNI);

        if (ret == 0) {
            /* Initialize the server -- should include the path setup for connect action */
            memset(&server_param, 0, sizeof(picohttp_server_parameters_t));
            server_param.web_folder = NULL;
            server_param.path_table = table;
            server_param.path_table_nb = table_nb;

            picoquic_set_alpn_select_fn_v2(test_ctx->qserver, picoquic_demo_server_callback_select_alpn);
            picoquic_set_default_callback(test_ctx->qserver, h3zero_callback, &server_param);
        }

        if (ret == 0) {
            /* Tests 12 and 13 check that the client rejects a bad path
             * locally, in wt_baton_prepare_context, before ever sending a
             * CONNECT -- that never exercises the server's own rejection in
             * wt_baton_accept. Test 14 checks the server side instead: skip
             * client-side validation by preparing with no path at all, then
             * attach the bad path only afterwards, so it is the server that
             * first parses and rejects it. */
            int bypass_client_validation = (test_id == 14);

            ret = wt_baton_prepare_context(test_ctx->cnx_client, &baton_ctx, h3zero_cb,
                control_stream_ctx, PICOQUIC_TEST_SNI, (bypass_client_validation) ? NULL : baton_path);
            if (ret == 0 && bypass_client_validation) {
                baton_ctx.server_path = baton_path;
            }
        }

        if (ret == 0) {
            if (test_id == 8) {
                uint8_t grease_capsule[12] = { 0x00,0x0a,0xc0,0xe9,0x89,0x05,0x97,0xf9,0x46,0xe4,0x01,0x1d };
                ret = picowt_connect_ex(test_ctx->cnx_client, h3zero_cb, control_stream_ctx,
                    baton_ctx.authority, baton_ctx.server_path,
                    wt_baton_callback, &baton_ctx, PICOWT_BATON_ALPN, grease_capsule, 12);
            }
            else {
                ret = picowt_connect(test_ctx->cnx_client, h3zero_cb, control_stream_ctx,
                    baton_ctx.authority, baton_ctx.server_path,
                    wt_baton_callback, &baton_ctx, PICOWT_BATON_ALPN_AVAILABLE);
            }
        }

        if (ret == 0 && h3zero_cb->pending_wt_connect != control_stream_ctx) {
            DBG_PRINTF("WebTransport CONNECT was not deferred before peer SETTINGS at t: %llu", simulated_time);
            ret = -1;
        }

        if (ret == 0) {
            ret = picoquic_start_client_cnx(test_ctx->cnx_client);
        }
    }

    /* Establish the connection from client to server. At this stage,
    * this is merely an H3 connection.
    */

    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }

    if (ret == 0 && !h3zero_cb->settings.settings_received) {
        DBG_PRINTF("Settings not received before WebTransport CONNECT at t: %llu", simulated_time);
        ret = -1;
    }

    if (ret == 0 && h3zero_cb->pending_wt_connect != NULL) {
        DBG_PRINTF("WebTransport CONNECT still pending after peer SETTINGS at t: %llu", simulated_time);
        ret = -1;
    }

    /* Simulate the connection from the client side. */
    time_out = simulated_time + 30000000;
    while (ret == 0 && picoquic_get_cnx_state(test_ctx->cnx_client) != picoquic_state_disconnected) {
        ret = tls_api_one_sim_round(test_ctx, &simulated_time, time_out, &was_active);

        if (ret != 0) {
            DBG_PRINTF("Simulation error detected after %d trials\n", nb_trials);
            break;
        }

        /* logic of web transport scenarios. */
        if (ret == 0 && baton_ctx.nb_turns > 2 && reset_needed) {
            ret = picowt_baton_test_reset(&baton_ctx, &reset_needed);
        }

        if (ret == 0 && baton_ctx.nb_turns > 2 && stop_then_reset_needed) {
            /* Queue STOP_SENDING and RESET_STREAM "almost simultaneously" to reproduce
             * potential issues when deleting the web transport context. */
            ret = picoquic_stop_sending(test_ctx->cnx_client, control_stream_ctx->stream_id, 0);
            if (ret == 0) {
                ret = picowt_reset_stream(test_ctx->cnx_client, control_stream_ctx, 54321);
            }
            stop_then_reset_needed = 0;
            stop_reset_sent_trial = nb_trials;
        }

        if (ret == 0 && stop_reset_sent_trial >= 0 && nb_trials > stop_reset_sent_trial + 16) {
            /* The server only tears down its WT session state on receiving
             * STOP_SENDING/RESET_STREAM for the control stream; unlike the
             * client side (see wt_baton_stream_stop/wt_baton_stream_reset),
             * it does not close the whole connection just because one WT
             * session ended abruptly. So nothing will end this connection
             * on its own once the probe above has run its course -- close
             * it explicitly so the test can conclude. What's under test is
             * whether the probe corrupts memory (checked by ASan/valgrind)
             * or forces an unexpected error close (checked below). */
            ret = picoquic_close(test_ctx->cnx_client, 0);
            stop_reset_sent_trial = -1;
        }

        if (ret == 0 && capsule_needed) {
            /* Inject a bad capsule on the control stream */
            ret = picowt_baton_test_bad_capsule(test_ctx->cnx_client, control_stream_ctx->stream_id);
            capsule_needed = 0;
        }

        if (ret == 0 && baton_ctx.nb_turns > 2 && fin_before_baton_needed) {
            ret = picowt_baton_test_fin_before_baton(test_ctx->cnx_client, h3zero_cb, control_stream_ctx->stream_id);
            fin_before_baton_needed = 0;
        }

        if (ret == 0 && baton_ctx.nb_turns > 2 && extra_incoming_stream_needed) {
            /* First call opens a stream and leaves it unfinished, occupying
             * the connection's one incoming slot (the default lane count).
             * The second call, a few trials later, opens another one while
             * the first is still open, which the peer has no slot left for. */
            ret = picowt_baton_test_extra_incoming_stream(test_ctx->cnx_client, h3zero_cb, control_stream_ctx->stream_id);
            extra_incoming_stream_needed = 0;
            extra_incoming_stream_trial = nb_trials;
        }

        if (ret == 0 && extra_incoming_stream_trial >= 0 && nb_trials > extra_incoming_stream_trial + 8) {
            ret = picowt_baton_test_extra_incoming_stream(test_ctx->cnx_client, h3zero_cb, control_stream_ctx->stream_id);
            extra_incoming_stream_trial = -1;
        }

        if (ret == 0 && ++nb_trials > 100000) {
            DBG_PRINTF("Simulation not concluded after %d trials\n", nb_trials);
            ret = -1;
            break;
        }
    }

    /* Verify that the web transport scenarios were properly executed  */
    if (ret == 0) {
        if (test_id == 3 || test_id == 4 ||
            ((baton_ctx.baton_state == wt_baton_state_done || baton_ctx.baton_state == wt_baton_state_closed) &&
                baton_ctx.nb_turns >= 8 &&
                baton_ctx.lanes_completed == baton_ctx.nb_lanes &&
                baton_ctx.nb_datagrams_sent > 0 && baton_ctx.nb_datagrams_received > 0)) {
            DBG_PRINTF("Baton test succeeds after %d turns, %d datagrams sent, %d received",
                baton_ctx.nb_turns, baton_ctx.nb_datagrams_sent, baton_ctx.nb_datagrams_received);
        }
        else if (test_id == 9 && baton_ctx.baton_state == wt_baton_state_closed) {
            DBG_PRINTF("Baton reset test succeeds after %d turns, %d datagrams sent, %d received",
                baton_ctx.nb_turns, baton_ctx.nb_datagrams_sent, baton_ctx.nb_datagrams_received);
        }
        else if (test_id == 11) {
            /* This test probes a use-after-free/double-free in the server's
             * wt_baton_ctx_t when STOP_SENDING is followed by RESET_STREAM
             * on the same stream. If the bug is present, the process should
             * crash, or ASan/valgrind should flag heap corruption, before
             * this point is ever reached. Reaching here cleanly just means
             * the bug wasn't tickled by this timing -- rerun under ASan. */
            DBG_PRINTF("Stop+reset use-after-free probe completed after %d turns, state %d",
                baton_ctx.nb_turns, baton_ctx.baton_state);
        }
        else {
            DBG_PRINTF("Baton test fails after %d turns, state %d",
                baton_ctx.nb_turns, baton_ctx.baton_state);
            ret = -1;
        }
        if (ret == 0 && test_id == 5 && baton_ctx.lanes[0].first_baton != 33) {
            DBG_PRINTF("On URI test, first baton was %d instead of 33",
                baton_ctx.lanes[0].first_baton);
            ret = -1;
        }
        if (ret == 0 && test_id == 1 && strcmp(baton_ctx.wt_protocol, PICOWT_BATON_ALPN) != 0) {
            DBG_PRINTF("Negotiated WT protocol was %s instead of %s",
                baton_ctx.wt_protocol, PICOWT_BATON_ALPN);
            ret = -1;
        }
    }
    /* Verify that settings were correctly received */
    if (ret == 0 && !h3zero_cb->settings.settings_received) {
        DBG_PRINTF("Settings not received at t: %llu", simulated_time);
        ret = -1;
    }
    /* verify that the execution time is as expected */
    if (ret == 0 && completion_target != 0) {
        if (simulated_time > completion_target) {
            DBG_PRINTF("Test uses %llu microsec instead of %llu", simulated_time, completion_target);
            ret = -1;
        }
    }
    /* verify that the connection was disconnected without error */
    if (ret == 0 &&
        (test_ctx->cnx_client->remote_error != 0 ||
            test_ctx->cnx_client->local_error != 0)) {
        DBG_PRINTF("Connection close error: remote %llu, local %llu",
            test_ctx->cnx_client->remote_error, test_ctx->cnx_client->local_error);
        ret = -1;

    }
    /* verify that the bad capsule triggered an error, and symmetrically,
     * that the bad connect params -- rejected client-side, out of range
     * (test 12) or unparseable (test 13), or rejected server-side (test 14)
     * -- and the malformed-peer scenarios -- FIN before baton (test 15) or
     * an incoming stream with no free lane (test 16) -- also triggered an
     * error -- either way, a nonzero ret at this point is the expected
     * outcome, and an unexpectedly clean ret == 0 is the actual failure. */
    if (test_id == 10 || test_id == 12 || test_id == 13 || test_id == 14 ||
        test_id == 15 || test_id == 16) {
        if (ret == 0) {
            DBG_PRINTF("Unexpected connection success for test: %d", test_id);
            ret = -1;
        }
        else {
            ret = 0;
        }
    }

    if (h3zero_cb != NULL)
    {
        h3zero_callback_delete_context(test_ctx->cnx_client, h3zero_cb);
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

static int picowt_baton_test_one(
    uint8_t test_id, const char* baton_path,
    uint64_t do_losses, uint64_t completion_target, const char* client_qlog_dir,
    const char* server_qlog_dir)
{
    return picowt_baton_test_one_ex(test_id, baton_path, do_losses, completion_target,
        client_qlog_dir, server_qlog_dir, path_item_list, 1);
}

/* However the client ends its streams, the server does not keep their context (issue 2454). */
typedef enum {
    stream_end_fin = 0,
    stream_end_reset,
    stream_end_reset_after_data,
    stream_end_stop_sending,
    stream_end_stop_then_reset,
    stream_end_stop_then_fin,
    stream_end_reset_unidir,
    stream_end_wt_fin,
    stream_end_wt_reset,
    stream_end_nb_cases
} stream_end_case_t;

#define STREAM_END_NB_STREAMS 16

static int h3zero_stream_end_client_callback(picoquic_cnx_t* UNUSED(cnx),
    uint64_t UNUSED(stream_id), uint8_t* UNUSED(bytes), size_t UNUSED(length),
    picoquic_call_back_event_t UNUSED(fin_or_event), void* UNUSED(callback_ctx), void* UNUSED(stream_ctx))
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(cnx);
    UNREFERENCED_PARAMETER(stream_id);
    UNREFERENCED_PARAMETER(bytes);
    UNREFERENCED_PARAMETER(length);
    UNREFERENCED_PARAMETER(fin_or_event);
    UNREFERENCED_PARAMETER(callback_ctx);
    UNREFERENCED_PARAMETER(stream_ctx);
#endif
    return 0;
}

/* Send a request on a new stream, and terminate it as specified */
static int h3zero_stream_end_one_stream(picoquic_test_tls_api_ctx_t* test_ctx, uint64_t* simulated_time,
    stream_end_case_t end_case, uint64_t stream_id)
{
    const uint64_t delay = 400000;
    /* Data frame carrying the capsule CLOSE_WEBTRANSPORT_SESSION, error code 0 */
    const uint8_t close_capsule[] = { h3zero_frame_data, 7, 0x68, 0x43, 4, 0, 0, 0, 0 };
    uint8_t buffer[1024];
    uint8_t* bytes = buffer;
    uint8_t* bytes_max = buffer + sizeof(buffer);
    picoquic_cnx_t* cnx = test_ctx->cnx_client;
    int is_wt = end_case == stream_end_wt_fin || end_case == stream_end_wt_reset;
    /* The long response is still being sent when the client asks to stop */
    char const* path = (is_wt) ? "/baton" : "/100000000";
    int ret = 0;

    if (end_case == stream_end_reset_unidir) {
        /* Stream type reserved by RFC 9114, to be ignored */
        *bytes++ = 0x21;
        *bytes++ = 0;
    }
    else if (is_wt) {
        *bytes++ = h3zero_frame_header;
        bytes += 2;
        bytes = h3zero_create_connect_header_frame(bytes, bytes_max, PICOQUIC_TEST_SNI,
            (const uint8_t*)path, strlen(path), "webtransport", NULL, NULL, NULL);
    }
    else {
        *bytes++ = h3zero_frame_header;
        bytes += 2;
        bytes = h3zero_create_request_header_frame(bytes, bytes_max, (const uint8_t*)((end_case == stream_end_fin) ? "/1000" : path),
            (end_case == stream_end_fin) ? 5 : strlen(path), PICOQUIC_TEST_SNI);
    }
    if (bytes == NULL) {
        ret = -1;
    }
    else {
        if (end_case != stream_end_reset_unidir) {
            size_t frame_length = bytes - buffer - 3;
            buffer[1] = (uint8_t)((frame_length >> 8) | 0x40);
            buffer[2] = (uint8_t)(frame_length & 0xFF);
        }
        if (end_case == stream_end_reset_after_data) {
            *bytes++ = h3zero_frame_data;
            *bytes++ = 1;
            *bytes++ = 'x';
        }
        ret = picoquic_add_to_stream(cnx, stream_id, buffer, bytes - buffer,
            end_case == stream_end_fin || end_case == stream_end_stop_sending);
    }
    if (ret == 0) {
        ret = tls_api_wait_for_timeout(test_ctx, simulated_time, (end_case == stream_end_stop_sending) ? 30000 : delay);
    }
    if (ret == 0 && (end_case == stream_end_stop_sending || end_case == stream_end_stop_then_reset || end_case == stream_end_stop_then_fin)) {
        if ((ret = picoquic_stop_sending(cnx, stream_id, 0)) == 0) {
            ret = tls_api_wait_for_timeout(test_ctx, simulated_time, delay);
        }
    }
    if (ret == 0 && is_wt && ((h3zero_callback_ctx_t*)picoquic_get_callback_context(test_ctx->cnx_server))->nb_wt_connections != 1) {
        DBG_PRINTF("Case %d, the session was not accepted", (int)end_case);
        ret = -1;
    }
    if (ret == 0 && end_case == stream_end_wt_fin) {
        ret = picoquic_add_to_stream(cnx, stream_id, close_capsule, sizeof(close_capsule), 1);
    }
    else if (ret == 0 && end_case == stream_end_stop_then_fin) {
        ret = picoquic_add_to_stream(cnx, stream_id, NULL, 0, 1);
    }
    else if (ret == 0 && end_case != stream_end_fin && end_case != stream_end_stop_sending) {
        ret = picoquic_reset_stream(cnx, stream_id, 0);
    }
    if (ret == 0) {
        ret = tls_api_wait_for_timeout(test_ctx, simulated_time, delay);
    }
    return ret;
}

static int h3zero_stream_end_one(stream_end_case_t end_case)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_connection_id_t initial_cid = { {0x24, 0x54, 0xe9, 0xd0, 0, 0, 0, 0}, 8 };
    picohttp_server_path_item_t path_item = { 0 };
    picohttp_server_parameters_t server_param = { 0 };
    uint64_t first_stream = (end_case == stream_end_reset_unidir) ? 2 : 0;
    uint64_t nb_streams_before = 0;
    int nb_contexts_before = 0;
    int ret = 0;

    initial_cid.id[4] = (uint8_t)end_case;
    path_item.path = "/baton";
    path_item.path_length = 6;
    path_item.path_callback = wt_baton_callback;
    path_item.connect_protocol = "webtransport";
    path_item.connect_protocol_length = 12;
    server_param.path_table = &path_item;
    server_param.path_table_nb = 1;

    ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOHTTP_ALPN_H3_LATEST, &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid);
    if (ret == 0 && (test_ctx == NULL || test_ctx->cnx_client == NULL || test_ctx->qserver == NULL)) {
        ret = -1;
    }
    if (ret == 0) {
        picoquic_set_alpn_select_fn_v2(test_ctx->qserver, picoquic_demo_server_callback_select_alpn);
        picoquic_set_default_callback(test_ctx->qserver, h3zero_callback, &server_param);
        picoquic_set_callback(test_ctx->cnx_client, h3zero_stream_end_client_callback, NULL);
        ret = picoquic_start_client_cnx(test_ctx->cnx_client);
    }
    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }
    if (ret == 0) {
        ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, 200000);
    }
    if (ret == 0 && test_ctx->cnx_server == NULL) {
        ret = -1;
    }
    if (ret == 0) {
        h3zero_callback_ctx_t* h3_ctx = (h3zero_callback_ctx_t*)picoquic_get_callback_context(test_ctx->cnx_server);

        nb_contexts_before = h3_ctx->h3_stream_tree.size;
        nb_streams_before = (uint64_t)test_ctx->cnx_server->stream_tree.size;
        for (int i = 0; ret == 0 && i < STREAM_END_NB_STREAMS; i++) {
            ret = h3zero_stream_end_one_stream(test_ctx, &simulated_time, end_case, first_stream + 4 * (uint64_t)i);
        }
        if (ret == 0 && picoquic_get_cnx_state(test_ctx->cnx_server) != picoquic_state_ready) {
            DBG_PRINTF("Case %d, the connection was closed, error 0x%" PRIx64, (int)end_case, picoquic_get_application_error(test_ctx->cnx_client));
            ret = -1;
        }
        if (ret == 0 && (h3_ctx->h3_stream_tree.size != nb_contexts_before ||
            (uint64_t)test_ctx->cnx_server->stream_tree.size != nb_streams_before)) {
            DBG_PRINTF("Case %d, kept %d contexts and %d streams", (int)end_case,
                h3_ctx->h3_stream_tree.size - nb_contexts_before, (int)(test_ctx->cnx_server->stream_tree.size - nb_streams_before));
            ret = -1;
        }
    }
    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

int h3zero_stream_end_test(void)
{
    int ret = 0;

    for (int i = 0; ret == 0 && i < (int)stream_end_nb_cases; i++) {
        ret = h3zero_stream_end_one((stream_end_case_t)i);
    }
    return ret;
}

int picowt_baton_basic_test(void)
{
    int ret = picowt_baton_test_one(1, "/baton?baton=240", 0, 2000000, ".", ".");

    return ret;
}

int picowt_baton_error_test(void)
{
    int ret = picowt_baton_test_one(4, "/baton?inject=1", 0, 2000000, ".", ".");

    return ret;
}

int picowt_baton_long_test(void)
{
    int ret = picowt_baton_test_one(2, "/baton", 0, 5000000, ".", ".");

    return ret;
}

int picowt_baton_wrong_test(void)
{
    int ret = picowt_baton_test_one(3, "/wrong_baton", 0, 2000000, ".", ".");

    return ret;
}

int picowt_baton_uri_test(void)
{
    int ret = picowt_baton_test_one(5, "/baton?baton=33", 0, 5000000, ".", ".");

    return ret;
}

int picowt_baton_multi_test(void)
{
    int ret = picowt_baton_test_one(6, "/baton?baton=240&count=4", 0, 5000000, ".", ".");

    return ret;
}

int picowt_baton_random_test(void)
{
    int ret = picowt_baton_test_one(7, "/baton?count=4", 0, 5000000, ".", ".");

    return ret;
}

int picowt_baton_krome_test(void)
{
    int ret = picowt_baton_test_one(8, "/baton?baton=240", 0, 2000000, ".", ".");

    return ret;
}

int picowt_baton_reset_test(void)
{
    int ret = picowt_baton_test_one(9, "/baton?count=8", 0, 5000000, ".", ".");

    return ret;
}

int picowt_baton_stop_reset_test(void)
{
    int ret = picowt_baton_test_one(11, "/baton?count=8", 0, 5000000, ".", ".");

    return ret;
}

int picowt_baton_bad_params_test(void)
{
    /* Check that a connect attempt with bad parameters is processed properly. */
    int ret = picowt_baton_test_one(12, "/baton?version=1", 0, 2000000, ".", ".");

    return ret;
}

int picowt_baton_bad_params_syntax_test(void)
{
    /* Same as picowt_baton_bad_params_test, but the "version" value itself
     * fails to parse as a number (wt_baton_ctx_path_params's first check),
     * instead of parsing fine and then failing the range/version check
     * (its second check, already covered by test 12). */
    int ret = picowt_baton_test_one(13, "/baton?version=abc", 0, 2000000, ".", ".");

    return ret;
}

int picowt_baton_server_reject_test(void)
{
    /* Tests 12 and 13 both use a bad path that the client itself refuses
     * to send, via wt_baton_prepare_context's own call to
     * wt_baton_ctx_path_params -- so the CONNECT never actually reaches
     * the server, and wt_baton_accept's own rejection of a bad path
     * (including the cleanup through picowt_abort_registration) is never
     * exercised. Test 14 (handled by a special case in
     * picowt_baton_test_one_ex) sends the same bad "version" value, but
     * bypasses the client-side check so the server is the one to parse
     * and reject it. */
    int ret = picowt_baton_test_one(14, "/baton?version=1", 0, 2000000, ".", ".");

    return ret;
}

int picowt_baton_fin_before_baton_test(void)
{
    /* A malformed peer opens a new baton data stream and FINs it
     * immediately, without ever sending the padding length and baton
     * byte the protocol requires. wt_baton must detect and reject this,
     * not read past the incomplete buffer -- see
     * picowt_baton_test_fin_before_baton and wt_baton_stream_data's
     * "Error: FIN before baton on data stream" branch. */
    int ret = picowt_baton_test_one(15, "/baton?baton=240", 0, 2000000, ".", ".");

    return ret;
}

int picowt_baton_wrong_stream_test(void)
{
    /* A malformed peer opens a second baton data stream while the first
     * is still incomplete. With the default lane count (1), the peer has
     * no free incoming slot for it -- see
     * picowt_baton_test_extra_incoming_stream and wt_baton_stream_data's
     * "Received baton data on wrong stream" branch. */
    int ret = picowt_baton_test_one(16, "/baton?baton=240", 0, 2000000, ".", ".");

    return ret;
}

int picowt_baton_wildcard_test(void)
{
    picohttp_server_path_item_t wildcard_table[1] = {
        {
            .path = "*",
            .path_length = 1,
            .path_callback = wt_baton_callback,
            .connect_protocol = H3ZERO_WEBTRANSPORT_H3_PROTOCOL,
            .connect_protocol_length = sizeof(H3ZERO_WEBTRANSPORT_H3_PROTOCOL) - 1,
            .origin_validator = h3zero_origin_validator_allow_all
        }
    };
    /* /baton is not a specific entry in wildcard_table; the '*' handler must catch it */
    return picowt_baton_test_one_ex(1, "/baton?baton=240", 0, 2000000, ".", ".",
        wildcard_table, 1);
}

int picowt_baton_overflow_test(void)
{
    int ret = picowt_baton_test_one(10, "/baton?count=8", 0, 5000000, ".", ".");

    return ret;
}

/* Only one WT session per H3 connection is allowed, because WT flow control is not
 * implemented. The client uses a minimal "probe" WT callback instead of the baton
 * client, because the baton client closes the QUIC connection when its session ends,
 * which would prevent testing back to back sessions. */
typedef struct st_picowt_one_session_probe_t {
    int nb_accepted;
    int nb_refused;
    int nb_deregistered;
} picowt_one_session_probe_t;

static int picowt_one_session_probe_callback(picoquic_cnx_t* cnx,
    uint8_t* UNUSED(bytes), size_t UNUSED(length),
    picohttp_call_back_event_t wt_event,
    struct st_h3zero_stream_ctx_t* stream_ctx,
    void* path_app_ctx)
{
    picowt_one_session_probe_t* probe = (picowt_one_session_probe_t*)path_app_ctx;

    switch (wt_event) {
    case picohttp_callback_connect_accepted:
        probe->nb_accepted++;
        break;
    case picohttp_callback_connect_refused:
        picowt_uncount_session((h3zero_callback_ctx_t*)picoquic_get_callback_context(cnx), stream_ctx);
        probe->nb_refused++;
        break;
    case picohttp_callback_deregister:
        picowt_deregister(cnx, (h3zero_callback_ctx_t*)picoquic_get_callback_context(cnx), stream_ctx);
        probe->nb_deregistered++;
        break;
    default:
        /* Data, datagrams, resets, etc. are ignored by the probe. */
        break;
    }
    return 0;
}

typedef struct st_picowt_one_session_wait_t {
    picowt_one_session_probe_t* probe;
    picoquic_cnx_t* cnx_server;
    uint64_t control_stream_id;
} picowt_one_session_wait_t;

/* Done when the probe's CONNECT got a response, or, if probe is NULL, when the
 * server has removed the session registered for control_stream_id. */
static int picowt_one_session_is_done(picowt_one_session_wait_t* w)
{
    int is_done = 0;

    if (w->probe != NULL) {
        is_done = (w->probe->nb_accepted + w->probe->nb_refused) > 0;
    }
    else {
        h3zero_callback_ctx_t* h3_server = (w->cnx_server == NULL) ? NULL :
            (h3zero_callback_ctx_t*)picoquic_get_callback_context(w->cnx_server);
        is_done = (h3_server != NULL && h3zero_find_stream_prefix(h3_server, w->control_stream_id) == NULL);
    }
    return is_done;
}

static int picowt_one_session_wait(picoquic_test_tls_api_ctx_t* test_ctx, uint64_t* simulated_time,
    picowt_one_session_wait_t* w, char const* step)
{
    int ret = 0;
    int nb_trials = 0;
    int was_active = 0;
    uint64_t time_out = *simulated_time + 10000000;

    while (ret == 0 && !picowt_one_session_is_done(w)) {
        if (picoquic_get_cnx_state(test_ctx->cnx_client) >= picoquic_state_disconnecting) {
            DBG_PRINTF("%s: client connection closed", step);
            ret = -1;
        }
        else if (++nb_trials > 10000) {
            DBG_PRINTF("%s: not done after %d trials", step, nb_trials);
            ret = -1;
        }
        else {
            ret = tls_api_one_sim_round(test_ctx, simulated_time, time_out, &was_active);
        }
    }
    return ret;
}

/* Open a WT session from the client, using a new control stream. */
static int picowt_one_session_connect(picoquic_test_tls_api_ctx_t* test_ctx, h3zero_callback_ctx_t* h3zero_cb,
    char const* path, picowt_one_session_probe_t* probe, h3zero_stream_ctx_t** p_control_stream_ctx)
{
    int ret = 0;

    if ((*p_control_stream_ctx = picowt_set_control_stream(test_ctx->cnx_client, h3zero_cb)) == NULL) {
        ret = -1;
    }
    else {
        ret = picowt_connect(test_ctx->cnx_client, h3zero_cb, *p_control_stream_ctx,
            PICOQUIC_TEST_SNI, path, picowt_one_session_probe_callback, probe, PICOWT_BATON_ALPN_AVAILABLE);
    }
    return ret;
}

/* Close a WT session from the client, then wait until the server has removed it. */
static int picowt_one_session_close(picoquic_test_tls_api_ctx_t* test_ctx, h3zero_callback_ctx_t* h3zero_cb,
    uint64_t* simulated_time, h3zero_stream_ctx_t* control_stream_ctx, char const* step)
{
    int ret = 0;
    picowt_one_session_wait_t w = { NULL, test_ctx->cnx_server, control_stream_ctx->stream_id };

    if ((ret = picowt_send_close_session_message(test_ctx->cnx_client, control_stream_ctx, 0, NULL)) != 0) {
        DBG_PRINTF("%s: cannot send close session message", step);
    }
    else {
        h3zero_delete_stream_prefix(test_ctx->cnx_client, h3zero_cb, w.control_stream_id);
        if (h3zero_cb->nb_wt_connections != 0) {
            DBG_PRINTF("%s: client still counts %d WT sessions", step, h3zero_cb->nb_wt_connections);
            ret = -1;
        }
        else {
            ret = picowt_one_session_wait(test_ctx, simulated_time, &w, step);
        }
    }
    return ret;
}

static int picowt_one_session_test_one(picohttp_server_path_item_t* table, size_t table_nb, uint8_t test_id)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picohttp_server_parameters_t server_param = { 0 };
    picoquic_connection_id_t initial_cid = { {0x77, 0x74, 0xba, 0x01, test_id, 0, 0, 0}, 8 };
    h3zero_callback_ctx_t* h3zero_cb = NULL;
    h3zero_stream_ctx_t* control_stream_ctx[4] = { NULL, NULL, NULL, NULL };
    picowt_one_session_probe_t probe[4];
    picowt_one_session_wait_t w = { NULL, NULL, 0 };
    int ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, "h3", &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid);

    memset(probe, 0, sizeof(probe));

    if (ret != 0 || test_ctx == NULL || test_ctx->cnx_client == NULL) {
        DBG_PRINTF("%s", "Could not create the QUIC test contexts");
        ret = -1;
    }
    else {
        picoquic_set_qlog(test_ctx->qserver, ".");
        picoquic_set_qlog(test_ctx->qclient, ".");
        picowt_set_default_transport_parameters(test_ctx->qserver);
        server_param.path_table = table;
        server_param.path_table_nb = table_nb;
        picoquic_set_alpn_select_fn_v2(test_ctx->qserver, picoquic_demo_server_callback_select_alpn);
        picoquic_set_default_callback(test_ctx->qserver, h3zero_callback, &server_param);
        ret = picowt_prepare_client_cnx(test_ctx->qclient, (struct sockaddr*)NULL,
            &test_ctx->cnx_client, &h3zero_cb, &control_stream_ctx[0], simulated_time, PICOQUIC_TEST_SNI);
    }

    /* First session, deferred until the H3 connection is established. */
    if (ret == 0) {
        ret = picowt_connect(test_ctx->cnx_client, h3zero_cb, control_stream_ctx[0],
            PICOQUIC_TEST_SNI, table[0].path, picowt_one_session_probe_callback, &probe[0], PICOWT_BATON_ALPN_AVAILABLE);
    }
    if (ret == 0) {
        ret = picoquic_start_client_cnx(test_ctx->cnx_client);
    }
    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }
    if (ret == 0) {
        w.probe = &probe[0];
        if ((ret = picowt_one_session_wait(test_ctx, &simulated_time, &w, "first session")) == 0 &&
            probe[0].nb_accepted != 1) {
            DBG_PRINTF("%s", "First WT session was not accepted");
            ret = -1;
        }
    }

    /* The client must refuse to open a second session. */
    if (ret == 0 && picowt_one_session_connect(test_ctx, h3zero_cb, table[0].path, &probe[1], &control_stream_ctx[1]) == 0) {
        DBG_PRINTF("%s", "Client accepted to open a second WT session");
        ret = -1;
    }

    /* Simulate a client that does not enforce the limit: the server must refuse
     * a second session, whether on the same path or on a different path. */
    for (int i = 1; ret == 0 && i <= 2; i++) {
        h3zero_cb->nb_wt_connections = 0;
        if ((ret = picowt_one_session_connect(test_ctx, h3zero_cb, table[(i <= (int)table_nb) ? i - 1 : 0].path,
            &probe[i], &control_stream_ctx[i])) != 0) {
            DBG_PRINTF("Cannot send second CONNECT, case %d", i);
        }
        else {
            w.probe = &probe[i];
            if ((ret = picowt_one_session_wait(test_ctx, &simulated_time, &w, "second session")) == 0 &&
                probe[i].nb_refused != 1) {
                DBG_PRINTF("Server accepted an extra WT session on %s", table[(i <= (int)table_nb) ? i - 1 : 0].path);
                ret = -1;
            }
            else if (ret == 0 && h3zero_cb->nb_wt_connections != 0) {
                DBG_PRINTF("Refused session still counted, nb_wt_connections = %d", h3zero_cb->nb_wt_connections);
                ret = -1;
            }
            else if (ret == 0) {
                /* Data sent after a refused CONNECT must be dropped by the server, not passed to the path callback. */
                uint8_t data_frame[3] = { h3zero_frame_data, 0x01, 0x41 };

                if ((ret = picoquic_add_to_stream(test_ctx->cnx_client, control_stream_ctx[i]->stream_id,
                    data_frame, sizeof(data_frame), 0)) == 0 &&
                    (ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, 100000)) == 0 &&
                    (test_ctx->cnx_server == NULL || test_ctx->cnx_server->cnx_state != picoquic_state_ready ||
                    test_ctx->cnx_client->cnx_state != picoquic_state_ready)) {
                    DBG_PRINTF("Connection broken after data on refused CONNECT stream %" PRIu64, control_stream_ctx[i]->stream_id);
                    ret = -1;
                }
            }
        }
        /* Restore the count for the first session. */
        h3zero_cb->nb_wt_connections = 1;
    }
    if (ret == 0) {
        /* Deregistering the refused sessions must not count them out a second time. */
        h3zero_delete_stream_prefix(test_ctx->cnx_client, h3zero_cb, control_stream_ctx[1]->stream_id);
        h3zero_delete_stream_prefix(test_ctx->cnx_client, h3zero_cb, control_stream_ctx[2]->stream_id);
        if (h3zero_cb->nb_wt_connections != 1) {
            DBG_PRINTF("Refused sessions counted out twice, nb_wt_connections = %d", h3zero_cb->nb_wt_connections);
            ret = -1;
        }
    }

    /* Back to back sessions: close the first session, then open a new one. */
    if (ret == 0) {
        ret = picowt_one_session_close(test_ctx, h3zero_cb, &simulated_time, control_stream_ctx[0], "close first session");
    }
    if (ret == 0) {
        if ((ret = picowt_one_session_connect(test_ctx, h3zero_cb, table[0].path, &probe[3], &control_stream_ctx[3])) != 0) {
            DBG_PRINTF("%s", "Client refused to open a session after the first one was closed");
        }
        else {
            w.probe = &probe[3];
            if ((ret = picowt_one_session_wait(test_ctx, &simulated_time, &w, "back to back session")) == 0 &&
                probe[3].nb_accepted != 1) {
                DBG_PRINTF("%s", "Server refused a session after the first one was closed");
                ret = -1;
            }
        }
    }
    if (ret == 0) {
        ret = picowt_one_session_close(test_ctx, h3zero_cb, &simulated_time, control_stream_ctx[3], "close back to back session");
    }

    /* Close the connection, and verify that it closes without error. */
    if (ret == 0) {
        int nb_trials = 0;
        int was_active = 0;
        uint64_t time_out = simulated_time + 10000000;

        ret = picoquic_close(test_ctx->cnx_client, 0);
        while (ret == 0 && picoquic_get_cnx_state(test_ctx->cnx_client) != picoquic_state_disconnected &&
            ++nb_trials < 10000) {
            ret = tls_api_one_sim_round(test_ctx, &simulated_time, time_out, &was_active);
        }
        if (ret == 0 && (test_ctx->cnx_client->remote_error != 0 || test_ctx->cnx_client->local_error != 0)) {
            DBG_PRINTF("Connection close error: remote %llu, local %llu",
                (unsigned long long)test_ctx->cnx_client->remote_error,
                (unsigned long long)test_ctx->cnx_client->local_error);
            ret = -1;
        }
    }

    if (h3zero_cb != NULL) {
        h3zero_callback_delete_context(test_ctx->cnx_client, h3zero_cb);
    }
    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }

    return ret;
}

int picowt_one_session_test(void)
{
    picohttp_server_path_item_t two_path_table[2] = {
        {
            .path = "/baton",
            .path_length = 6,
            .path_callback = wt_baton_callback,
            .path_app_ctx = &baton_test_ctx,
            .connect_protocol = H3ZERO_WEBTRANSPORT_H3_PROTOCOL,
            .connect_protocol_length = sizeof(H3ZERO_WEBTRANSPORT_H3_PROTOCOL) - 1,
            .origin_validator = h3zero_origin_validator_allow_all
        },
        {
            .path = "/baton2",
            .path_length = 7,
            .path_callback = wt_baton_callback,
            .path_app_ctx = &baton_test_ctx,
            .connect_protocol = H3ZERO_WEBTRANSPORT_H3_PROTOCOL,
            .connect_protocol_length = sizeof(H3ZERO_WEBTRANSPORT_H3_PROTOCOL) - 1,
            .origin_validator = h3zero_origin_validator_allow_all
        }
    };

    return picowt_one_session_test_one(two_path_table, 2, 0);
}

/* Same test, using the path table item set by wt_baton_server() in baton_app */
int picowt_one_session_baton_route_test(void)
{
    picohttp_server_path_item_t baton_route;

    wt_baton_set_path_item(&baton_route, "/baton", NULL);

    return picowt_one_session_test_one(&baton_route, 1, 1);
}

static int picowt_noop_callback(picoquic_cnx_t* UNUSED(cnx),
    uint8_t* UNUSED(bytes), size_t UNUSED(length),
    picohttp_call_back_event_t UNUSED(wt_event),
    struct st_h3zero_stream_ctx_t* UNUSED(stream_ctx),
    void* UNUSED(path_app_ctx))
{
    return 0;
}

static int picowt_parse_connect_protocol(uint8_t* frame, h3zero_header_parts_t* header)
{
    uint64_t frame_type = 0;
    uint64_t header_length = 0;
    const uint8_t* bytes = frame;
    const uint8_t* bytes_max = frame + PICOHTTP_SERVER_FRAME_MAX;

    memset(header, 0, sizeof(h3zero_header_parts_t));
    bytes = picoquic_frames_varint_decode(bytes, bytes_max, &frame_type);
    if (bytes == NULL || frame_type != h3zero_frame_header ||
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &header_length)) == NULL ||
        bytes + header_length > bytes_max ||
        h3zero_parse_qpack_header_frame((uint8_t*)bytes,
            (uint8_t*)bytes + header_length, header) != bytes + header_length) {
        return -1;
    }

    return 0;
}

static int picowt_connect_protocol_test_one(picoquic_cnx_t* cnx,
    int draft15, const char* expected_protocol)
{
    h3zero_callback_ctx_t h3_ctx = { 0 };
    h3zero_stream_ctx_t* stream_ctx = NULL;
    h3zero_header_parts_t header = { 0 };
    int ret = 0;

    h3zero_init_stream_tree(&h3_ctx.h3_stream_tree);
    h3_ctx.settings.settings_received = 1;
    h3_ctx.settings.h3_datagram = 1;
    if (draft15) {
        h3_ctx.settings.enable_connect_protocol = 1;
        h3_ctx.settings.webtransport_enabled = 1;
    }
    else {
        h3_ctx.settings.webtransport_max_sessions = 1;
    }
    cnx->remote_parameters.max_datagram_frame_size = PICOQUIC_MAX_PACKET_SIZE;
    cnx->remote_parameters.is_reset_stream_at_enabled = 1;

    stream_ctx = picowt_set_control_stream(cnx, &h3_ctx);
    if (stream_ctx == NULL) {
        ret = -1;
    }
    else {
        ret = picowt_connect_ex(cnx, &h3_ctx, stream_ctx, PICOQUIC_TEST_SNI,
            "/baton", picowt_noop_callback, NULL, PICOWT_BATON_ALPN_AVAILABLE, NULL, 0);
    }
    if (ret == 0) {
        ret = picowt_parse_connect_protocol(stream_ctx->frame, &header);
    }
    if (ret == 0 && (header.protocol_length != strlen(expected_protocol) ||
        memcmp(header.protocol, expected_protocol, header.protocol_length) != 0)) {
        ret = -1;
    }

    h3zero_release_header_parts(&header);
    if (stream_ctx != NULL) {
        h3zero_delete_stream(cnx, &h3_ctx, stream_ctx);
    }
    h3zero_delete_all_stream_prefixes(cnx, &h3_ctx);

    return ret;
}

static int picowt_connect_protocol_test(picoquic_cnx_t* cnx)
{
    int ret = picowt_connect_protocol_test_one(cnx, 1, H3ZERO_WEBTRANSPORT_H3_PROTOCOL);

    if (ret == 0) {
        ret = picowt_connect_protocol_test_one(cnx, 0, H3ZERO_WEBTRANSPORT_H3_PROTOCOL_OLD);
    }

    return ret;
}

/* picowt_connect_ex registers a stream prefix before checking that the peer's
 * settings meet WebTransport requirements. If they don't -- here, deliberately
 * leaving h3_datagram unset -- it must unwind that registration via
 * picowt_abort_registration rather than leaving a dangling prefix behind. */
static int picowt_connect_abort_test(picoquic_cnx_t* cnx)
{
    h3zero_callback_ctx_t h3_ctx = { 0 };
    h3zero_stream_ctx_t* stream_ctx = NULL;
    int ret = 0;

    h3zero_init_stream_tree(&h3_ctx.h3_stream_tree);
    h3_ctx.settings.settings_received = 1;
    h3_ctx.settings.enable_connect_protocol = 1;
    h3_ctx.settings.webtransport_enabled = 1;
    cnx->remote_parameters.max_datagram_frame_size = PICOQUIC_MAX_PACKET_SIZE;
    cnx->remote_parameters.is_reset_stream_at_enabled = 1;

    stream_ctx = picowt_set_control_stream(cnx, &h3_ctx);
    if (stream_ctx == NULL) {
        ret = -1;
    }
    else {
        uint64_t stream_id = stream_ctx->stream_id;

        ret = picowt_connect_ex(cnx, &h3_ctx, stream_ctx, PICOQUIC_TEST_SNI,
            "/baton", picowt_noop_callback, NULL, PICOWT_BATON_ALPN_AVAILABLE, NULL, 0);

        if (ret == 0) {
            /* Requirements were unexpectedly met -- the abort path was not exercised. */
            ret = -1;
        }
        else if (h3zero_find_stream_prefix(&h3_ctx, stream_id) != NULL) {
            /* picowt_abort_registration should have removed the prefix it registered. */
            ret = -1;
        }
        else {
            ret = 0;
        }

        h3zero_delete_stream(cnx, &h3_ctx, stream_ctx);
    }
    h3zero_delete_all_stream_prefixes(cnx, &h3_ctx);

    return ret;
}

/* picowt_abort_registration with a NULL h3_ctx -- e.g. the connection-level
 * setup failed before any h3 context existed -- must still safely clear the
 * stream_ctx's callback pointers and report that the caller owns freeing it,
 * without touching any stream prefix table. */
static int picowt_abort_registration_no_ctx_test(void)
{
    int ret = 0;
    h3zero_stream_ctx_t stream_ctx;

    memset(&stream_ctx, 0, sizeof(h3zero_stream_ctx_t));
    stream_ctx.stream_id = 4;
    stream_ctx.path_callback = picowt_noop_callback;

    if (picowt_abort_registration(NULL, NULL, &stream_ctx) != 1 ||
        stream_ctx.path_callback != NULL) {
        ret = -1;
    }

    return ret;
}

/* picowt_process_pending_connect's rejection branch runs when settings
 * finally arrive for a CONNECT that had to be deferred (sent before
 * settings_received was set) but still don't meet WebTransport requirements.
 * That's a different path from picowt_connect_ex's own immediate-failure
 * check: it requires the CONNECT to have been deferred first, then settings
 * to arrive and still fail the requirements check. Use a real callback so
 * the connect_refused notification to the app is also exercised. */
static int picowt_deferred_connect_reject_test(picoquic_cnx_t* cnx)
{
    h3zero_callback_ctx_t h3_ctx = { 0 };
    h3zero_stream_ctx_t* stream_ctx = NULL;
    int ret = 0;

    h3zero_init_stream_tree(&h3_ctx.h3_stream_tree);
    /* settings_received is left at 0, so picowt_connect_ex defers the CONNECT. */

    stream_ctx = picowt_set_control_stream(cnx, &h3_ctx);
    if (stream_ctx == NULL) {
        ret = -1;
    }
    else {
        ret = picowt_connect_ex(cnx, &h3_ctx, stream_ctx, PICOQUIC_TEST_SNI,
            "/baton", picowt_noop_callback, NULL, PICOWT_BATON_ALPN_AVAILABLE, NULL, 0);

        if (ret != 0 || h3_ctx.pending_wt_connect != stream_ctx) {
            /* Should have been deferred, not failed or sent outright. */
            ret = -1;
        }
        else {
            /* Settings "arrive" but still don't meet requirements (h3_datagram
             * is left unset) -- the pending CONNECT must be gracefully rejected. */
            h3_ctx.settings.settings_received = 1;
            ret = picowt_process_pending_connect(cnx, &h3_ctx);

            if (ret != 0 || h3_ctx.pending_wt_connect != NULL ||
                h3zero_find_stream_prefix(&h3_ctx, stream_ctx->stream_id) != NULL) {
                /* Rejection must clear the pending state and the prefix it had registered. */
                ret = -1;
            }
        }

        h3zero_delete_stream(cnx, &h3_ctx, stream_ctx);
    }
    h3zero_delete_all_stream_prefixes(cnx, &h3_ctx);

    return ret;
}

/* picowt_select_wt_protocol parses a comma-separated list of protocol names
 * offered by the client. Two edge cases are not exercised by the baton
 * tests, which only ever offer well-formed, short protocol lists:
 * - a single candidate token so long it overflows the 254-byte scratch
 *   buffer, which must be treated as "no match" rather than overrun it;
 * - calling picowt_set_wt_protocol a second time on the same stream, which
 *   must fail since a protocol was already selected. */
static int picowt_select_wt_protocol_test(void)
{
    int ret = 0;
    h3zero_stream_ctx_t stream_ctx;
    char oversized_protocol[300];

    memset(oversized_protocol, 'x', sizeof(oversized_protocol) - 1);
    oversized_protocol[sizeof(oversized_protocol) - 1] = 0;

    memset(&stream_ctx, 0, sizeof(h3zero_stream_ctx_t));
    stream_ctx.ps.stream_state.header.wt_available_protocols = (uint8_t const*)oversized_protocol;

    if (picowt_select_wt_protocol(&stream_ctx, oversized_protocol) == 0) {
        /* An oversized candidate must never be treated as a match. */
        ret = -1;
    }
    else if (stream_ctx.ps.stream_state.wt_protocol != NULL) {
        ret = -1;
    }
    else if (picowt_set_wt_protocol(&stream_ctx, H3ZERO_WEBTRANSPORT_H3_PROTOCOL) != 0 ||
        stream_ctx.ps.stream_state.wt_protocol == NULL) {
        ret = -1;
    }
    else if (picowt_set_wt_protocol(&stream_ctx, H3ZERO_WEBTRANSPORT_H3_PROTOCOL_OLD) == 0) {
        /* A protocol was already selected; re-selecting must fail. */
        ret = -1;
    }

    free((void*)stream_ctx.ps.stream_state.wt_protocol);

    return ret;
}

/* picowt_send_close_session_message must reject an error message too long to
 * fit its fixed 512-byte encoding buffer, rather than overrun it. On that
 * failure path neither cnx nor the stream state is touched further, so a
 * minimal stack stream_ctx (with is_fin_sent left clear) is enough. */
static int picowt_send_close_session_message_too_long_test(void)
{
    int ret = 0;
    h3zero_stream_ctx_t control_stream_ctx;
    char long_err_msg[600];

    memset(&control_stream_ctx, 0, sizeof(h3zero_stream_ctx_t));
    memset(long_err_msg, 'e', sizeof(long_err_msg) - 1);
    long_err_msg[sizeof(long_err_msg) - 1] = 0;

    if (picowt_send_close_session_message(NULL, &control_stream_ctx, 0, long_err_msg) == 0) {
        ret = -1;
    }

    return ret;
}

static int picowt_get_authority_test(void)
{
    int ret = 0;
    h3zero_stream_ctx_t stream_ctx;
    const uint8_t* test_authority = (const uint8_t*)"example.com";

    memset(&stream_ctx, 0, sizeof(h3zero_stream_ctx_t));
    stream_ctx.ps.stream_state.header.authority = test_authority;

    if (picowt_get_authority(&stream_ctx) != (const char*)test_authority) {
        ret = -1;
    }

    return ret;
}

/* h3zero_check_connect_protocol accepts an exact match against the path
 * item's configured protocol, and leniently accepts either draft name
 * ("webtransport" or "webtransport-h3") when the other side used the other
 * one -- but must reject a protocol that is neither. Only the accept paths
 * are exercised by the baton tests; the genuine-rejection path is not. */
static int h3zero_check_connect_protocol_test(void)
{
    int ret = 0;
    picohttp_server_path_item_t item = { 0 };
    h3zero_stream_ctx_t stream_ctx;
    char const* new_protocol = H3ZERO_WEBTRANSPORT_H3_PROTOCOL;
    char const* old_protocol = H3ZERO_WEBTRANSPORT_H3_PROTOCOL_OLD;
    char const* bogus_protocol = "not-a-webtransport-protocol";

    item.connect_protocol = new_protocol;
    item.connect_protocol_length = strlen(new_protocol);

    /* Exact match: accepted */
    memset(&stream_ctx, 0, sizeof(h3zero_stream_ctx_t));
    stream_ctx.ps.stream_state.header.protocol = (uint8_t const*)new_protocol;
    stream_ctx.ps.stream_state.header.protocol_length = strlen(new_protocol);
    if (h3zero_check_connect_protocol(&item, &stream_ctx) != 0) {
        ret = -1;
    }

    /* Old draft name against a new-draft path item: lenient match, accepted */
    if (ret == 0) {
        stream_ctx.ps.stream_state.header.protocol = (uint8_t const*)old_protocol;
        stream_ctx.ps.stream_state.header.protocol_length = strlen(old_protocol);
        if (h3zero_check_connect_protocol(&item, &stream_ctx) != 0) {
            ret = -1;
        }
    }

    /* Genuinely unrelated protocol: rejected */
    if (ret == 0) {
        stream_ctx.ps.stream_state.header.protocol = (uint8_t const*)bogus_protocol;
        stream_ctx.ps.stream_state.header.protocol_length = strlen(bogus_protocol);
        if (h3zero_check_connect_protocol(&item, &stream_ctx) == 0) {
            ret = -1;
        }
    }

    /* Strings that only start with "webtransport": rejected, the equivalence is limited to the two exact tokens */
    if (ret == 0) {
        char const* prefixed[] = { "webtransportXYZ", "webtransport-h3x" };
        for (size_t i = 0; ret == 0 && i < sizeof(prefixed) / sizeof(prefixed[0]); i++) {
            stream_ctx.ps.stream_state.header.protocol = (uint8_t const*)prefixed[i];
            stream_ctx.ps.stream_state.header.protocol_length = strlen(prefixed[i]);
            if (h3zero_check_connect_protocol(&item, &stream_ctx) == 0) {
                DBG_PRINTF("Protocol %s accepted on a web transport path", prefixed[i]);
                ret = -1;
            }
        }
    }

    /* Classic CONNECT, without ":protocol": rejected on a path that declares a protocol */
    if (ret == 0) {
        stream_ctx.ps.stream_state.header.protocol = NULL;
        stream_ctx.ps.stream_state.header.protocol_length = 0;
        if (h3zero_check_connect_protocol(&item, &stream_ctx) == 0) {
            ret = -1;
        }
    }

    /* New draft name against an old-draft path item: accepted */
    if (ret == 0) {
        item.connect_protocol = old_protocol;
        item.connect_protocol_length = strlen(old_protocol);
        stream_ctx.ps.stream_state.header.protocol = (uint8_t const*)new_protocol;
        stream_ctx.ps.stream_state.header.protocol_length = strlen(new_protocol);
        if (h3zero_check_connect_protocol(&item, &stream_ctx) != 0) {
            ret = -1;
        }
    }

    return ret;
}

/* picowt_is_webtransport_connect accepts the current and old web transport tokens,
 * and rejects other protocols, prefixes of the tokens, and classic CONNECT. */
static int picowt_is_webtransport_connect_test(void)
{
    int ret = 0;
    h3zero_stream_ctx_t stream_ctx;
    struct {
        char const* protocol;
        int expected;
    } test_cases[] = {
        { H3ZERO_WEBTRANSPORT_H3_PROTOCOL, 1 },
        { H3ZERO_WEBTRANSPORT_H3_PROTOCOL_OLD, 1 },
        { "connect-udp", 0 },
        { "webtrans", 0 },
        { "webtransport-h3x", 0 },
        { NULL, 0 }
    };

    for (size_t i = 0; ret == 0 && i < sizeof(test_cases) / sizeof(test_cases[0]); i++) {
        memset(&stream_ctx, 0, sizeof(h3zero_stream_ctx_t));
        if (test_cases[i].protocol != NULL) {
            stream_ctx.ps.stream_state.header.protocol = (uint8_t const*)test_cases[i].protocol;
            stream_ctx.ps.stream_state.header.protocol_length = strlen(test_cases[i].protocol);
        }
        if (picowt_is_webtransport_connect(&stream_ctx) != test_cases[i].expected) {
            DBG_PRINTF("picowt_is_webtransport_connect(%s) != %d",
                (test_cases[i].protocol == NULL) ? "NULL" : test_cases[i].protocol, test_cases[i].expected);
            ret = -1;
        }
    }
    return ret;
}

/* A classic CONNECT (no :protocol) on a path that does not declare a connect protocol
 * is refused by h3zero, and the baton app would also refuse it with picowt_is_webtransport_connect,
 * so no uncounted web transport session is created. */
static int picowt_baton_refuses_classic_connect_test(void)
{
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    static const char connect_path[] = "/baton";
    int ret = picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time);

    if (ret == 0) {
        h3zero_stream_ctx_t stream_ctx;
        picohttp_server_path_item_t local_table[1];
        h3zero_callback_ctx_t local_app_ctx = { 0 };

        memset(local_table, 0, sizeof(local_table));
        local_table[0].path = connect_path;
        local_table[0].path_length = sizeof(connect_path) - 1;
        local_table[0].path_callback = wt_baton_callback;
        local_app_ctx.path_table = local_table;
        local_app_ctx.path_table_nb = 1;

        memset(&stream_ctx, 0, sizeof(stream_ctx));
        stream_ctx.stream_id = 4;
        stream_ctx.ps.stream_state.header.method = h3zero_method_connect;
        stream_ctx.ps.stream_state.header.path = (const uint8_t*)connect_path;
        stream_ctx.ps.stream_state.header.path_length = sizeof(connect_path) - 1;
        /* wt_baton_accept finds the h3 context through the connection callback context */
        picoquic_set_callback(cnx, h3zero_callback, &local_app_ctx);

        if (h3zero_process_request_frame(cnx, &stream_ctx, &local_app_ctx) != 0 ||
            stream_ctx.path_callback != NULL || local_app_ctx.stream_prefixes.first != NULL) {
            DBG_PRINTF("%s", "Baton accepted a classic CONNECT");
            ret = -1;
        }
        picoquic_set_callback(cnx, NULL, NULL);
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* h3zero_delete_stream_prefix on a prefix that was never declared (or already
 * removed) must be a safe no-op that just logs, rather than touching the
 * (empty, or unrelated) prefix list. */
static int h3zero_delete_stream_prefix_not_found_test(picoquic_cnx_t* cnx)
{
    h3zero_callback_ctx_t h3_ctx = { 0 };

    h3zero_init_stream_tree(&h3_ctx.h3_stream_tree);

    h3zero_delete_stream_prefix(cnx, &h3_ctx, 12345);

    return 0;
}

/* h3zero_origin_validator_allow_all is wired into the demo server's and the
 * test path tables as the default origin_validator, but is only invoked from
 * within h3zero_common.c's CONNECT dispatch when an incoming request actually
 * carries an Origin header -- something none of the current test scenarios do.
 * Call it directly, matching its trivial "always allow" contract. */
static int picowt_origin_validator_test(void)
{
    int ret = 0;
    const uint8_t test_origin[] = "https://example.com";
    const uint8_t test_authority[] = "example.com";

    if (h3zero_origin_validator_allow_all(test_origin, sizeof(test_origin) - 1,
        test_authority, sizeof(test_authority) - 1, NULL) != 0) {
        ret = -1;
    }

    return ret;
}

int picowt_tp_test(void)
{
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    int ret = picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time);

    if (ret == 0) {
        /* Reset the client TP to low values in order to test the picowt function */

        if (cnx->local_parameters.initial_max_data >= 0x3FFF) {
            cnx->local_parameters.initial_max_data = 0x1000;
        }
        if (cnx->local_parameters.initial_max_stream_data_bidi_local >= 0x3FFF) {
            cnx->local_parameters.initial_max_stream_data_bidi_local = 0x1000;
        }
        if (cnx->local_parameters.initial_max_stream_data_bidi_remote >= 0x3FFF) {
            cnx->local_parameters.initial_max_stream_data_bidi_remote = 0x1000;
        }
        if (cnx->local_parameters.initial_max_stream_data_uni >= 0x3FFF) {
            cnx->local_parameters.initial_max_stream_data_uni = 0x1000;
        }
        if (cnx->local_parameters.initial_max_streams_bidi >= 0x3F) {
            cnx->local_parameters.initial_max_streams_bidi = 0;
        }
        if (cnx->local_parameters.initial_max_streams_uni >= 0x3F) {
            cnx->local_parameters.initial_max_streams_uni = 0;
        }
        if (cnx->local_parameters.max_datagram_frame_size > 0) {
            cnx->local_parameters.max_datagram_frame_size = 0;
        }
        /* Call the setup function */
        picowt_set_transport_parameters(cnx);

        /* verify*/
        if (cnx->local_parameters.initial_max_data < 0x3FFF ||
            cnx->local_parameters.initial_max_stream_data_bidi_local < 0x3FFF ||
            cnx->local_parameters.initial_max_stream_data_bidi_remote < 0x3FFF ||
            cnx->local_parameters.initial_max_stream_data_uni < 0x3FFF ||
            cnx->local_parameters.initial_max_streams_bidi < 0x3F ||
            cnx->local_parameters.initial_max_streams_uni < 0x3F ||
            cnx->local_parameters.max_datagram_frame_size == 0) {
            ret = -1;
        }
    }
    if (ret == 0) {
        ret = picowt_connect_protocol_test(cnx);
    }
    if (ret == 0) {
        ret = picowt_connect_abort_test(cnx);
    }
    if (ret == 0) {
        ret = picowt_deferred_connect_reject_test(cnx);
    }
    if (ret == 0) {
        ret = picowt_abort_registration_no_ctx_test();
    }
    if (ret == 0) {
        ret = picowt_select_wt_protocol_test();
    }
    if (ret == 0) {
        ret = picowt_send_close_session_message_too_long_test();
    }
    if (ret == 0) {
        ret = picowt_get_authority_test();
    }
    if (ret == 0) {
        ret = picowt_origin_validator_test();
    }
    if (ret == 0) {
        ret = h3zero_check_connect_protocol_test();
    }
    if (ret == 0) {
        ret = picowt_is_webtransport_connect_test();
    }
    if (ret == 0) {
        ret = picowt_baton_refuses_classic_connect_test();
    }
    if (ret == 0) {
        ret = h3zero_delete_stream_prefix_not_found_test(cnx);
    }

    picoquic_set_callback(cnx, NULL, NULL);
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

int h3zero_set_test_context(picoquic_quic_t** quic, picoquic_cnx_t** cnx, h3zero_callback_ctx_t** h3_ctx, uint64_t* simulated_time);

static uint8_t* picowt_test_format_capsule(uint8_t* bytes, uint8_t* bytes_max,
    uint64_t capsule_type, const uint8_t* payload, size_t payload_length)
{
    if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, capsule_type)) != NULL &&
        (bytes = picoquic_frames_varlen_encode(bytes, bytes_max, payload_length)) != NULL &&
        payload_length > 0) {
        if (bytes + payload_length > bytes_max) {
            bytes = NULL;
        }
        else {
            memcpy(bytes, payload, payload_length);
            bytes += payload_length;
        }
    }

    return bytes;
}

static int picowt_drain_send_check(picoquic_cnx_t* cnx, h3zero_stream_ctx_t* control_stream_ctx)
{
    int ret = 0;
    picoquic_stream_head_t* stream = picoquic_find_stream(cnx, control_stream_ctx->stream_id);

    if (stream == NULL || stream->send_queue == NULL) {
        ret = -1;
    }
    else {
        picoquic_stream_queue_node_t* send_node = stream->send_queue;
        const uint8_t* bytes = send_node->bytes;
        const uint8_t* bytes_max = bytes + send_node->length;
        const uint8_t* frame_max = NULL;
        uint64_t frame_type = UINT64_MAX;
        uint64_t frame_length = UINT64_MAX;
        uint64_t capsule_type = UINT64_MAX;
        size_t capsule_length = SIZE_MAX;

        if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &frame_type)) == NULL ||
            (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &frame_length)) == NULL ||
            frame_type != h3zero_frame_data ||
            bytes + frame_length != bytes_max) {
            ret = -1;
        }
        else {
            frame_max = bytes + frame_length;
            if ((bytes = picoquic_frames_varint_decode(bytes, frame_max, &capsule_type)) == NULL ||
                (bytes = picoquic_frames_varlen_decode(bytes, frame_max, &capsule_length)) == NULL ||
                capsule_type != picowt_capsule_drain_webtransport_session ||
                capsule_length != 0 ||
                bytes != frame_max) {
                ret = -1;
            }
        }
    }

    return ret;
}

static int picowt_drain_receive_capsule_test(void)
{
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    h3zero_callback_ctx_t* h3_ctx = NULL;
    uint64_t simulated_time = 0;
    int ret = h3zero_set_test_context(&quic, &cnx, &h3_ctx, &simulated_time);
    picowt_capsule_t capsule;
    uint8_t buffer[64];
    uint8_t payload[16];
    uint8_t* bytes = NULL;

    memset(&capsule, 0, sizeof(capsule));

    if (ret == 0) {
        bytes = picowt_test_format_capsule(buffer, buffer + sizeof(buffer),
            picowt_capsule_drain_webtransport_session, NULL, 0);
        if (bytes == NULL ||
            picowt_receive_capsule(cnx, buffer, bytes, &capsule) != 0 ||
            !capsule.h3_capsule.is_stored ||
            capsule.h3_capsule.capsule_type != picowt_capsule_drain_webtransport_session ||
            capsule.h3_capsule.capsule_length != 0 ||
            capsule.error_code != 0 ||
            capsule.error_msg != NULL ||
            capsule.error_msg_len != 0) {
            ret = -1;
        }
    }

    if (ret == 0) {
        picowt_release_capsule(&capsule);
        payload[0] = 0;
        bytes = picowt_test_format_capsule(buffer, buffer + sizeof(buffer),
            picowt_capsule_drain_webtransport_session, payload, 1);
        if (bytes == NULL ||
            picowt_receive_capsule(cnx, buffer, bytes, &capsule) == 0) {
            ret = -1;
        }
    }

    if (ret == 0) {
        static const uint8_t close_msg[] = { 'b', 'y', 'e' };

        picowt_release_capsule(&capsule);
        bytes = picoquic_frames_uint32_encode(payload, payload + sizeof(payload), 0x01020304);
        if (bytes != NULL) {
            memcpy(bytes, close_msg, sizeof(close_msg));
            bytes += sizeof(close_msg);
            bytes = picowt_test_format_capsule(buffer, buffer + sizeof(buffer),
                picowt_capsule_close_webtransport_session, payload, bytes - payload);
        }
        if (bytes == NULL ||
            picowt_receive_capsule(cnx, buffer, bytes, &capsule) != 0 ||
            !capsule.h3_capsule.is_stored ||
            capsule.h3_capsule.capsule_type != picowt_capsule_close_webtransport_session ||
            capsule.error_code != 0x01020304 ||
            capsule.error_msg_len != sizeof(close_msg) ||
            capsule.error_msg == NULL ||
            memcmp(capsule.error_msg, close_msg, sizeof(close_msg)) != 0) {
            ret = -1;
        }
    }

    if (ret == 0) {
        /* Close capsule needs at least 4 bytes (the error code); a shorter one
         * must be rejected rather than read past its declared length. */
        static const uint8_t short_payload[] = { 1, 2 };

        picowt_release_capsule(&capsule);
        bytes = picowt_test_format_capsule(buffer, buffer + sizeof(buffer),
            picowt_capsule_close_webtransport_session, short_payload, sizeof(short_payload));
        if (bytes == NULL ||
            picowt_receive_capsule(cnx, buffer, bytes, &capsule) == 0) {
            ret = -1;
        }
    }

    picowt_release_capsule(&capsule);
    picoquic_set_callback(cnx, NULL, NULL);
    h3zero_callback_delete_context(cnx, h3_ctx);
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* Regression test for a buffer-overflow bug: h3zero_accumulate_capsule keeps
 * capsule_buffer/capsule_buffer_size across capsules (to avoid a realloc when
 * the next capsule fits in the existing buffer), but was not resetting
 * value_read when starting the next one. If a shorter capsule immediately
 * followed a longer one on the same h3zero_capsule_t -- exactly how
 * picowt_receive_capsule's own loop processes multiple capsules from one
 * buffer, with no picowt_release_capsule call in between -- "capsule_length -
 * value_read" underflowed (both are size_t) into a huge memcpy. Feed two
 * close-session capsules, second shorter than the first, through a single
 * picowt_receive_capsule call to reproduce that exact sequence. */
static int picowt_receive_capsule_reuse_test(void)
{
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    h3zero_callback_ctx_t* h3_ctx = NULL;
    uint64_t simulated_time = 0;
    int ret = h3zero_set_test_context(&quic, &cnx, &h3_ctx, &simulated_time);
    picowt_capsule_t capsule;
    uint8_t buffer[128];
    uint8_t* next = buffer;
    uint8_t payload1[44];
    uint8_t payload2[4];

    memset(&capsule, 0, sizeof(capsule));

    if (ret == 0) {
        uint8_t* p = picoquic_frames_uint32_encode(payload1, payload1 + sizeof(payload1), 0x01020304);
        if (p != NULL) {
            memset(p, 'A', payload1 + sizeof(payload1) - p);
        }
        next = picowt_test_format_capsule(next, buffer + sizeof(buffer),
            picowt_capsule_close_webtransport_session, payload1, sizeof(payload1));

        if (next != NULL) {
            (void)picoquic_frames_uint32_encode(payload2, payload2 + sizeof(payload2), 0x0a0b0c0d);
            next = picowt_test_format_capsule(next, buffer + sizeof(buffer),
                picowt_capsule_close_webtransport_session, payload2, sizeof(payload2));
        }

        if (next == NULL ||
            picowt_receive_capsule(cnx, buffer, next, &capsule) != 0 ||
            !capsule.h3_capsule.is_stored ||
            capsule.h3_capsule.capsule_type != picowt_capsule_close_webtransport_session ||
            capsule.error_code != 0x0a0b0c0d ||
            capsule.error_msg_len != 0) {
            ret = -1;
        }
    }

    picowt_release_capsule(&capsule);
    picoquic_set_callback(cnx, NULL, NULL);
    h3zero_callback_delete_context(cnx, h3_ctx);
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

int picowt_drain_test_one(int expect_error)
{
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    h3zero_callback_ctx_t* h3_ctx = NULL;
    uint64_t simulated_time = 0;
    int ret = h3zero_set_test_context(&quic, &cnx, &h3_ctx, &simulated_time);

    if (ret == 0) {
        h3zero_stream_ctx_t* control_stream_ctx = picowt_set_control_stream(cnx, h3_ctx);

        if (control_stream_ctx == NULL) {
            ret = -1;
        }
        else if (expect_error) {
            control_stream_ctx->ps.stream_state.is_fin_sent = 1;
            if (picowt_send_drain_session_message(cnx, control_stream_ctx) == 0) {
                ret = -1;
            }
        }
        else {
            ret = picowt_send_drain_session_message(cnx, control_stream_ctx);
            if (ret == 0) {
                ret = picowt_drain_send_check(cnx, control_stream_ctx);
            }
        }
    }


    picoquic_set_callback(cnx, NULL, NULL);
    h3zero_callback_delete_context(cnx, h3_ctx);
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

int picowt_drain_test(void)
{
    int ret = picowt_drain_test_one(0);

    if (ret == 0) {
        ret = picowt_drain_test_one(1);
    }
    if (ret == 0) {
        ret = picowt_drain_receive_capsule_test();
    }
    if (ret == 0) {
        ret = picowt_receive_capsule_reuse_test();
    }

    return ret;
}

/* picowt_reset_stream must refuse to reset a stream that is both remote and
 * unidirectional: from this (client) cnx's perspective, such a stream is
 * one it never had permission to write to or reset -- see the
 * "!is_local && !is_bidir" branch. */
int picowt_reset_stream_remote_unidir_test(void)
{
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    int ret = picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time);

    if (ret == 0) {
        h3zero_stream_ctx_t stream_ctx;
        memset(&stream_ctx, 0, sizeof(stream_ctx));
        /* bit0 = 1 (server/remote-initiated, from this client cnx's point of
         * view), bit1 = 1 (unidirectional). */
        stream_ctx.stream_id = 3;

        if (picowt_reset_stream(cnx, &stream_ctx, 0) == 0) {
            DBG_PRINTF("%s", "Reset of a remote unidirectional stream unexpectedly succeeded");
            ret = -1;
        }
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* Distinct from the existing picowt_select_wt_protocol_test above (oversized
 * candidate token, double-select): these two cases target the trailing
 * whitespace skip between a candidate and its separator, and a malformed
 * list with no comma or end after a candidate. */
typedef struct st_picowt_select_wt_protocol_whitespace_test_case_t {
    char const* available;
    char const* supported;
    int expected_ret;
} picowt_select_wt_protocol_whitespace_test_case_t;

static const picowt_select_wt_protocol_whitespace_test_case_t picowt_select_wt_protocol_whitespace_test_cases[] = {
    /* trailing space before the comma after a (non-matching) first
     * candidate, then a match on the second -- exercises the whitespace
     * skip between a candidate and its separator. */
    { "foo , bar", "bar", 0 },
    /* a candidate ends at a space (not a comma), and what follows the
     * trailing-whitespace skip is neither ',' nor the end of the string --
     * an embedded character like '!' does NOT trigger this: it is just
     * absorbed into the candidate token, since only {',', 0, ' ', '\t'}
     * end one. Only a *space*-separated (not comma-separated) list hits
     * the "a = NULL" malformed-list path. */
    { "foo bar", "bar", -1 }
};

static const size_t nb_picowt_select_wt_protocol_whitespace_test_cases =
    sizeof(picowt_select_wt_protocol_whitespace_test_cases) / sizeof(picowt_select_wt_protocol_whitespace_test_cases[0]);

int picowt_select_wt_protocol_whitespace_test(void)
{
    int ret = 0;

    for (size_t i = 0; ret == 0 && i < nb_picowt_select_wt_protocol_whitespace_test_cases; i++) {
        picowt_select_wt_protocol_whitespace_test_case_t const* c = &picowt_select_wt_protocol_whitespace_test_cases[i];
        h3zero_stream_ctx_t stream_ctx;
        int select_ret;

        memset(&stream_ctx, 0, sizeof(stream_ctx));
        stream_ctx.ps.stream_state.header.wt_available_protocols = (uint8_t const*)c->available;

        select_ret = picowt_select_wt_protocol(&stream_ctx, c->supported);
        if (select_ret != c->expected_ret) {
            DBG_PRINTF("Select wt protocol case %zu (\"%s\" vs \"%s\"): expected %d, got %d",
                i, c->available, c->supported, c->expected_ret, select_ret);
            ret = -1;
        }
        free((void*)stream_ctx.ps.stream_state.wt_protocol);
    }

    return ret;
}

/* picowt_webtransport_requirements_met is internal to webtransport.c (not
 * declared in pico_webtransport.h) but given external linkage, like the
 * other internal helpers below, so it can be driven directly. It is a long
 * short-circuit AND chain; picowt_deferred_connect_reject_test only ever
 * exercises one failure (h3_datagram unset). This drives each condition's
 * own false branch in turn, keeping every earlier condition true so the
 * chain actually reaches it, plus the all-true success case. */
int picowt_webtransport_requirements_met(picoquic_cnx_t* cnx, h3zero_callback_ctx_t* ctx);

int picowt_webtransport_requirements_met_test(void)
{
    int ret;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    h3zero_callback_ctx_t ctx;

    ret = picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time);
    if (ret != 0) {
        return ret;
    }

    /* Fully populated: the baseline every case below deviates from in
     * exactly one place. */
    memset(&ctx, 0, sizeof(ctx));
    ctx.settings.settings_received = 1;
    ctx.settings.h3_datagram = 1;
    ctx.settings.webtransport_enabled = 1;
    ctx.settings.webtransport_max_sessions = 1;
    ctx.settings.enable_connect_protocol = 1;
    cnx->remote_parameters.max_datagram_frame_size = 1500;
    cnx->remote_parameters.is_reset_stream_at_enabled = 1;

    if (!picowt_webtransport_requirements_met(cnx, &ctx)) {
        DBG_PRINTF("%s", "Fully populated requirements unexpectedly not met");
        ret = -1;
    }

    if (ret == 0 && picowt_webtransport_requirements_met(cnx, NULL)) {
        DBG_PRINTF("%s", "NULL ctx unexpectedly met requirements");
        ret = -1;
    }

    if (ret == 0 && picowt_webtransport_requirements_met(NULL, &ctx)) {
        DBG_PRINTF("%s", "NULL cnx unexpectedly met requirements");
        ret = -1;
    }

    if (ret == 0) {
        ctx.settings.settings_received = 0;
        if (picowt_webtransport_requirements_met(cnx, &ctx)) {
            DBG_PRINTF("%s", "Requirements unexpectedly met without settings_received");
            ret = -1;
        }
        ctx.settings.settings_received = 1;
    }

    if (ret == 0) {
        ctx.settings.h3_datagram = 0;
        if (picowt_webtransport_requirements_met(cnx, &ctx)) {
            DBG_PRINTF("%s", "Requirements unexpectedly met without h3_datagram");
            ret = -1;
        }
        ctx.settings.h3_datagram = 1;
    }

    if (ret == 0) {
        /* Neither of the two ways to signal webtransport support is set. */
        ctx.settings.webtransport_enabled = 0;
        ctx.settings.webtransport_max_sessions = 0;
        if (picowt_webtransport_requirements_met(cnx, &ctx)) {
            DBG_PRINTF("%s", "Requirements unexpectedly met without any webtransport setting");
            ret = -1;
        }
        ctx.settings.webtransport_enabled = 1;
        ctx.settings.webtransport_max_sessions = 1;
    }

    if (ret == 0) {
        /* webtransport_enabled is set, so enable_connect_protocol is now required too. */
        ctx.settings.enable_connect_protocol = 0;
        if (picowt_webtransport_requirements_met(cnx, &ctx)) {
            DBG_PRINTF("%s", "Requirements unexpectedly met without enable_connect_protocol");
            ret = -1;
        }
        ctx.settings.enable_connect_protocol = 1;
    }

    if (ret == 0) {
        cnx->remote_parameters.max_datagram_frame_size = 0;
        if (picowt_webtransport_requirements_met(cnx, &ctx)) {
            DBG_PRINTF("%s", "Requirements unexpectedly met with a zero max_datagram_frame_size");
            ret = -1;
        }
        cnx->remote_parameters.max_datagram_frame_size = 1500;
    }

    if (ret == 0) {
        cnx->remote_parameters.is_reset_stream_at_enabled = 0;
        if (picowt_webtransport_requirements_met(cnx, &ctx)) {
            DBG_PRINTF("%s", "Requirements unexpectedly met without is_reset_stream_at_enabled");
            ret = -1;
        }
        cnx->remote_parameters.is_reset_stream_at_enabled = 1;
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* picowt_format_connect_frame is internal to webtransport.c (not declared
 * in pico_webtransport.h) but, like the quicperf.c/democlient.c/demoserver.c
 * parsers, given external linkage so its buffer-management edge cases can
 * be driven directly -- without needing to satisfy
 * picowt_webtransport_requirements_met's negotiated-transport-parameters
 * preconditions just to reach them through picowt_connect. */
int picowt_format_connect_frame(h3zero_stream_ctx_t* stream_ctx,
    const char* authority, const char* path, const char* connect_protocol,
    char const* wt_available_protocols, uint8_t* extra, size_t extra_length,
    size_t* connect_length);

/* Exercises picowt_format_connect_frame's buffer-management branches: a
 * minimal connect (short enough that the header length fits in a single
 * length byte -- every existing test's connect happens to be long enough
 * to need the two-byte form instead), an authority long enough to overflow
 * the 1024-byte frame buffer inside h3zero_create_connect_header_frame,
 * and an "extra" (capsule) payload that does not fit after the header. */
int picowt_format_connect_frame_test(void)
{
    int ret = 0;
    h3zero_stream_ctx_t stream_ctx;
    size_t connect_length = 0;

    memset(&stream_ctx, 0, sizeof(stream_ctx));
    if (picowt_format_connect_frame(&stream_ctx, "a", "/", H3ZERO_WEBTRANSPORT_H3_PROTOCOL,
        NULL, NULL, 0, &connect_length) != 0) {
        DBG_PRINTF("%s", "Minimal connect frame unexpectedly failed to format");
        ret = -1;
    }

    if (ret == 0) {
        char huge_authority[2000];
        memset(huge_authority, 'a', sizeof(huge_authority) - 1);
        huge_authority[sizeof(huge_authority) - 1] = 0;

        memset(&stream_ctx, 0, sizeof(stream_ctx));
        if (picowt_format_connect_frame(&stream_ctx, huge_authority, "/", H3ZERO_WEBTRANSPORT_H3_PROTOCOL,
            NULL, NULL, 0, &connect_length) == 0) {
            DBG_PRINTF("%s", "Oversized authority unexpectedly fit in the frame buffer");
            ret = -1;
        }
    }

    if (ret == 0) {
        uint8_t extra[1024];
        memset(extra, 'x', sizeof(extra));
        memset(&stream_ctx, 0, sizeof(stream_ctx));
        if (picowt_format_connect_frame(&stream_ctx, "a", "/", H3ZERO_WEBTRANSPORT_H3_PROTOCOL,
            NULL, extra, sizeof(extra), &connect_length) == 0) {
            DBG_PRINTF("%s", "Oversized extra data unexpectedly fit in the frame buffer");
            ret = -1;
        }
    }

    return ret;
}

/* picowt_send_close_session_message must refuse to send on a control
 * stream that has already sent its FIN, the same way
 * picowt_send_drain_session_message does (see picowt_drain_test_one(1))
 * -- exercised directly here instead of only through wt_baton_close_session,
 * which happens to always check this itself before calling in. */
int picowt_send_close_session_already_closed_test(void)
{
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    h3zero_callback_ctx_t* h3_ctx = NULL;
    uint64_t simulated_time = 0;
    int ret = h3zero_set_test_context(&quic, &cnx, &h3_ctx, &simulated_time);

    if (ret == 0) {
        h3zero_stream_ctx_t* control_stream_ctx = picowt_set_control_stream(cnx, h3_ctx);

        if (control_stream_ctx == NULL) {
            ret = -1;
        }
        else {
            control_stream_ctx->ps.stream_state.is_fin_sent = 1;
            if (picowt_send_close_session_message(cnx, control_stream_ctx, 0, "bye") == 0) {
                DBG_PRINTF("%s", "Close session message unexpectedly sent after FIN");
                ret = -1;
            }
        }
    }

    picoquic_set_callback(cnx, NULL, NULL);
    h3zero_callback_delete_context(cnx, h3_ctx);
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* The FIN of a CONNECT stream ends the session, however the client sends it:
 * the server application gets all the data, then exactly one FIN, and the
 * connection can accept another session. */
typedef enum {
    connect_fin_bare = 0,
    connect_fin_with_connect,
    connect_fin_with_capsule,
    connect_fin_after_capsule,
    connect_fin_split_capsule,
    connect_fin_then_empty_frame,
    connect_fin_nb_cases
} connect_fin_case_t;

typedef struct st_connect_fin_ctx_t {
    int no_deregister;
    int nb_connect;
    int nb_fin;
    int nb_after_fin;
    size_t nb_bytes;
} connect_fin_ctx_t;

static int connect_fin_callback(picoquic_cnx_t* cnx,
    uint8_t* UNUSED(bytes), size_t length,
    picohttp_call_back_event_t event,
    struct st_h3zero_stream_ctx_t* stream_ctx,
    void* path_app_ctx)
{
    connect_fin_ctx_t* fin_ctx = (connect_fin_ctx_t*)path_app_ctx;
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(bytes);
#endif

    if (event == picohttp_callback_connect) {
        fin_ctx->nb_connect++;
    }
    else if (event == picohttp_callback_post_data || event == picohttp_callback_post_fin) {
        fin_ctx->nb_bytes += length;
        if (fin_ctx->nb_fin >= fin_ctx->nb_connect) {
            fin_ctx->nb_after_fin++;
        }
        if (event == picohttp_callback_post_fin) {
            fin_ctx->nb_fin++;
            if (fin_ctx->no_deregister) {
                /* Keep the stream registered, only release the session count */
                picowt_uncount_session((h3zero_callback_ctx_t*)picoquic_get_callback_context(cnx), stream_ctx);
            }
            else {
                picowt_deregister(cnx, (h3zero_callback_ctx_t*)picoquic_get_callback_context(cnx), stream_ctx);
            }
        }
    }
    return 0;
}

static int connect_fin_client_callback(picoquic_cnx_t* UNUSED(cnx),
    uint64_t UNUSED(stream_id), uint8_t* UNUSED(bytes), size_t UNUSED(length),
    picoquic_call_back_event_t UNUSED(fin_or_event), void* UNUSED(callback_ctx), void* UNUSED(stream_ctx))
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(cnx);
    UNREFERENCED_PARAMETER(stream_id);
    UNREFERENCED_PARAMETER(bytes);
    UNREFERENCED_PARAMETER(length);
    UNREFERENCED_PARAMETER(fin_or_event);
    UNREFERENCED_PARAMETER(callback_ctx);
    UNREFERENCED_PARAMETER(stream_ctx);
#endif
    return 0;
}

/* Open a session on a new stream, and close it as specified */
static int connect_fin_one_session(picoquic_test_tls_api_ctx_t* test_ctx, uint64_t* simulated_time,
    connect_fin_case_t fin_case, uint64_t stream_id)
{
    const uint64_t delay = 200000;
    /* Capsule CLOSE_WEBTRANSPORT_SESSION, error code 0, in one or two data frames, or followed by an empty one */
    const uint8_t capsule[] = { h3zero_frame_data, 7, 0x68, 0x43, 4, 0, 0, 0, 0 };
    const uint8_t split_capsule[] = { h3zero_frame_data, 3, 0x68, 0x43, 4, h3zero_frame_data, 4, 0, 0, 0, 0 };
    const uint8_t capsule_then_empty[] = { h3zero_frame_data, 7, 0x68, 0x43, 4, 0, 0, 0, 0, h3zero_frame_data, 0 };
    uint8_t buffer[512];
    uint8_t* bytes = buffer + 3;
    uint8_t* bytes_max = buffer + sizeof(buffer);
    picoquic_cnx_t* cnx = test_ctx->cnx_client;
    int ret = 0;

    bytes = h3zero_create_connect_header_frame(bytes, bytes_max, PICOQUIC_TEST_SNI,
        (const uint8_t*)"/fin", 4, "webtransport", NULL, NULL, NULL);
    if (bytes == NULL) {
        ret = -1;
    }
    else {
        size_t frame_length = bytes - buffer - 3;
        buffer[0] = h3zero_frame_header;
        buffer[1] = (uint8_t)((frame_length >> 8) | 0x40);
        buffer[2] = (uint8_t)(frame_length & 0xFF);
        ret = picoquic_add_to_stream(cnx, stream_id, buffer, bytes - buffer, fin_case == connect_fin_with_connect);
    }
    if (ret == 0) {
        ret = tls_api_wait_for_timeout(test_ctx, simulated_time, delay);
    }
    if (ret == 0) {
        switch (fin_case) {
        case connect_fin_bare:
            ret = picoquic_add_to_stream(cnx, stream_id, NULL, 0, 1);
            break;
        case connect_fin_with_capsule:
            ret = picoquic_add_to_stream(cnx, stream_id, capsule, sizeof(capsule), 1);
            break;
        case connect_fin_after_capsule:
            if ((ret = picoquic_add_to_stream(cnx, stream_id, capsule, sizeof(capsule), 0)) == 0 &&
                (ret = tls_api_wait_for_timeout(test_ctx, simulated_time, delay)) == 0) {
                ret = picoquic_add_to_stream(cnx, stream_id, NULL, 0, 1);
            }
            break;
        case connect_fin_split_capsule:
            ret = picoquic_add_to_stream(cnx, stream_id, split_capsule, sizeof(split_capsule), 1);
            break;
        case connect_fin_then_empty_frame:
            ret = picoquic_add_to_stream(cnx, stream_id, capsule_then_empty, sizeof(capsule_then_empty), 1);
            break;
        default:
            break;
        }
    }
    if (ret == 0) {
        ret = tls_api_wait_for_timeout(test_ctx, simulated_time, delay);
    }
    return ret;
}

static int connect_fin_one(connect_fin_case_t fin_case, int no_deregister)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_connection_id_t initial_cid = { {0xc0, 0x44, 0xec, 0xf1, 0, 0, 0, 0}, 8 };
    connect_fin_ctx_t fin_ctx = { 0 };
    picohttp_server_path_item_t path_item = { 0 };
    picohttp_server_parameters_t server_param = { 0 };
    const int nb_sessions = 2;
    size_t expected_bytes = (fin_case == connect_fin_bare || fin_case == connect_fin_with_connect) ? 0 : 7 * (size_t)nb_sessions;
    int ret = 0;

    initial_cid.id[4] = (uint8_t)fin_case;
    initial_cid.id[5] = (uint8_t)no_deregister;
    fin_ctx.no_deregister = no_deregister;
    path_item.path = "/fin";
    path_item.path_length = 4;
    path_item.path_callback = connect_fin_callback;
    path_item.path_app_ctx = &fin_ctx;
    path_item.connect_protocol = "webtransport";
    path_item.connect_protocol_length = 12;
    server_param.path_table = &path_item;
    server_param.path_table_nb = 1;

    ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOHTTP_ALPN_H3_LATEST, &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid);
    if (ret == 0 && (test_ctx == NULL || test_ctx->cnx_client == NULL || test_ctx->qserver == NULL)) {
        ret = -1;
    }
    if (ret == 0) {
        picoquic_set_alpn_select_fn_v2(test_ctx->qserver, picoquic_demo_server_callback_select_alpn);
        picoquic_set_default_callback(test_ctx->qserver, h3zero_callback, &server_param);
        picoquic_set_callback(test_ctx->cnx_client, connect_fin_client_callback, NULL);
        ret = picoquic_start_client_cnx(test_ctx->cnx_client);
    }
    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }
    for (int i = 0; ret == 0 && i < nb_sessions; i++) {
        ret = connect_fin_one_session(test_ctx, &simulated_time, fin_case, 4 * (uint64_t)i);
    }
    if (ret == 0 && (fin_ctx.nb_connect != nb_sessions || fin_ctx.nb_fin != nb_sessions ||
        fin_ctx.nb_after_fin != 0 || fin_ctx.nb_bytes != expected_bytes)) {
        DBG_PRINTF("Case %d, no deregister %d, %d sessions, %d FIN, %d events after FIN, %zu bytes", (int)fin_case,
            no_deregister, fin_ctx.nb_connect, fin_ctx.nb_fin, fin_ctx.nb_after_fin, fin_ctx.nb_bytes);
        ret = -1;
    }
    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

int picowt_connect_fin_test(void)
{
    int ret = 0;

    /* Test with and without deregistration on FIN, to check that the FIN is not repeated */
    for (int no_deregister = 0; no_deregister < 2; no_deregister++) {
        for (int i = 0; i < (int)connect_fin_nb_cases; i++) {
            if (connect_fin_one((connect_fin_case_t)i, no_deregister) != 0) {
                DBG_PRINTF("Connect FIN test case %d, no deregister %d fails", i, no_deregister);
                ret = -1;
            }
        }
    }
    return ret;
}
