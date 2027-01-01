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
#include "picoquic_bbr.h"
#include "picoquic_newreno.h"
#include "picoquic_cubic.h"
#include "picoquic_fastcc.h"
#include "picoquic_bbr1.h"
#include "picoquic_c4.h"
#include "picoquic_prague.h"
#include "picoquic_qlog.h"
#include "picoquic_unified_log.h"

/* Add the additional links for multipath scenario */
int multipath_test_add_links(picoquic_test_tls_api_ctx_t* test_ctx, int mtu_drop)
{
    int ret = 0;
    /* Initialize the second client address */
    test_ctx->client_addr_2 = test_ctx->client_addr;
    test_ctx->client_addr_2.sin_port += 17;
    /* register the links */
    test_ctx->c_to_s_link_2 = picoquictest_sim_link_create(0.01, 10000, NULL, 20000, 0);
    test_ctx->s_to_c_link_2 = picoquictest_sim_link_create(0.01, 10000, NULL, 20000, 0);

    if (test_ctx->c_to_s_link_2 == NULL || test_ctx->s_to_c_link_2 == NULL) {
        ret = -1;
    }
    else if (mtu_drop) {
        test_ctx->c_to_s_link_2->path_mtu = (PICOQUIC_INITIAL_MTU_IPV4 + test_ctx->c_to_s_link->path_mtu) / 2;
        test_ctx->s_to_c_link_2->path_mtu = (PICOQUIC_INITIAL_MTU_IPV4 + test_ctx->s_to_c_link->path_mtu) / 2;
    }

    return ret;
}

/* Manage  the additional links for multipath scenario */
static void multipath_test_kill_links(picoquic_test_tls_api_ctx_t* test_ctx, int link_id)
{
    /* Make sure that nothing gets sent on the old links */
    if (link_id == 0) {
        test_ctx->c_to_s_link->next_send_time = UINT64_MAX;
        test_ctx->c_to_s_link->is_switched_off = 1;
        test_ctx->s_to_c_link->next_send_time = UINT64_MAX;
        test_ctx->s_to_c_link->is_switched_off = 1;
    }
    else {
        test_ctx->c_to_s_link_2->next_send_time = UINT64_MAX;
        test_ctx->c_to_s_link_2->is_switched_off = 1;
        test_ctx->s_to_c_link_2->next_send_time = UINT64_MAX;
        test_ctx->s_to_c_link_2->is_switched_off = 1;
    }
}


static void multipath_test_kill_server_links(picoquic_test_tls_api_ctx_t* test_ctx, int link_id)
{
    /* Make sure that nothing gets sent on the old links */
    if (link_id == 0) {
        test_ctx->s_to_c_link->next_send_time = UINT64_MAX;
        test_ctx->s_to_c_link->is_switched_off = 1;
    }
    else {
        test_ctx->s_to_c_link_2->next_send_time = UINT64_MAX;
        test_ctx->s_to_c_link_2->is_switched_off = 1;
    }
}

static void multipath_test_kill_client_links(picoquic_test_tls_api_ctx_t* test_ctx, int link_id)
{
    /* Make sure that nothing sent by the client gets through on that link */
    if (link_id == 0) {
        test_ctx->c_to_s_link->next_send_time = UINT64_MAX;
        test_ctx->c_to_s_link->is_switched_off = 1;
    }
    else {
        test_ctx->c_to_s_link_2->next_send_time = UINT64_MAX;
        test_ctx->c_to_s_link_2->is_switched_off = 1;
    }
}

static void multipath_test_set_unreachable(picoquic_test_tls_api_ctx_t* test_ctx, int link_id)
{
    if (link_id == 0) {
        test_ctx->c_to_s_link->is_unreachable = 1;
        test_ctx->s_to_c_link->is_unreachable = 1;
    }
    else {
        test_ctx->c_to_s_link_2->is_unreachable = 1;
        test_ctx->s_to_c_link_2->is_unreachable = 1;
    }
}

static void multipath_test_set_reachable(picoquic_test_tls_api_ctx_t* test_ctx, int link_id)
{
    if (link_id == 0) {
        test_ctx->c_to_s_link->is_unreachable = 0;
        test_ctx->s_to_c_link->is_unreachable = 0;
    }
    else {
        test_ctx->c_to_s_link_2->is_unreachable = 0;
        test_ctx->s_to_c_link_2->is_unreachable = 0;
    }
}

static void multipath_test_unkill_links(picoquic_test_tls_api_ctx_t* test_ctx, int link_id, uint64_t current_time)
{
    /* Make sure that nothing gets sent on the old links */
    if (link_id == 0) {
        test_ctx->c_to_s_link->next_send_time = current_time;
        test_ctx->c_to_s_link->is_switched_off = 0;
        test_ctx->s_to_c_link->next_send_time = current_time;
        test_ctx->s_to_c_link->is_switched_off = 1;
    }
    else {
        test_ctx->c_to_s_link_2->next_send_time = current_time;
        test_ctx->c_to_s_link_2->is_switched_off = 0;
        test_ctx->s_to_c_link_2->next_send_time = current_time;
        test_ctx->s_to_c_link_2->is_switched_off = 0;
    }
}

/* Add the additional links for multipath scenario */
static void multipath_test_sat_links(picoquic_test_tls_api_ctx_t* test_ctx, int link_id)
{
    if (link_id == 0) {
        /* Use low throughput for terrestrial link. */
        test_ctx->c_to_s_link->picosec_per_byte = 8000000ull; /* Simulate 1 Mbps */
        test_ctx->s_to_c_link->picosec_per_byte = 8000000ull; /* Simulate 1 Mbps */
    }
    else {
        /* Use higher latency for satellite link */
        const uint64_t sat_latency = 300000;

        test_ctx->c_to_s_link_2->microsec_latency = sat_latency;
        test_ctx->s_to_c_link_2->microsec_latency = sat_latency;
        test_ctx->c_to_s_link_2->queue_delay_max = 2*sat_latency;
        test_ctx->s_to_c_link_2->queue_delay_max = 2*sat_latency;
    }
}

/* Use higher data rate for multipath perf scenario */
static void multipath_test_perf_links(picoquic_test_tls_api_ctx_t* test_ctx, int link_id)
{
    const uint64_t wifi_latency = 15000;
    const uint64_t lte_latency = 30000;
    const uint64_t wifi_picosec = 8000000ull / 50;
    const uint64_t lte_picosec = 8000000ull / 40;

    if (link_id == 0) {
        test_ctx->c_to_s_link->microsec_latency = wifi_latency;
        test_ctx->s_to_c_link->microsec_latency = wifi_latency;
        test_ctx->c_to_s_link->queue_delay_max = 2 * wifi_latency;
        test_ctx->s_to_c_link->queue_delay_max = 2 * wifi_latency;
        test_ctx->c_to_s_link->picosec_per_byte = wifi_picosec;
        test_ctx->s_to_c_link->picosec_per_byte = wifi_picosec;
    }
    else {
        test_ctx->c_to_s_link_2->microsec_latency = lte_latency;
        test_ctx->s_to_c_link_2->microsec_latency = lte_latency;
        test_ctx->c_to_s_link_2->queue_delay_max = 2 * lte_latency;
        test_ctx->s_to_c_link_2->queue_delay_max = 2 * lte_latency;
        test_ctx->c_to_s_link_2->picosec_per_byte = lte_picosec;
        test_ctx->s_to_c_link_2->picosec_per_byte = lte_picosec;
    }
}

/* wait until the migration completes */
int wait_client_migration_done(picoquic_test_tls_api_ctx_t* test_ctx,
    uint64_t* simulated_time)
{
    int ret = 0;
    uint64_t time_out = *simulated_time + 4000000;
    int nb_trials = 0;
    int nb_inactive = 0;
    int was_active = 0;
    struct sockaddr_storage old_srce;
    struct sockaddr_storage old_dest;

    /* Check the selected path */
    picoquic_store_addr(&old_srce, (struct sockaddr*)&test_ctx->cnx_client->path[0]->first_tuple->local_addr);
    picoquic_store_addr(&old_dest, (struct sockaddr*) & test_ctx->cnx_client->path[0]->first_tuple->peer_addr);


    while (*simulated_time < time_out &&
        test_ctx->cnx_client->cnx_state == picoquic_state_ready &&
        nb_trials < 1024 &&
        nb_inactive < 64 &&
        ret == 0 && (
            (picoquic_compare_addr((struct sockaddr *) & old_srce, (struct sockaddr*) & test_ctx->cnx_client->path[0]->first_tuple->local_addr) == 0 &&
                picoquic_compare_addr((struct sockaddr*) & old_dest, (struct sockaddr*) & test_ctx->cnx_client->path[0]->first_tuple->peer_addr) == 0)
            ||
            (picoquic_compare_addr((struct sockaddr *) & old_srce, (struct sockaddr*) & test_ctx->cnx_server->path[0]->first_tuple->peer_addr) == 0 &&
                picoquic_compare_addr((struct sockaddr*) & old_dest, (struct sockaddr*) & test_ctx->cnx_server->path[0]->first_tuple->local_addr) == 0))){
        was_active = 0;
        nb_trials++;

        ret = tls_api_one_sim_round(test_ctx, simulated_time, time_out, &was_active);

        if (was_active) {
            nb_inactive = 0;
        }
        else {
            nb_inactive++;
        }
    }

    if (ret != 0 || (test_ctx->cnx_client->cnx_state != picoquic_state_ready ||
        (picoquic_compare_addr((struct sockaddr*) & old_srce, (struct sockaddr*) & test_ctx->cnx_client->path[0]->first_tuple->local_addr) == 0 &&
            picoquic_compare_addr((struct sockaddr*) & old_dest, (struct sockaddr*) & test_ctx->cnx_client->path[0]->first_tuple->peer_addr) == 0))
        ||
        (picoquic_compare_addr((struct sockaddr *) & old_srce, (struct sockaddr*) & test_ctx->cnx_server->path[0]->first_tuple->peer_addr) == 0 &&
            picoquic_compare_addr((struct sockaddr*) & old_dest, (struct sockaddr*) & test_ctx->cnx_server->path[0]->first_tuple->local_addr) == 0)){
        DBG_PRINTF("Could not complete migration, client state = %d\n",
            test_ctx->cnx_client->cnx_state);
        ret = -1;
    }

    return ret;
}


/* Controlled migration test.
 * Create a basic connection.
 * Run until the handshake is done.
 * Start a migration.
 * Verify that the transfer completes */

#define MIGRATION_TRACE_BIN "migration_trace.bin"


static test_api_stream_desc_t test_scenario_multipath[] = {
    { 4, 0, 257, 1000000 },
    { 8, 4, 257, 1000000 }
};

/* Same total data as test_scenario_multipath, but stream 8 does not depend on
 * stream 4 completing first: both are ready in parallel from the start. Used
 * to verify that pinning stream 4's affinity to a backup path does not let
 * stream 8 (unpinned) piggyback onto that path too.
 */
static test_api_stream_desc_t test_scenario_multipath_af_backup[] = {
    { 4, 0, 257, 1000000 },
    { 8, 0, 257, 1000000 }
};

/* A single stream, so that stream data on the other path can only be lost data of stream 4. */
static test_api_stream_desc_t test_scenario_multipath_af_single[] = {
    { 4, 0, 257, 1000000 }
};

/* Stream 4 is pinned to the backup path and ends late. Stream 8 has no affinity and ends early. */
static test_api_stream_desc_t test_scenario_multipath_af_promote[] = {
    { 4, 0, 257, 6000000 },
    { 8, 0, 257, 820000 }
};

static test_api_stream_desc_t test_scenario_multipath_long[] = {
    { 4, 0, 257, 1000000 },
    { 8, 0, 257, 1000000 },
    { 12, 0, 257, 1000000 },
    { 16, 0, 257, 1000000 },
    { 20, 0, 257, 1000000 },
    { 24, 0, 257, 1000000 },
    { 28, 0, 257, 1000000 },
    { 32, 0, 257, 1000000 },
    { 36, 0, 257, 1000000 },
    { 40, 0, 257, 1000000 }
};

int migration_test_one(int mtu_drop, int is_new_ip)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t max_completion_microsec = 2100000;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_connection_id_t initial_cid = { {0x1a, 0x10, 0xc0, 4, 5, 6, 7, 8}, 8 };
    int ret;

    if (mtu_drop) {
        initial_cid.id[2] = 0xcd;
    }
    if (is_new_ip) {
        initial_cid.id[2] = 0xe1;
    }
    
    ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 0, 0, &initial_cid);

    if (mtu_drop) {
        /* The MTU drop test is specifically orientated towards verifying retransmissions,
         * which requires simulating losses */
        loss_mask |= (((uint64_t)1) << 31);
    }

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }
    else {
        picoquic_set_qlog(test_ctx->qserver, ".");
        test_ctx->qserver->use_long_log = 1;
    }

    /* establish the connection*/
    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }

    /* Prepare to send data */
    if (ret == 0) {
        ret = test_api_init_send_recv_scenario(test_ctx, test_scenario_multipath, sizeof(test_scenario_multipath));

        if (ret != 0)
        {
            DBG_PRINTF("Init send receive scenario returns %d\n", ret);
        }
    }

    /* wait until the client (and thus the server) is ready */
    if (ret == 0) {
        ret = wait_client_connection_ready(test_ctx, &simulated_time);
    }

    /* Add the second links and initiate the migration */
    if (ret == 0) {
        ret = multipath_test_add_links(test_ctx, mtu_drop);
    }

    if (ret == 0 && is_new_ip) {
        /* Change the IP address, not just the port, so that CC and RTT are reset */
        ((uint8_t*)&test_ctx->client_addr_2.sin_addr)[3] ^= 0x10;
    }

    if (ret == 0) {
        ret = picoquic_probe_new_path(test_ctx->cnx_client, (struct sockaddr*) & test_ctx->server_addr,
            (struct sockaddr*) & test_ctx->client_addr_2, simulated_time);
    }

    /* Check that the migration succeeds */
    if (ret == 0) {
        ret = wait_client_migration_done(test_ctx, &simulated_time);
    }

    /* A new IP address resets CC on both sides, a port change does not */
    if (ret == 0) {
        int client_reset = test_ctx->cnx_client->path[0]->cc_reset_pn != 0;
        int server_reset = test_ctx->cnx_server != NULL && test_ctx->cnx_server->path[0]->cc_reset_pn != 0;
        if (client_reset != is_new_ip || server_reset != is_new_ip) {
            DBG_PRINTF("Expected CC reset %d, client %d, server %d", is_new_ip, client_reset, server_reset);
            ret = -1;
        }
    }

    /* Kill the old links, so nothing more can be sent there */
    if (ret == 0) {
        multipath_test_kill_links(test_ctx, 0);
    }

    /* Perform a data sending loop */
    if (ret == 0) {
        ret = tls_api_data_sending_loop(test_ctx, &loss_mask, &simulated_time, 0);

        if (ret != 0)
        {
            DBG_PRINTF("Data sending loop returns %d\n", ret);
        }
    }

    /* Check that the transmission succeeded */
    if (ret == 0) {
        ret = tls_api_one_scenario_body_verify(test_ctx, &simulated_time, max_completion_microsec);
    }

    /* Check that the default client address on the server was migrated,
     * as well as the default source address on the client */
    if (ret == 0 && test_ctx->cnx_server == NULL) {
        /* No server connection! */
        ret = -1;
    }

    if (ret == 0) {
        struct sockaddr* c_addr_at_server = NULL;
        struct sockaddr* c_addr_at_client = NULL;
        picoquic_get_peer_addr(test_ctx->cnx_server, &c_addr_at_server);
        picoquic_get_local_addr(test_ctx->cnx_client, &c_addr_at_client);

        if (picoquic_compare_addr((struct sockaddr*) & test_ctx->client_addr_2, c_addr_at_server) != 0 ||
            picoquic_compare_addr((struct sockaddr*) & test_ctx->client_addr_2, c_addr_at_client) != 0) {
            /* Migration was not completed */
            ret = -1;
        }
    }

    /* Delete the context */
    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }

    return ret;
}

int migration_controlled_test(void)
{
    return migration_test_one(0, 0);
}

int migration_mtu_drop_test(void)
{
    return migration_test_one(1, 0);
}

int migration_mtu_drop_new_ip_test(void)
{
    return migration_test_one(1, 1);
}

int migration_new_ip_test(void)
{
    return migration_test_one(0, 1);
}

/* A client spoofs a victim address with a non probing packet, after which the tuple is promoted.
 * Silent client: the server sends at most 3x the bytes received from the victim, then the tuple fails.
 * Active client: the server returns to the client address and the transfer completes.
 * Client back after both challenges failed: the old address is verified again and the transfer completes. */
static test_api_stream_desc_t test_scenario_amplification[] = {
    { 4, 0, 257, 1000000 }
};

static int migration_amplification_test_one(int is_client_silent, int is_client_back)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t end_time;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_connection_id_t initial_cid = { {0x1a, 0xa3, 0x5f, 4, 5, 6, 7, 8}, 8 };
    struct sockaddr_in victim_addr;
    struct sockaddr_storage addr_to;
    struct sockaddr_storage addr_from;
    uint8_t buffer[PICOQUIC_MAX_PACKET_SIZE];
    size_t length = 0;
    uint64_t bytes_from_victim = 0;
    uint64_t bytes_to_victim = 0;
    picoquic_tuple_t* victim_tuple = NULL;
    picoquic_tuple_t* client_tuple = NULL;
    int is_victim_failed = 0;
    int nb_rounds = 0;
    int ret;

    initial_cid.id[3] += (uint8_t)(is_client_silent + is_client_back);
    ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 0, 0, &initial_cid);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }
    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }
    if (ret == 0) {
        ret = test_api_init_send_recv_scenario(test_ctx, test_scenario_amplification, sizeof(test_scenario_amplification));
    }
    /* Let the download start, so the server has data to send. */
    while (ret == 0 && nb_rounds < 100000 && test_ctx->cnx_server != NULL &&
        test_ctx->cnx_server->path[0]->bytes_sent < 100000) {
        int was_active = 0;
        ret = tls_api_one_sim_round(test_ctx, &simulated_time, 0, &was_active);
        nb_rounds++;
    }
    if (ret == 0 && test_ctx->cnx_server == NULL) {
        ret = -1;
    }
    /* Build a non probing packet at the client, and deliver it from the victim address. */
    if (ret == 0) {
        int if_index = 0;
        uint8_t ping = picoquic_frame_type_ping;

        victim_addr = test_ctx->client_addr;
        victim_addr.sin_addr.s_addr ^= 0x01010000;
        victim_addr.sin_port += 23;
        ret = picoquic_queue_misc_frame(test_ctx->cnx_client, &ping, 1, 0, picoquic_packet_context_application);
        if (ret == 0) {
            ret = picoquic_prepare_packet_ex(test_ctx->cnx_client, simulated_time, buffer, sizeof(buffer), &length,
                &addr_to, &addr_from, &if_index, NULL);
        }
        if (ret == 0 && length == 0) {
            ret = -1;
        }
        if (ret == 0) {
            bytes_from_victim = length;
            ret = picoquic_incoming_packet(test_ctx->qserver, buffer, length, (struct sockaddr*)&victim_addr,
                (struct sockaddr*)&test_ctx->server_addr, 0, 0, simulated_time);
        }
        if (ret == 0) {
            victim_tuple = test_ctx->cnx_server->path[0]->first_tuple;
            client_tuple = victim_tuple->next_tuple;
            if (picoquic_compare_addr((struct sockaddr*)&victim_tuple->peer_addr, (struct sockaddr*)&victim_addr) != 0) {
                DBG_PRINTF("%s", "Spoofed tuple was not promoted");
                ret = -1;
            }
        }
    }
    if (ret == 0 && !is_client_silent) {
        /* The client keeps running from its own address. */
        ret = tls_api_data_sending_loop(test_ctx, &loss_mask, &simulated_time, 0);
        if (ret == 0) {
            ret = tls_api_one_scenario_verify(test_ctx);
        }
        if (ret == 0 && (picoquic_compare_addr((struct sockaddr*)&test_ctx->cnx_server->path[0]->first_tuple->peer_addr,
            (struct sockaddr*)&test_ctx->client_addr) != 0 || !test_ctx->cnx_server->path[0]->first_tuple->challenge_verified)) {
            DBG_PRINTF("%s", "Server did not return to the client address");
            ret = -1;
        }
    }
    /* The client stays silent: run the server alone, nothing is delivered. */
    end_time = simulated_time + 10000000;
    nb_rounds = 0;
    while (ret == 0 && is_client_silent && simulated_time < end_time && nb_rounds < 100000 && test_ctx->cnx_server != NULL &&
        !(is_client_back && client_tuple->challenge_failed)) {
        int if_index = 0;
        picoquic_cnx_t* last_cnx = NULL;
        uint64_t next_time = picoquic_get_next_wake_time(test_ctx->qserver, simulated_time);

        if (next_time > simulated_time) {
            simulated_time = next_time;
        }
        ret = picoquic_prepare_next_packet_ex(test_ctx->qserver, simulated_time, buffer, sizeof(buffer), &length,
            &addr_to, &addr_from, &if_index, NULL, &last_cnx, NULL);
        if (ret == 0 && length > 0 &&
            picoquic_compare_addr((struct sockaddr*)&addr_to, (struct sockaddr*)&victim_addr) == 0) {
            bytes_to_victim += length;
        }
        if (picoquic_get_first_cnx(test_ctx->qserver) == NULL) {
            /* The server connection was deleted after its timeout */
            test_ctx->cnx_server = NULL;
        }
        else if (victim_tuple->challenge_failed || victim_tuple->is_server_rearmed) {
            /* The server re-arm only follows a failure */
            is_victim_failed = 1;
        }
        nb_rounds++;
    }
    if (ret == 0 && is_client_silent) {
        if (bytes_to_victim == 0 || bytes_to_victim > 3 * bytes_from_victim) {
            DBG_PRINTF("Sent %" PRIu64 " bytes to victim, received %" PRIu64, bytes_to_victim, bytes_from_victim);
            ret = -1;
        }
        else if (!is_victim_failed) {
            DBG_PRINTF("%s", "Spoofed tuple did not fail");
            ret = -1;
        }
    }
    if (ret == 0 && is_client_back) {
        /* The client sends a non probing packet from its old address, after its challenge failed. */
        int if_index = 0;
        uint8_t ping = picoquic_frame_type_ping;

        ret = picoquic_queue_misc_frame(test_ctx->cnx_client, &ping, 1, 0, picoquic_packet_context_application);
        if (ret == 0) {
            ret = picoquic_prepare_packet_ex(test_ctx->cnx_client, simulated_time, buffer, sizeof(buffer), &length,
                &addr_to, &addr_from, &if_index, NULL);
        }
        if (ret == 0 && length == 0) {
            ret = -1;
        }
        if (ret == 0) {
            ret = picoquic_incoming_packet(test_ctx->qserver, buffer, length, (struct sockaddr*)&test_ctx->client_addr,
                (struct sockaddr*)&test_ctx->server_addr, 0, 0, simulated_time);
        }
        if (ret == 0 && (test_ctx->cnx_server->path[0]->first_tuple != client_tuple ||
            !client_tuple->challenge_verified || client_tuple->challenge_failed)) {
            DBG_PRINTF("%s", "Old address not restored as verified");
            ret = -1;
        }
        if (ret == 0) {
            ret = tls_api_data_sending_loop(test_ctx, &loss_mask, &simulated_time, 0);
        }
        if (ret == 0) {
            ret = tls_api_one_scenario_verify(test_ctx);
        }
    }
    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

int migration_amplification_test(void)
{
    return migration_amplification_test_one(1, 0);
}

int migration_spoof_recover_test(void)
{
    return migration_amplification_test_one(0, 0);
}

int migration_spoof_return_test(void)
{
    return migration_amplification_test_one(1, 1);
}

/* NAT rebinding during a download, then an outage that loses the first PATH_RESPONSE.
 * Data sent under the amplification limit must leave room for the challenge repeats. */
static int migration_rebinding_outage_test_one(uint64_t rebind_after, uint64_t outage_delay, uint64_t outage_duration, uint8_t cid_id, int is_multipath)
{
    picoquic_tp_t server_parameters;
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_connection_id_t initial_cid = { {0x1a, 0x0b, 0, 4, 5, 6, 7, 8}, 8 };
    int nb_rounds = 0;
    int ret;

    initial_cid.id[2] = cid_id;
    ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, is_multipath, 0, &initial_cid);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }
    if (ret == 0 && is_multipath) {
        multipath_init_params(&server_parameters, 0);
        picoquic_set_default_tp(test_ctx->qserver, &server_parameters);
        test_ctx->cnx_client->local_parameters.initial_max_path_id = 3;
        ret = picoquic_start_client_cnx(test_ctx->cnx_client);
    }
    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }
    if (ret == 0 && is_multipath && !test_ctx->cnx_server->is_multipath_enabled) {
        DBG_PRINTF("%s", "Multipath not negotiated");
        ret = -1;
    }
    if (ret == 0) {
        ret = test_api_init_send_recv_scenario(test_ctx, test_scenario_amplification, sizeof(test_scenario_amplification));
    }
    while (ret == 0 && nb_rounds < 100000 && test_ctx->cnx_server != NULL &&
        test_ctx->cnx_server->path[0]->bytes_sent < rebind_after) {
        int was_active = 0;
        ret = tls_api_one_sim_round(test_ctx, &simulated_time, 0, &was_active);
        nb_rounds++;
    }
    if (ret == 0) {
        /* Rebind the client port, wait until the server promotes the new tuple */
        test_ctx->client_addr_natted = test_ctx->client_addr;
        test_ctx->client_addr_natted.sin_port += 17;
        test_ctx->client_use_nat = 1;
        nb_rounds = 0;
        while (ret == 0 && nb_rounds < 100000 && test_ctx->cnx_server != NULL &&
            picoquic_compare_addr((struct sockaddr*)&test_ctx->cnx_server->path[0]->first_tuple->peer_addr,
                (struct sockaddr*)&test_ctx->client_addr_natted) != 0) {
            int was_active = 0;
            ret = tls_api_one_sim_round(test_ctx, &simulated_time, 0, &was_active);
            nb_rounds++;
        }
    }
    if (ret == 0) {
        test_ctx->blackhole_start = simulated_time + outage_delay;
        test_ctx->blackhole_end = test_ctx->blackhole_start + outage_duration;
        ret = tls_api_data_sending_loop(test_ctx, &loss_mask, &simulated_time, 0);
    }
    if (ret == 0) {
        ret = tls_api_one_scenario_verify(test_ctx);
    }
    if (ret == 0 && !test_ctx->cnx_server->path[0]->first_tuple->challenge_verified) {
        DBG_PRINTF("%s", "New tuple not verified");
        ret = -1;
    }
    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

int migration_rebinding_outage_test(void)
{
    const uint64_t delays[] = { 2000, 20000, 60000 };
    /* 1.5 s outlasts all challenge repeats: the failed tuple must be challenged again when the client resumes */
    const uint64_t durations[] = { 30000, 300000, 1500000 };
    const size_t nb_durations = sizeof(durations) / sizeof(durations[0]);
    int ret = 0;

    for (size_t i = 0; ret == 0 && i < sizeof(delays) / sizeof(delays[0]); i++) {
        for (size_t j = 0; ret == 0 && j < nb_durations; j++) {
            ret = migration_rebinding_outage_test_one(100000, delays[i], durations[j], (uint8_t)(i * nb_durations + j), 0);
            if (ret != 0) {
                DBG_PRINTF("Outage of %" PRIu64 " us after %" PRIu64 " us fails", durations[j], delays[i]);
            }
        }
    }
    /* Late in the download the client only receives: the server must challenge the failed tuple again */
    if (ret == 0) {
        ret = migration_rebinding_outage_test_one(500000, 20000, 5000000, 0x20, 0);
        if (ret != 0) {
            DBG_PRINTF("%s", "Outage of 5 s after rebinding at 500 KB fails");
        }
    }
    /* The server re-arm round also fails during 3 s: only the client packets after the outage restart the challenges */
    if (ret == 0) {
        ret = migration_rebinding_outage_test_one(100000, 20000, 3000000, 0x21, 0);
        if (ret != 0) {
            DBG_PRINTF("%s", "Outage of 3 s after rebinding at 100 KB fails");
        }
    }
    /* With multipath and a single path, the failed path must be re-armed rather than abandoned */
    for (size_t i = 0; ret == 0 && i < sizeof(delays) / sizeof(delays[0]); i++) {
        ret = migration_rebinding_outage_test_one(100000, delays[i], 1500000, (uint8_t)(0x30 + i), 1);
        if (ret != 0) {
            DBG_PRINTF("Multipath outage of 1.5 s after %" PRIu64 " us fails", delays[i]);
        }
    }
    return ret;
}

/* NAT rebinding followed by a return to the old client address, during or after the CC startup state.
 * Spoofed rebinding: the return restores RTT, MTU and the pre-reset congestion window.
 * Verified rebinding: the return is a normal reset.
 * Two spoofed rebindings: the second restarts the path counters, the return restores the state before the first. */
static test_api_stream_desc_t test_scenario_spurious_reset[] = {
    { 4, 0, 257, 4000000 }
};

static int spurious_reset_test_one(picoquic_congestion_algorithm_t* cc_algo, int is_genuine, int is_startup, int nb_spoofs)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_connection_id_t initial_cid = { {0x5b, 0x0e, 0, 4, 5, 6, 7, 8}, 8 };
    struct sockaddr_in other_addr;
    uint64_t cwin_before = 0;
    uint64_t rtt_min_before = 0;
    size_t mtu_before = 0;
    int nb_rounds = 0;
    int ret;

    initial_cid.id[2] = (uint8_t)(cc_algo->congestion_algorithm_number * 8 + nb_spoofs * 4 + is_genuine * 2 + is_startup);
    ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 0, 0, &initial_cid);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }
    if (ret == 0) {
        picoquic_set_default_congestion_algorithm(test_ctx->qserver, cc_algo);
        picoquic_set_congestion_algorithm(test_ctx->cnx_client, cc_algo);
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }
    if (ret == 0) {
        ret = test_api_init_send_recv_scenario(test_ctx, test_scenario_spurious_reset, sizeof(test_scenario_spurious_reset));
    }
    /* Let the download progress, until the CC leaves its startup state (numbered 0 in all tested algorithms),
     * or for a short time if testing the startup state. */
    while (ret == 0 && nb_rounds < 100000 && test_ctx->cnx_server != NULL) {
        int was_active = 0;
        uint64_t cc_state = 0;
        uint64_t cc_param = 0;

        cc_algo->alg_observe(test_ctx->cnx_server->path[0], &cc_state, &cc_param);
        if (is_startup && test_ctx->cnx_server->path[0]->bytes_sent >= 100000) {
            if (cc_state != 0) {
                DBG_PRINTF("%s", "CC already left its startup state");
                ret = -1;
            }
            break;
        }
        if (!is_startup && test_ctx->cnx_server->path[0]->bytes_sent >= 400000 && cc_state != 0) {
            break;
        }
        ret = tls_api_one_sim_round(test_ctx, &simulated_time, 0, &was_active);
        nb_rounds++;
    }
    if (ret == 0 && (test_ctx->cnx_server == NULL || nb_rounds >= 100000)) {
        DBG_PRINTF("%s", "CC did not leave its startup state");
        ret = -1;
    }
    if (ret == 0) {
        cwin_before = test_ctx->cnx_server->path[0]->cwin;
        rtt_min_before = test_ctx->cnx_server->path[0]->rtt_min;
        mtu_before = test_ctx->cnx_server->path[0]->send_mtu;
        other_addr = test_ctx->client_addr;
        other_addr.sin_addr.s_addr ^= 0x01010000;
        other_addr.sin_port += 23;
    }
    if (ret == 0 && !is_genuine) {
        /* Deliver non probing client packets from spoofed addresses. */
        uint64_t cc_reset_pn = 0;

        for (int i = 0; ret == 0 && i < nb_spoofs; i++) {
            uint8_t buffer[PICOQUIC_MAX_PACKET_SIZE];
            size_t length = 0;
            struct sockaddr_storage addr_to;
            struct sockaddr_storage addr_from;
            int if_index = 0;
            uint8_t ping = picoquic_frame_type_ping;

            if (i > 0) {
                /* A different IP address, since a port change does not reset CC */
                other_addr.sin_addr.s_addr ^= 0x04040000;
            }
            ret = picoquic_queue_misc_frame(test_ctx->cnx_client, &ping, 1, 0, picoquic_packet_context_application);
            if (ret == 0) {
                ret = picoquic_prepare_packet_ex(test_ctx->cnx_client, simulated_time, buffer, sizeof(buffer), &length,
                    &addr_to, &addr_from, &if_index, NULL);
            }
            if (ret == 0 && length == 0) {
                ret = -1;
            }
            if (ret == 0) {
                ret = picoquic_incoming_packet(test_ctx->qserver, buffer, length, (struct sockaddr*)&other_addr,
                    (struct sockaddr*)&test_ctx->server_addr, 0, 0, simulated_time);
            }
            /* Only the server sends before the next spoofed packet, nothing is delivered */
            for (int j = 0; ret == 0 && j < 4; j++) {
                picoquic_cnx_t* last_cnx = NULL;
                ret = picoquic_prepare_next_packet_ex(test_ctx->qserver, simulated_time, buffer, sizeof(buffer), &length,
                    &addr_to, &addr_from, &if_index, NULL, &last_cnx, NULL);
            }
            if (ret == 0 && picoquic_compare_addr((struct sockaddr*)&test_ctx->cnx_server->path[0]->first_tuple->peer_addr,
                (struct sockaddr*)&other_addr) != 0) {
                DBG_PRINTF("Spoofed rebinding %d not promoted", i);
                ret = -1;
            }
            if (ret == 0 && i > 0 && test_ctx->cnx_server->path[0]->cc_reset_pn <= cc_reset_pn) {
                DBG_PRINTF("%s", "Path counters not restarted after second rebinding");
                ret = -1;
            }
            if (ret == 0) {
                cc_reset_pn = test_ctx->cnx_server->path[0]->cc_reset_pn;
            }
        }
    }
    else if (ret == 0) {
        /* Genuine rebinding: wait until the server verified the new address. */
        test_ctx->client_addr_natted = other_addr;
        test_ctx->client_use_nat = 1;
        nb_rounds = 0;
        while (ret == 0 && nb_rounds < 100000 && test_ctx->cnx_server != NULL &&
            (picoquic_compare_addr((struct sockaddr*)&test_ctx->cnx_server->path[0]->first_tuple->peer_addr,
                (struct sockaddr*)&other_addr) != 0 || !test_ctx->cnx_server->path[0]->first_tuple->challenge_verified)) {
            int was_active = 0;
            ret = tls_api_one_sim_round(test_ctx, &simulated_time, 0, &was_active);
            nb_rounds++;
        }
        test_ctx->client_use_nat = 0;
    }
    if (ret == 0 && (test_ctx->cnx_server == NULL ||
        picoquic_compare_addr((struct sockaddr*)&test_ctx->cnx_server->path[0]->first_tuple->peer_addr,
            (struct sockaddr*)&other_addr) != 0)) {
        DBG_PRINTF("%s", "Rebinding did not happen");
        ret = -1;
    }
    /* The client sends from its old address again, until the server returns to it. */
    nb_rounds = 0;
    while (ret == 0 && nb_rounds < 100000 && test_ctx->cnx_server != NULL &&
        picoquic_compare_addr((struct sockaddr*)&test_ctx->cnx_server->path[0]->first_tuple->peer_addr,
            (struct sockaddr*)&test_ctx->client_addr) != 0) {
        int was_active = 0;
        ret = tls_api_one_sim_round(test_ctx, &simulated_time, 0, &was_active);
        nb_rounds++;
    }
    if (ret == 0) {
        picoquic_path_t* path_x = test_ctx->cnx_server->path[0];

        if (picoquic_compare_addr((struct sockaddr*)&path_x->first_tuple->peer_addr,
            (struct sockaddr*)&test_ctx->client_addr) != 0) {
            DBG_PRINTF("%s", "Server did not return to the client address");
            ret = -1;
        }
        else if (cwin_before <= 2 * PICOQUIC_CWIN_INITIAL) {
            DBG_PRINTF("Cwin %" PRIu64 " too small for the test", cwin_before);
            ret = -1;
        }
        else if (!is_genuine && (path_x->rtt_min != rtt_min_before || path_x->send_mtu != mtu_before ||
            2 * path_x->cwin < cwin_before)) {
            DBG_PRINTF("Not restored: cwin %" PRIu64 " vs %" PRIu64 ", rtt_min %" PRIu64 " vs %" PRIu64 ", mtu %zu vs %zu",
                path_x->cwin, cwin_before, path_x->rtt_min, rtt_min_before, path_x->send_mtu, mtu_before);
            ret = -1;
        }
        else if (is_genuine && path_x->cwin > 2 * PICOQUIC_CWIN_INITIAL) {
            DBG_PRINTF("Not reset: cwin %" PRIu64 " vs %" PRIu64, path_x->cwin, cwin_before);
            ret = -1;
        }
        else if (path_x->pacing.packet_time_nanosec <= 1) {
            /* picoquic_pacing_init leaves 1 ns per packet, i.e., no pacing */
            DBG_PRINTF("%s", "Not paced after the return");
            ret = -1;
        }
        else if ((path_x->cwin / path_x->send_mtu) * path_x->pacing.packet_time_nanosec > 4000 * path_x->smoothed_rtt) {
            DBG_PRINTF("Paced too slowly after the return, %" PRIu64 " ns per packet", path_x->pacing.packet_time_nanosec);
            ret = -1;
        }
    }
    /* The transfer completes */
    if (ret == 0) {
        ret = tls_api_data_sending_loop(test_ctx, &loss_mask, &simulated_time, 0);
    }
    if (ret == 0) {
        ret = tls_api_one_scenario_verify(test_ctx);
    }
    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

int spurious_reset_newreno_test(void)
{
    return spurious_reset_test_one(picoquic_newreno_algorithm, 0, 0, 1);
}

int spurious_startup_newreno_test(void)
{
    return spurious_reset_test_one(picoquic_newreno_algorithm, 0, 1, 1);
}

int spurious_reset_cubic_test(void)
{
    return spurious_reset_test_one(picoquic_cubic_algorithm, 0, 0, 1);
}

int spurious_startup_cubic_test(void)
{
    return spurious_reset_test_one(picoquic_cubic_algorithm, 0, 1, 1);
}

int spurious_reset_dcubic_test(void)
{
    return spurious_reset_test_one(picoquic_dcubic_algorithm, 0, 0, 1);
}

int spurious_startup_dcubic_test(void)
{
    return spurious_reset_test_one(picoquic_dcubic_algorithm, 0, 1, 1);
}

int spurious_reset_fastcc_test(void)
{
    return spurious_reset_test_one(picoquic_fastcc_algorithm, 0, 0, 1);
}

int spurious_startup_fastcc_test(void)
{
    return spurious_reset_test_one(picoquic_fastcc_algorithm, 0, 1, 1);
}

int spurious_reset_bbr1_test(void)
{
    return spurious_reset_test_one(picoquic_bbr1_algorithm, 0, 0, 1);
}

int spurious_startup_bbr1_test(void)
{
    return spurious_reset_test_one(picoquic_bbr1_algorithm, 0, 1, 1);
}

int spurious_reset_bbr_test(void)
{
    return spurious_reset_test_one(picoquic_bbr_algorithm, 0, 0, 1);
}

int spurious_startup_bbr_test(void)
{
    return spurious_reset_test_one(picoquic_bbr_algorithm, 0, 1, 1);
}

int spurious_reset_c4_test(void)
{
    return spurious_reset_test_one(c4_algorithm, 0, 0, 1);
}

int spurious_startup_c4_test(void)
{
    return spurious_reset_test_one(c4_algorithm, 0, 1, 1);
}

int spurious_reset_prague_test(void)
{
    return spurious_reset_test_one(picoquic_prague_algorithm, 0, 0, 1);
}

int spurious_startup_prague_test(void)
{
    return spurious_reset_test_one(picoquic_prague_algorithm, 0, 1, 1);
}

int spurious_reset_chained_test(void)
{
    return spurious_reset_test_one(picoquic_newreno_algorithm, 0, 0, 2);
}

int spurious_reset_genuine_test(void)
{
    return spurious_reset_test_one(picoquic_newreno_algorithm, 1, 0, 0);
}

int spurious_reset_genuine_bbr1_test(void)
{
    return spurious_reset_test_one(picoquic_bbr1_algorithm, 1, 0, 0);
}

int spurious_reset_genuine_bbr_test(void)
{
    return spurious_reset_test_one(picoquic_bbr_algorithm, 1, 0, 0);
}

int spurious_reset_genuine_c4_test(void)
{
    return spurious_reset_test_one(c4_algorithm, 1, 0, 0);
}

int spurious_reset_genuine_prague_test(void)
{
    return spurious_reset_test_one(picoquic_prague_algorithm, 1, 0, 0);
}

/* Deliver to the server a new non probing client packet, as if sent from addr_from. */
static int spurious_inject_client_packet(picoquic_test_tls_api_ctx_t* test_ctx, struct sockaddr_in* addr_from, uint64_t simulated_time)
{
    uint8_t buffer[PICOQUIC_MAX_PACKET_SIZE];
    size_t length = 0;
    struct sockaddr_storage addr_to;
    struct sockaddr_storage addr_local;
    int if_index = 0;
    uint8_t ping = picoquic_frame_type_ping;
    int ret = picoquic_queue_misc_frame(test_ctx->cnx_client, &ping, 1, 0, picoquic_packet_context_application);

    if (ret == 0) {
        ret = picoquic_prepare_packet_ex(test_ctx->cnx_client, simulated_time, buffer, sizeof(buffer), &length,
            &addr_to, &addr_local, &if_index, NULL);
    }
    if (ret == 0 && length == 0) {
        ret = -1;
    }
    if (ret == 0) {
        ret = picoquic_incoming_packet(test_ctx->qserver, buffer, length, (struct sockaddr*)addr_from,
            (struct sockaddr*)&test_ctx->server_addr, 0, 0, simulated_time);
    }
    return ret;
}

static int spurious_is_default_tuple(picoquic_test_tls_api_ctx_t* test_ctx, struct sockaddr_in* addr)
{
    return test_ctx->cnx_server != NULL &&
        picoquic_compare_addr((struct sockaddr*)&test_ctx->cnx_server->path[0]->first_tuple->peer_addr, (struct sockaddr*)addr) == 0;
}

/* Start a download and run it until the server CC leaves its startup state.
 * The links keep a pointer to loss_mask, so it must outlive the test context. */
static int spurious_start_download(picoquic_test_tls_api_ctx_t** p_test_ctx, picoquic_congestion_algorithm_t* cc_algo,
    uint64_t* simulated_time, uint64_t* loss_mask, uint8_t cid_id)
{
    picoquic_connection_id_t initial_cid = { {0x5b, 0x0f, 0, 4, 5, 6, 7, 8}, 8 };
    int nb_rounds = 0;
    int ret;

    initial_cid.id[2] = cid_id;
    ret = tls_api_init_ctx_ex(p_test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, simulated_time, NULL, NULL, 0, 0, 0, &initial_cid);
    if (ret == 0 && *p_test_ctx == NULL) {
        ret = -1;
    }
    if (ret == 0) {
        picoquic_set_default_congestion_algorithm((*p_test_ctx)->qserver, cc_algo);
        picoquic_set_congestion_algorithm((*p_test_ctx)->cnx_client, cc_algo);
        ret = tls_api_connection_loop(*p_test_ctx, loss_mask, 0, simulated_time);
    }
    if (ret == 0) {
        ret = test_api_init_send_recv_scenario(*p_test_ctx, test_scenario_spurious_reset, sizeof(test_scenario_spurious_reset));
    }
    while (ret == 0 && nb_rounds < 100000 && (*p_test_ctx)->cnx_server != NULL) {
        int was_active = 0;
        uint64_t cc_state = 0;
        uint64_t cc_param = 0;

        cc_algo->alg_observe((*p_test_ctx)->cnx_server->path[0], &cc_state, &cc_param);
        if ((*p_test_ctx)->cnx_server->path[0]->bytes_sent >= 400000 && cc_state != 0) {
            break;
        }
        ret = tls_api_one_sim_round(*p_test_ctx, simulated_time, 0, &was_active);
        nb_rounds++;
    }
    if (ret == 0 && ((*p_test_ctx)->cnx_server == NULL || nb_rounds >= 100000)) {
        DBG_PRINTF("%s", "CC did not leave its startup state");
        ret = -1;
    }
    return ret;
}

static int spurious_finish_download(picoquic_test_tls_api_ctx_t* test_ctx, uint64_t* simulated_time, uint64_t* loss_mask, int ret)
{
    if (ret == 0) {
        ret = tls_api_data_sending_loop(test_ctx, loss_mask, simulated_time, 0);
    }
    if (ret == 0) {
        ret = tls_api_one_scenario_verify(test_ctx);
    }
    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

/* Spoof and return twice, faster than the RTT: only the first return restores the CC,
 * because no packet sent after that restore was acknowledged before the second spoof. */
int spurious_reset_repeat_test(void)
{
    uint64_t simulated_time = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    struct sockaddr_in victim_addr;
    uint64_t cwin_before = 0;
    uint64_t loss_mask = 0;
    int ret = spurious_start_download(&test_ctx, picoquic_newreno_algorithm, &simulated_time, &loss_mask, 1);

    if (ret == 0) {
        cwin_before = test_ctx->cnx_server->path[0]->cwin;
        victim_addr = test_ctx->client_addr;
        victim_addr.sin_addr.s_addr ^= 0x01010000;
        for (int i = 0; ret == 0 && i < 2; i++) {
            victim_addr.sin_port += 23;
            victim_addr.sin_addr.s_addr ^= (i == 0) ? 0 : 0x04040000;
            ret = spurious_inject_client_packet(test_ctx, &victim_addr, simulated_time);
            if (ret == 0 && !spurious_is_default_tuple(test_ctx, &victim_addr)) {
                DBG_PRINTF("Spoof %d not promoted", i);
                ret = -1;
            }
            if (ret == 0 && i > 0 && test_ctx->cnx_server->path[0]->pre_reset.is_valid) {
                DBG_PRINTF("%s", "Snapshot taken without feedback since the restore");
                ret = -1;
            }
            if (ret == 0) {
                ret = spurious_inject_client_packet(test_ctx, &test_ctx->client_addr, simulated_time);
            }
            if (ret == 0 && !spurious_is_default_tuple(test_ctx, &test_ctx->client_addr)) {
                DBG_PRINTF("Return %d not promoted", i);
                ret = -1;
            }
            if (ret == 0 && i == 0 && 2 * test_ctx->cnx_server->path[0]->cwin < cwin_before) {
                DBG_PRINTF("First return not restored, cwin %" PRIu64 " vs %" PRIu64, test_ctx->cnx_server->path[0]->cwin, cwin_before);
                ret = -1;
            }
            if (ret == 0 && i > 0 && test_ctx->cnx_server->path[0]->cwin > 2 * PICOQUIC_CWIN_INITIAL) {
                DBG_PRINTF("Second return restored, cwin %" PRIu64, test_ctx->cnx_server->path[0]->cwin);
                ret = -1;
            }
        }
    }
    return spurious_finish_download(test_ctx, &simulated_time, &loss_mask, ret);
}

/* After a verified rebinding, the old client address is still a validated tuple. A spoof followed by
 * a packet from that old address must reset the CC: the snapshot belongs to the rebound address. */
int spurious_reset_other_address_test(void)
{
    uint64_t simulated_time = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    struct sockaddr_in victim_addr;
    int nb_rounds = 0;
    uint64_t loss_mask = 0;
    int ret = spurious_start_download(&test_ctx, picoquic_newreno_algorithm, &simulated_time, &loss_mask, 2);

    if (ret == 0) {
        /* Verified rebinding to a new IP address */
        test_ctx->client_addr_natted = test_ctx->client_addr;
        test_ctx->client_addr_natted.sin_addr.s_addr ^= 0x02020000;
        test_ctx->client_use_nat = 1;
        while (ret == 0 && nb_rounds < 100000 && test_ctx->cnx_server != NULL &&
            (!spurious_is_default_tuple(test_ctx, &test_ctx->client_addr_natted) ||
                !test_ctx->cnx_server->path[0]->first_tuple->challenge_verified ||
                test_ctx->cnx_server->pkt_ctx[picoquic_packet_context_application].highest_acknowledged <
                test_ctx->cnx_server->path[0]->cc_reset_pn)) {
            int was_active = 0;
            ret = tls_api_one_sim_round(test_ctx, &simulated_time, 0, &was_active);
            nb_rounds++;
        }
    }
    if (ret == 0) {
        /* The old client address must still be a validated tuple of the path */
        picoquic_tuple_t* tuple = test_ctx->cnx_server->path[0]->first_tuple;
        while (tuple != NULL && picoquic_compare_addr((struct sockaddr*)&tuple->peer_addr, (struct sockaddr*)&test_ctx->client_addr) != 0) {
            tuple = tuple->next_tuple;
        }
        if (tuple == NULL || !tuple->is_address_validated) {
            DBG_PRINTF("%s", "Old client address is not a validated tuple");
            ret = -1;
        }
    }
    if (ret == 0) {
        victim_addr = test_ctx->client_addr;
        victim_addr.sin_addr.s_addr ^= 0x01010000;
        ret = spurious_inject_client_packet(test_ctx, &victim_addr, simulated_time);
        if (ret == 0 && (!spurious_is_default_tuple(test_ctx, &victim_addr) || !test_ctx->cnx_server->path[0]->pre_reset.is_valid ||
            test_ctx->cnx_server->path[0]->pre_reset.rtt_min == 0)) {
            DBG_PRINTF("%s", "Spoof not promoted with a valid snapshot");
            ret = -1;
        }
    }
    if (ret == 0) {
        ret = spurious_inject_client_packet(test_ctx, &test_ctx->client_addr, simulated_time);
        if (ret == 0 && !spurious_is_default_tuple(test_ctx, &test_ctx->client_addr)) {
            DBG_PRINTF("%s", "Old client address not promoted");
            ret = -1;
        }
        /* A reset leaves no RTT sample, a restore would bring back the snapshot of the rebound address */
        if (ret == 0 && test_ctx->cnx_server->path[0]->rtt_min != 0) {
            DBG_PRINTF("Restored on another address, rtt_min %" PRIu64, test_ctx->cnx_server->path[0]->rtt_min);
            ret = -1;
        }
    }
    return spurious_finish_download(test_ctx, &simulated_time, &loss_mask, ret);
}

/* IP_A:p1 -> IP_A:p2 -> IP_B:p2 before validation: the port-only change keeps the CC, so the new IP
 * must reset it. The return to IP_A:p1 then finds the spurious reset, as the snapshot covers all ports of IP_A. */
int spurious_reset_port_then_address_test(void)
{
    uint64_t simulated_time = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    struct sockaddr_in port_addr;
    struct sockaddr_in victim_addr;
    uint64_t cwin_before = 0;
    uint64_t loss_mask = 0;
    int ret = spurious_start_download(&test_ctx, picoquic_newreno_algorithm, &simulated_time, &loss_mask, 4);

    if (ret == 0) {
        cwin_before = test_ctx->cnx_server->path[0]->cwin;
        port_addr = test_ctx->client_addr;
        port_addr.sin_port += 17;
        ret = spurious_inject_client_packet(test_ctx, &port_addr, simulated_time);
        if (ret == 0 && (!spurious_is_default_tuple(test_ctx, &port_addr) || test_ctx->cnx_server->path[0]->cwin != cwin_before)) {
            DBG_PRINTF("%s", "Port-only change not promoted, or CC not kept");
            ret = -1;
        }
    }
    if (ret == 0) {
        victim_addr = port_addr;
        victim_addr.sin_addr.s_addr ^= 0x01010000;
        ret = spurious_inject_client_packet(test_ctx, &victim_addr, simulated_time);
        if (ret == 0 && !spurious_is_default_tuple(test_ctx, &victim_addr)) {
            DBG_PRINTF("%s", "New IP address not promoted");
            ret = -1;
        }
        if (ret == 0 && (test_ctx->cnx_server->path[0]->cwin > 2 * PICOQUIC_CWIN_INITIAL || test_ctx->cnx_server->path[0]->rtt_min != 0)) {
            DBG_PRINTF("CC not reset for the new IP address, cwin %" PRIu64, test_ctx->cnx_server->path[0]->cwin);
            ret = -1;
        }
        if (ret == 0 && !test_ctx->cnx_server->path[0]->pre_reset.is_valid) {
            DBG_PRINTF("%s", "No snapshot taken for the new IP address");
            ret = -1;
        }
    }
    if (ret == 0) {
        ret = spurious_inject_client_packet(test_ctx, &test_ctx->client_addr, simulated_time);
        if (ret == 0 && !spurious_is_default_tuple(test_ctx, &test_ctx->client_addr)) {
            DBG_PRINTF("%s", "Return not promoted");
            ret = -1;
        }
        if (ret == 0 && 2 * test_ctx->cnx_server->path[0]->cwin < cwin_before) {
            DBG_PRINTF("Return not restored, cwin %" PRIu64 " vs %" PRIu64, test_ctx->cnx_server->path[0]->cwin, cwin_before);
            ret = -1;
        }
    }
    return spurious_finish_download(test_ctx, &simulated_time, &loss_mask, ret);
}

/* Cubic restored in slow start with a finite ssthresh, after a timeout: reaching ssthresh
 * must enter congestion avoidance with a sensible W_max. */
int spurious_cubic_slow_start_test(void)
{
    uint64_t simulated_time = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    struct sockaddr_in victim_addr;
    uint64_t end_time;
    uint64_t cwin_max = 0;
    int nb_rounds = 0;
    uint64_t loss_mask = 0;
    int ret = spurious_start_download(&test_ctx, picoquic_cubic_algorithm, &simulated_time, &loss_mask, 3);

    if (ret == 0) {
        /* An outage long enough for a timeout puts cubic back in slow start, with a finite ssthresh */
        test_ctx->blackhole_start = simulated_time;
        test_ctx->blackhole_end = simulated_time + 1500000;
        while (ret == 0 && nb_rounds < 100000 && test_ctx->cnx_server != NULL) {
            int was_active = 0;
            uint64_t cc_state = 0;
            uint64_t cc_param = 0;

            picoquic_cubic_algorithm->alg_observe(test_ctx->cnx_server->path[0], &cc_state, &cc_param);
            if (simulated_time > test_ctx->blackhole_end && cc_state == 0 && test_ctx->cnx_server->path[0]->is_ssthresh_initialized) {
                break;
            }
            ret = tls_api_one_sim_round(test_ctx, &simulated_time, 0, &was_active);
            nb_rounds++;
        }
        if (ret == 0 && (test_ctx->cnx_server == NULL || nb_rounds >= 100000)) {
            DBG_PRINTF("%s", "Cubic not in slow start with a finite ssthresh");
            ret = -1;
        }
    }
    if (ret == 0) {
        victim_addr = test_ctx->client_addr;
        victim_addr.sin_addr.s_addr ^= 0x01010000;
        ret = spurious_inject_client_packet(test_ctx, &victim_addr, simulated_time);
        if (ret == 0) {
            ret = spurious_inject_client_packet(test_ctx, &test_ctx->client_addr, simulated_time);
        }
        if (ret == 0 && !spurious_is_default_tuple(test_ctx, &test_ctx->client_addr)) {
            DBG_PRINTF("%s", "Return not promoted");
            ret = -1;
        }
    }
    /* Watch the window while slow start reaches ssthresh and avoidance starts */
    end_time = simulated_time + 2000000;
    nb_rounds = 0;
    while (ret == 0 && simulated_time < end_time && nb_rounds < 100000 && test_ctx->cnx_server != NULL) {
        int was_active = 0;
        ret = tls_api_one_sim_round(test_ctx, &simulated_time, end_time, &was_active);
        if (test_ctx->cnx_server != NULL && test_ctx->cnx_server->path[0]->cwin > cwin_max) {
            cwin_max = test_ctx->cnx_server->path[0]->cwin;
        }
        nb_rounds++;
    }
    if (ret == 0 && cwin_max > 16000000) {
        DBG_PRINTF("Cubic cwin reached %" PRIu64, cwin_max);
        ret = -1;
    }
    return spurious_finish_download(test_ctx, &simulated_time, &loss_mask, ret);
}

/* Non-multipath migration: the client's PATH_RESPONSE is lost, then the client
 * retires the CID of the old tuple in a packet sent on the new tuple, before
 * the server has promoted that tuple. The server must accept the retirement. */
int migration_retire_old_cid_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t drop_mask = 1;
    uint64_t time_out = 0;
    uint64_t nb_dropped = 0;
    int was_active = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_connection_id_t initial_cid = { {0x1a, 0x10, 0xce, 4, 5, 6, 7, 8}, 8 };
    int ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 0, 0, &initial_cid);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }
    else if (ret == 0) {
        picoquic_set_qlog(test_ctx->qserver, ".");
        test_ctx->qserver->use_long_log = 1;
    }

    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }

    if (ret == 0) {
        ret = wait_client_connection_ready(test_ctx, &simulated_time);
    }

    if (ret == 0) {
        ret = multipath_test_add_links(test_ctx, 0);
    }

    if (ret == 0) {
        ret = picoquic_probe_new_path(test_ctx->cnx_client, (struct sockaddr*)&test_ctx->server_addr,
            (struct sockaddr*)&test_ctx->client_addr_2, simulated_time);
    }

    /* Run until the client promotes the new tuple */
    time_out = simulated_time + 1000000;
    while (ret == 0 && simulated_time < time_out &&
        picoquic_compare_addr((struct sockaddr*)&test_ctx->client_addr_2,
            (struct sockaddr*)&test_ctx->cnx_client->path[0]->first_tuple->local_addr) != 0) {
        ret = tls_api_one_sim_round(test_ctx, &simulated_time, time_out, &was_active);
    }
    if (ret == 0 && picoquic_compare_addr((struct sockaddr*)&test_ctx->client_addr_2,
        (struct sockaddr*)&test_ctx->cnx_client->path[0]->first_tuple->local_addr) != 0) {
        DBG_PRINTF("%s", "Client did not promote the new tuple");
        ret = -1;
    }

    /* Drop the next client packet on the new tuple, which carries the PATH_RESPONSE */
    if (ret == 0) {
        nb_dropped = test_ctx->c_to_s_link_2->packets_dropped;
        test_ctx->c_to_s_link_2->loss_mask = &drop_mask;
        time_out = simulated_time + 1000000;
        while (ret == 0 && simulated_time < time_out &&
            test_ctx->c_to_s_link_2->packets_dropped == nb_dropped) {
            ret = tls_api_one_sim_round(test_ctx, &simulated_time, time_out, &was_active);
        }
        test_ctx->c_to_s_link_2->loss_mask = NULL;
        if (ret == 0 && test_ctx->c_to_s_link_2->packets_dropped == nb_dropped) {
            DBG_PRINTF("%s", "No client packet dropped on the new tuple");
            ret = -1;
        }
        else if (ret == 0 && picoquic_compare_addr((struct sockaddr*)&test_ctx->client_addr,
            (struct sockaddr*)&test_ctx->cnx_server->path[0]->first_tuple->peer_addr) != 0) {
            DBG_PRINTF("%s", "Server promoted the new tuple too early for the test");
            ret = -1;
        }
    }

    /* Client deletes the old tuple, which queues a RETIRE_CONNECTION_ID for its CID */
    if (ret == 0) {
        picoquic_tuple_t* old_tuple = test_ctx->cnx_client->path[0]->first_tuple->next_tuple;

        if (old_tuple == NULL || picoquic_compare_addr((struct sockaddr*)&test_ctx->client_addr,
            (struct sockaddr*)&old_tuple->local_addr) != 0) {
            DBG_PRINTF("%s", "Old tuple not found on the client");
            ret = -1;
        }
        else {
            picoquic_delete_tuple(test_ctx->cnx_client->path[0], old_tuple, 0);
        }
    }

    /* The server must accept the retirement and complete the migration */
    time_out = simulated_time + 2000000;
    while (ret == 0 && simulated_time < time_out &&
        test_ctx->cnx_server != NULL && test_ctx->cnx_server->cnx_state == picoquic_state_ready &&
        picoquic_compare_addr((struct sockaddr*)&test_ctx->client_addr_2,
            (struct sockaddr*)&test_ctx->cnx_server->path[0]->first_tuple->peer_addr) != 0) {
        ret = tls_api_one_sim_round(test_ctx, &simulated_time, time_out, &was_active);
    }

    if (ret == 0 && (test_ctx->cnx_server == NULL || test_ctx->cnx_server->cnx_state != picoquic_state_ready)) {
        DBG_PRINTF("Server connection failed, error 0x%" PRIx64 ", reason: %s",
            (test_ctx->cnx_server == NULL) ? 0 : test_ctx->cnx_server->local_error,
            (test_ctx->cnx_server == NULL || test_ctx->cnx_server->local_error_reason == NULL) ? "none" :
            test_ctx->cnx_server->local_error_reason);
        ret = -1;
    }
    else if (ret == 0 && picoquic_compare_addr((struct sockaddr*)&test_ctx->client_addr_2,
        (struct sockaddr*)&test_ctx->cnx_server->path[0]->first_tuple->peer_addr) != 0) {
        DBG_PRINTF("%s", "Server did not migrate to the new tuple");
        ret = -1;
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }

    return ret;
}

/*
 * Test of actual multipath, by opposition to only migration.
 */

void multipath_init_params(picoquic_tp_t *test_parameters, int enable_time_stamp)
{
    memset(test_parameters, 0, sizeof(picoquic_tp_t));

    picoquic_init_transport_parameters(test_parameters);
    test_parameters->initial_max_path_id = 2;
    test_parameters->enable_time_stamp = 3* enable_time_stamp;
}

/* wait until the migration completes */
int wait_multipath_ready(picoquic_test_tls_api_ctx_t* test_ctx,
    uint64_t* simulated_time)
{
    int ret = 0;
    uint64_t time_out = *simulated_time + 4000000;
    int nb_trials = 0;
    int nb_inactive = 0;
    int was_active = 0;
    struct sockaddr_storage old_srce;
    struct sockaddr_storage old_dest;

    /* Check the selected path */
    picoquic_store_addr(&old_srce, (struct sockaddr*) & test_ctx->cnx_client->path[0]->first_tuple->local_addr);
    picoquic_store_addr(&old_dest, (struct sockaddr*) & test_ctx->cnx_client->path[0]->first_tuple->peer_addr);

    while (*simulated_time < time_out &&
        ret == 0 &&
        test_ctx->cnx_client->cnx_state == picoquic_state_ready &&
        nb_trials < 5000 &&
        nb_inactive < 64 &&
        (test_ctx->cnx_client->nb_paths != 2 ||
        !test_ctx->cnx_client->path[1]->first_tuple->challenge_verified ||
        (test_ctx->cnx_server == NULL || (test_ctx->cnx_server->nb_paths != 2 ||
        !test_ctx->cnx_server->path[1]->first_tuple->challenge_verified)))){
        nb_trials++;

        ret = tls_api_one_sim_round(test_ctx, simulated_time, time_out, &was_active);

        if (was_active) {
            nb_inactive = 0;
        }
        else {
            nb_inactive++;
        }
    }

    if (ret == 0 && (test_ctx->cnx_client->cnx_state != picoquic_state_ready ||
        (test_ctx->cnx_client->nb_paths != 2 ||
            !test_ctx->cnx_client->path[1]->first_tuple->challenge_verified) ||
            (test_ctx->cnx_server == NULL || (test_ctx->cnx_server->nb_paths != 2 ||
                !test_ctx->cnx_server->path[1]->first_tuple->challenge_verified)))) {
        DBG_PRINTF("Could not establish multipath, client state = %d\n",
            test_ctx->cnx_client->cnx_state);
        ret = -1;
    }

    return ret;
}

typedef enum {
    multipath_test_basic = 0,
    multipath_test_drop_first,
    multipath_test_drop_second,
    multipath_test_sat_plus,
    multipath_test_renew,
    multipath_test_rotation,
    multipath_test_nat,
    multipath_test_nat_challenge,
    multipath_test_break1,
    multipath_test_break2,
    multipath_test_break3,
    multipath_test_back0,
    multipath_test_back1,
    multipath_test_perf,
    multipath_test_callback,
    multipath_test_quality,
    multipath_test_quality_server,
    multipath_test_stream_af,
    multipath_test_abandon,
    multipath_test_datagram,
    multipath_test_dg_af,
    multipath_test_backup,
    multipath_test_stream_af_backup,
    multipath_test_standup,
    multipath_test_tunnel,
    multipath_test_fail,
    multipath_test_ab1,
    multipath_test_discovery,
    multipath_test_keep_alive,
    multipath_test_just_one,
    multipath_test_break_both,
    multipath_test_drop_first_c2s,
    multipath_test_drop_first_s2c,
    multipath_test_nat_abandon,
    multipath_test_late_cid,
    multipath_test_late_cid_abandon,
    multipath_test_late_cid_server_abandon,
    multipath_test_late_cid_timeout,
    multipath_test_late_cid_challenge_fail,
    multipath_test_bundle_cid,
    multipath_test_cid_before_challenge,
    multipath_test_cid_after_challenge,
    multipath_test_challenge_flood,
    multipath_test_abandon_unused,
    multipath_test_ack_break,
    multipath_test_ack_break_c2s,
    multipath_test_stream_af_repeat,
    multipath_test_stream_af_break,
    multipath_test_stream_af_backup_loss,
    multipath_test_stream_af_promote,
} multipath_test_enum_t;

#ifdef _WINDOWS
#define PATH_CALLBACK_TEST_REF "picoquictest\\path_callback_ref.txt"
#define PATH_QUALITY_TEST_REF "picoquictest\\path_quality_ref.txt"
#define PATH_QUALITY_SERVER_REF "picoquictest\\path_quality_server_ref.txt"
#else
#define PATH_CALLBACK_TEST_REF "picoquictest/path_callback_ref.txt"
#define PATH_QUALITY_TEST_REF "picoquictest/path_quality_ref.txt"
#define PATH_QUALITY_SERVER_REF "picoquictest/path_quality_server_ref.txt"
#endif
#define PATH_CALLBACK_CSV "path_callback.csv"
#define PATH_QUALITY_CSV "path_quality.csv"
#define PATH_QUALITY_SERVER "path_quality_server.csv"

int multipath_init_callbacks(picoquic_test_tls_api_ctx_t* test_ctx, multipath_test_enum_t test_id)
{
    int ret = 0;
    char const* filename = (test_id == multipath_test_callback) ? PATH_CALLBACK_CSV :
        ((test_id == multipath_test_quality) ? PATH_QUALITY_CSV : PATH_QUALITY_SERVER);
    /* Open a file to log bandwidth updates and document it in context */
    test_ctx->path_events = picoquic_file_open(filename, "w");
    if (test_ctx->path_events == NULL) {
        DBG_PRINTF("Could not write file <%s>", filename);
        ret = -1;
    }
    else {
        if (test_id == multipath_test_quality_server) {
            picoquic_enable_path_callbacks_default(test_ctx->qserver, 1);
            picoquic_default_quality_update(test_ctx->qserver, 50000, 5000);
        }
        else {
            picoquic_enable_path_callbacks(test_ctx->cnx_client, 1);
            if (test_id == multipath_test_quality) {
                picoquic_subscribe_to_quality_update(test_ctx->cnx_client, 50000, 5000);
                ret = picoquic_subscribe_to_quality_update_per_path(test_ctx->cnx_client, 0, 50000, 5000);
            }
            if (test_id == multipath_test_callback) {
                int is_already_allowed = 0;
                ret = picoquic_subscribe_new_path_allowed(test_ctx->cnx_client, &is_already_allowed);
            }
        }
        if (test_id == multipath_test_callback) {
            fprintf(test_ctx->path_events, "Time, Path-ID, Event,\n");
        }
        else {
            fprintf(test_ctx->path_events, "Time, Path-ID, Event, Pacing_rate, Receive Rate, CWIN, RTT\n");
        }
    }
    return ret;
}

int multipath_verify_callbacks(multipath_test_enum_t test_id)
{
    int ret = 0;
    char file_ref[512];
    char const* filename = (test_id == multipath_test_callback) ? PATH_CALLBACK_CSV : 
        ((test_id == multipath_test_quality)?PATH_QUALITY_CSV:PATH_QUALITY_SERVER);
    char const* ref_name = (test_id == multipath_test_callback) ? PATH_CALLBACK_TEST_REF : 
        ((test_id == multipath_test_quality)?PATH_QUALITY_TEST_REF:PATH_QUALITY_SERVER_REF);

    ret = picoquic_get_input_path(file_ref, sizeof(file_ref), picoquic_solution_dir, ref_name);

    if (ret != 0) {
        DBG_PRINTF("Cannot set the reference file name for test id: %s.\n", (int)test_id);
    }
    else {
        ret = picoquic_test_compare_text_files(filename, file_ref);
    }
    return ret;
}

static int multipath_test_abandon_cycle(picoquic_test_tls_api_ctx_t* test_ctx, uint64_t* simulated_time)
{
    int ret = 0;
    uint64_t deleted_id = UINT64_MAX;
    picoquic_local_cnxid_list_t* local_cnxid_list = test_ctx->cnx_client->first_local_cnxid_list;

    while (local_cnxid_list != NULL) {
        if (!local_cnxid_list->is_demoted &&
            local_cnxid_list->unique_path_id != 0 &&
            local_cnxid_list->unique_path_id < deleted_id) {
            deleted_id = local_cnxid_list->unique_path_id;
        }
        local_cnxid_list = local_cnxid_list->next_list;
    }
    if (deleted_id == UINT64_MAX) {
        ret = -1;
    }
    else {
        ret = picoquic_abandon_path(test_ctx->cnx_client, deleted_id, 0, *simulated_time);
        if (ret != 0) {
            DBG_PRINTF("Could not abandon path %" PRIu64 ", ret=%d", deleted_id, ret);
        }
        else {
            /* wait about 250ms for the abandon to be noticed at both ends. */
            ret = tls_api_wait_for_timeout(test_ctx, simulated_time, 250000);
            if (ret != 0) {
                DBG_PRINTF("Issue after abandon path %" PRIu64 ", ret = %d", deleted_id, ret);
            }
        }
    }
    /* Verify that the deleted ID is gone. */
    if (ret == 0) {
        picoquic_local_cnxid_list_t* local_cnxid_list = test_ctx->cnx_client->first_local_cnxid_list;

        while (local_cnxid_list != NULL) {
            if (local_cnxid_list->unique_path_id == deleted_id) {
                DBG_PRINTF("Deleted ID %" PRIu64 " is still present", deleted_id);
                ret = -1;
                break;
            }
            local_cnxid_list = local_cnxid_list->next_list;
        }
    }
    if (ret == 0) {
        int stash_count = 0;
        /* Verify that we have enough remote path ID to continue. */
        for (int i = 0; i <= 10 && ret == 0; i++) {
            picoquic_remote_cnxid_stash_t* remote_cnxid_stash = test_ctx->cnx_client->first_remote_cnxid_stash;

            stash_count = 0;
            while (remote_cnxid_stash != NULL) {
                stash_count++;
                remote_cnxid_stash = remote_cnxid_stash->next_stash;
            }

            if (stash_count >= 2) {
                break;
            }
            else if (i < 10 && stash_count < 2) {
                ret = tls_api_wait_for_timeout(test_ctx, simulated_time, 100000);
            }
        }
        if (stash_count < 2) {
            DBG_PRINTF("Only %d stashes of CID available", stash_count);
            ret = -1;
        }
    }

    return ret;
}

void multipath_init_datagram_ctx(picoquic_test_tls_api_ctx_t* test_ctx, test_datagram_send_recv_ctx_t * dg_ctx)
{
    /* Initialize the datagram targets as a function of the test id */
    memset(dg_ctx, 0, sizeof(test_datagram_send_recv_ctx_t));
    dg_ctx->dg_max_size = PICOQUIC_MAX_PACKET_SIZE;
    dg_ctx->dg_target[0] = 100;
    dg_ctx->dg_target[1] = 100;
    dg_ctx->send_delay = 3000;
    /* Set the test contexts for sending and receiving datagrams */
    test_ctx->datagram_ctx = dg_ctx;
    test_ctx->datagram_recv_fn = test_datagram_recv;
    test_ctx->datagram_send_fn = test_datagram_send;
    test_ctx->datagram_ack_fn = test_datagram_ack;
    /* Enable multipath callbacks */
    picoquic_enable_path_callbacks_default(test_ctx->qserver, 1);
    picoquic_enable_path_callbacks(test_ctx->cnx_client, 1);
    /* Use the extended datagram API */
    dg_ctx->use_extended_provider_api = 1;
}

int multipath_set_datagram_ready(picoquic_test_tls_api_ctx_t* test_ctx, test_datagram_send_recv_ctx_t* dg_ctx, multipath_test_enum_t test_id)
{
    int ret = 0;
    /* Mark datagram ready, start to send. */
    if (test_id == multipath_test_datagram) {
        /* sending on any path */
        ret = picoquic_mark_datagram_ready(test_ctx->cnx_client, 1);
        if (ret == 0) {
            ret = picoquic_mark_datagram_ready(test_ctx->cnx_server, 1);
        }
    }
    else {
        /* Only wake up path 0 */
        dg_ctx->test_affinity = 1;
        ret = picoquic_mark_datagram_ready_path(test_ctx->cnx_client, 0, 1);
        if (ret == 0) {
            ret = picoquic_mark_datagram_ready_path(test_ctx->cnx_server, 0, 1);
        }
    }
    return ret;
}

int multipath_verify_datagram_sent(test_datagram_send_recv_ctx_t* dg_ctx, multipath_test_enum_t test_id)
{
    int ret = 0;

    /* Verify datagrams have been received -- 3/4 will be enough */
    if (4*dg_ctx->dg_recv[0] < 3*dg_ctx->dg_target[1] ||
        4*dg_ctx->dg_recv[1] < 3*dg_ctx->dg_target[0]) {
        DBG_PRINTF("%s", "Did not receive expected datagrams: ");
        for (int i = 0; i < 2; i++) {
            DBG_PRINTF("dg_target[%d]=%d, dg_sent[%d]=%d, dg_recv[%d]=%d",
                i, dg_ctx->dg_target[i], i, dg_ctx->dg_sent[i], 1 - i, dg_ctx->dg_recv[1 - i]);
            ret = -1;
        }
    }
    if (ret == 0) {
        if (test_id == multipath_test_datagram) {
            for (int i = 0; ret == 0 && i < 2; i++) {
                int min_expected = dg_ctx->dg_recv[i] / 8;

                if (dg_ctx->nb_recv_path_0[i] < min_expected ||
                    dg_ctx->nb_recv_path_other[i] < min_expected) {
                    DBG_PRINTF("Datagram not balanced, %s received %d on path 0, %d on others",
                        (i) ? "client" : "server", dg_ctx->nb_recv_path_0[i], dg_ctx->nb_recv_path_other[i]);
                    ret = -1;
                }
            }
        }
        else if (test_id == multipath_test_dg_af) {
            for (int i = 0; ret == 0 && i < 2; i++) {
                if (dg_ctx->nb_recv_path_other[i] > 0) {
                    DBG_PRINTF("Datagram affinity fails, %s received %d on path 0, %d on others",
                        (i) ? "client" : "server", dg_ctx->nb_recv_path_0[i], dg_ctx->nb_recv_path_other[i]);
                    ret = -1;
                }
            }
        }
    }
    return ret;
}

static int multipath_verify_all_cid_available(picoquic_cnx_t* cnx)
{
    int ret = 0;
    uint64_t unique_id_max = 0;
    picoquic_remote_cnxid_stash_t* stash = cnx->first_remote_cnxid_stash;

    while (stash != NULL) {
        if (stash->unique_path_id > unique_id_max) {
            unique_id_max = stash->unique_path_id;
        }
        stash = stash->next_stash;
    }
    if (unique_id_max < cnx->max_path_id_local && unique_id_max < cnx->max_path_id_remote) {
        ret = -1;
    }
    return ret;
}

int multipath_datagram_send_loop(picoquic_test_tls_api_ctx_t* test_ctx,
    test_datagram_send_recv_ctx_t* dg_ctx, uint64_t* loss_mask, uint64_t* simulated_time)
{
    int ret = 0;
    int nb_trials = 0;
    int nb_inactive = 0;

    test_ctx->c_to_s_link->loss_mask = loss_mask;
    test_ctx->s_to_c_link->loss_mask = loss_mask;

    while (ret == 0 && nb_trials < 16000 && nb_inactive < 512 && TEST_CLIENT_READY && TEST_SERVER_READY) {
        int was_active = 0;
        uint64_t time_out = test_datagram_next_time_ready(dg_ctx);
        nb_trials++;

        ret = tls_api_one_sim_round(test_ctx, simulated_time, time_out, &was_active);

        if (ret < 0) {
            break;
        }

        if (was_active) {
            nb_inactive = 0;
        } else {
            nb_inactive++;
        }

        /* Simulate wake up when data is ready for real time operation */
        for (int i = 0; i < 2; i++) {
            picoquic_cnx_t* cnx = (i == 0) ? test_ctx->cnx_server : test_ctx->cnx_client;
            if (!dg_ctx->is_ready[i] && test_datagram_check_ready(dg_ctx, i, *simulated_time)) {
                if (dg_ctx->test_affinity) {
                    picoquic_mark_datagram_ready_path(cnx, 0, 1);
                }
                else {
                    picoquic_mark_datagram_ready(cnx, 1);
                }
            }
        }

        if (test_ctx->test_finished) {
            if (test_ctx->immediate_exit ||
                (picoquic_is_cnx_backlog_empty(test_ctx->cnx_client) && picoquic_is_cnx_backlog_empty(test_ctx->cnx_server))) {
                break;
            }
        }
    }

    return ret;
}

int multipath_test_do_keep_alive(picoquic_test_tls_api_ctx_t* test_ctx, uint64_t * simulated_time)
{
    int ret = 0;
    uint8_t ping_frame[1] = { (uint8_t)picoquic_frame_type_ping };
    int nat_test_needed = 1;
    int rounds_without_nat = 0;

    while (ret == 0 && *simulated_time < 200000000) {
        uint64_t previous_time = *simulated_time;

        if (nat_test_needed) {
            if (rounds_without_nat > 3) {
                /* do a nat rebinding */
                test_ctx->client_addr_natted = test_ctx->client_addr;
                test_ctx->client_addr_natted.sin_port += 7;
                test_ctx->client_use_nat = 1;
                nat_test_needed = 0;
            }
            else {
                rounds_without_nat++;
            }
        }

        if (ret == 0) {
            ret = picoquic_queue_misc_frame(test_ctx->cnx_client, ping_frame, sizeof(ping_frame), 0, picoquic_packet_context_application);
            if (ret != 0) {
                DBG_PRINTF("Cannot queue ping frame, ret = 0x%x", ret);
                break;
            }
        }

        ret = tls_api_wait_for_timeout(test_ctx, simulated_time, 10000000);
        if (ret != 0) {
            DBG_PRINTF("Cannot wait 10 seconds, ret = 0x%x", ret);
            break;
        }

        if (!(TEST_CLIENT_READY && TEST_SERVER_READY) || *simulated_time < previous_time + 1000000) {
            DBG_PRINTF("Connection stalled at t=%" PRIu64, *simulated_time);
            ret = -1;
            break;
        }
    }
    if (ret != 0) {
        DBG_PRINTF("Keep alive test fails at t=%" PRIu64 ", ret = 0x%x", *simulated_time, ret);
    }
    return ret;
}

/* Server path 1 waits for a peer CID: it sends nothing, an unsent challenge cannot validate it,
 * and it does not count as a usable path. Then the client sends its CIDs again, or one side abandons path 1. */
static int multipath_test_late_cid_check(picoquic_test_tls_api_ctx_t* test_ctx, uint64_t* simulated_time,
    multipath_test_enum_t test_id)
{
    int ret = tls_api_wait_for_timeout(test_ctx, simulated_time, 100000);
    int path_index = (ret == 0 && test_ctx->cnx_server != NULL) ?
        picoquic_find_path_by_unique_id(test_ctx->cnx_server, 1) : -1;

    if (ret == 0 && (path_index < 0 ||
        test_ctx->cnx_server->path[path_index]->first_tuple->p_remote_cnxid != NULL ||
        test_ctx->cnx_server->path[path_index]->received == 0 ||
        test_ctx->cnx_server->path[path_index]->bytes_sent != 0)) {
        DBG_PRINTF("%s", "Server path 1 is not waiting for a peer CID.\n");
        ret = -1;
    }
    if (ret == 0) {
        picoquic_path_t* path_x = test_ctx->cnx_server->path[path_index];
        uint8_t frame[16];
        int more_data = 0;
        int is_pure_ack = 1;
        uint8_t* bytes_next = picoquic_format_path_response_frame(frame, frame + sizeof(frame), &more_data, &is_pure_ack,
            path_x->first_tuple->challenge[0]);

        if (bytes_next == frame ||
            picoquic_decode_frames(test_ctx->cnx_server, path_x, frame, (size_t)(bytes_next - frame), NULL, picoquic_epoch_1rtt,
                (struct sockaddr*)&path_x->first_tuple->peer_addr, (struct sockaddr*)&path_x->first_tuple->local_addr,
                0, 0, NULL, *simulated_time) != 0 ||
            path_x->first_tuple->challenge_verified) {
            DBG_PRINTF("%s", "The unsent challenge check failed on server path 1.\n");
            ret = -1;
        }
    }
    if (ret == 0 &&
        picoquic_abandon_path(test_ctx->cnx_server, 0, 0, *simulated_time) != PICOQUIC_ERROR_PATH_LAST_REMAINING) {
        DBG_PRINTF("%s", "Server path 0 could be abandoned while path 1 waits.\n");
        ret = -1;
    }
    if (ret == 0 && test_id == multipath_test_late_cid_challenge_fail) {
        /* The client CID never comes, and no more packets reach the server on path 1: the challenge
         * of the client fails before the wait of the server ends, and the client abandons the path. */
        int path_index_c = picoquic_find_path_by_unique_id(test_ctx->cnx_client, 1);
        int nb_steps = 0;

        multipath_test_kill_client_links(test_ctx, 1);
        while (ret == 0 && nb_steps < 40 && path_index_c >= 0 &&
            !test_ctx->cnx_client->path[path_index_c]->first_tuple->challenge_failed) {
            ret = tls_api_wait_for_timeout(test_ctx, simulated_time, 50000);
            path_index_c = picoquic_find_path_by_unique_id(test_ctx->cnx_client, 1);
            nb_steps++;
        }
        path_index = picoquic_find_path_by_unique_id(test_ctx->cnx_server, 1);
        if (ret == 0 && (path_index_c < 0 || !test_ctx->cnx_client->path[path_index_c]->first_tuple->challenge_failed ||
            path_index < 0 || test_ctx->cnx_server->path[path_index]->path_abandon_sent)) {
            DBG_PRINTF("%s", "The challenge of the client did not fail before the wait of the server ended.\n");
            ret = -1;
        }
        if (ret == 0) {
            /* The server gets the PATH_ABANDON of the client for its waiting path, and stays connected */
            ret = tls_api_wait_for_timeout(test_ctx, simulated_time, 100000);
            path_index = picoquic_find_path_by_unique_id(test_ctx->cnx_server, 1);
            if (ret == 0 && (test_ctx->cnx_server->cnx_state != picoquic_state_ready ||
                test_ctx->cnx_client->cnx_state != picoquic_state_ready ||
                path_index < 0 || !test_ctx->cnx_server->path[path_index]->path_abandon_received)) {
                DBG_PRINTF("%s", "The server did not get the abandon of the client for its waiting path.\n");
                ret = -1;
            }
        }
    }
    if (ret == 0 && test_id == multipath_test_late_cid_timeout) {
        /* The client CID never comes, and no more packets reach the server on path 1: the server
         * abandons the path after the wait. The client timer is longer here, or its challenge fails first. */
        int path_index_c = picoquic_find_path_by_unique_id(test_ctx->cnx_client, 1);

        multipath_test_kill_client_links(test_ctx, 1);
        if (path_index_c >= 0) {
            test_ctx->cnx_client->path[path_index_c]->retransmit_timer = 2 * PICOQUIC_INITIAL_RETRANSMIT_TIMER;
        }
        ret = tls_api_wait_for_timeout(test_ctx, simulated_time, 2150000);
        if (ret == 0) {
            path_index_c = picoquic_find_path_by_unique_id(test_ctx->cnx_client, 1);
            path_index = picoquic_find_path_by_unique_id(test_ctx->cnx_server, 1);
            if (test_ctx->cnx_server->cnx_state != picoquic_state_ready ||
                (path_index >= 0 && !test_ctx->cnx_server->path[path_index]->path_abandon_sent) ||
                path_index_c < 0 || !test_ctx->cnx_client->path[path_index_c]->path_abandon_received ||
                test_ctx->cnx_client->path[path_index_c]->first_tuple->challenge_failed) {
                DBG_PRINTF("%s", "Server path 1 was not abandoned after the wait for a peer CID.\n");
                ret = -1;
            }
        }
        if (ret == 0) {
            /* A CID of the client for the abandoned path comes late: the server must not keep it */
            picoquic_local_cnxid_list_t* local_cnxid_list = picoquic_find_or_create_local_cnxid_list(test_ctx->cnx_client, 1, 0);
            uint8_t frame[256];
            int more_data = 0;
            int is_pure_ack = 1;
            uint8_t* bytes_next = (local_cnxid_list == NULL) ? frame : picoquic_format_new_connection_id_frame(test_ctx->cnx_client,
                local_cnxid_list, frame, frame + sizeof(frame), &more_data, &is_pure_ack, local_cnxid_list->local_cnxid_first);

            if (bytes_next == frame ||
                picoquic_decode_frames(test_ctx->cnx_server, test_ctx->cnx_server->path[0], frame, (size_t)(bytes_next - frame), NULL,
                    picoquic_epoch_1rtt, NULL, NULL, 0, 0, NULL, *simulated_time) != 0 ||
                picoquic_find_or_create_remote_cnxid_stash(test_ctx->cnx_server, 1, 0) != NULL) {
                DBG_PRINTF("%s", "The server kept a CID for the path that it abandoned.\n");
                ret = -1;
            }
            else {
                /* The client does not repeat that frame after the abandon, even if the CID was never acknowledged */
                int no_need_to_repeat = 0;
                int do_not_detect_spurious = 0;
                int is_preemptive_needed = 0;

                local_cnxid_list->local_cnxid_first->is_acked = 0;
                if (picoquic_check_frame_needs_repeat(test_ctx->cnx_client, frame, (size_t)(bytes_next - frame), picoquic_packet_1rtt_protected,
                    &no_need_to_repeat, &do_not_detect_spurious, &is_preemptive_needed) != 0 || !no_need_to_repeat) {
                    DBG_PRINTF("%s", "The client would repeat a CID frame for the path that was abandoned.\n");
                    ret = -1;
                }
            }
        }
    }
    else if (ret == 0 && (test_id == multipath_test_late_cid_abandon || test_id == multipath_test_late_cid_server_abandon)) {
        /* Abandoning the waiting path must drop that path, not the connection */
        picoquic_cnx_t* cnx_x = (test_id == multipath_test_late_cid_abandon) ? test_ctx->cnx_client : test_ctx->cnx_server;

        ret = picoquic_abandon_path(cnx_x, 1, 0, *simulated_time);
        if (ret == 0) {
            ret = tls_api_wait_for_timeout(test_ctx, simulated_time, 100000);
        }
        if (ret == 0) {
            /* RFC 10069 section 3.4: the peer MUST answer with its own PATH_ABANDON */
            int path_index_x = picoquic_find_path_by_unique_id(cnx_x, 1);

            if (path_index_x < 0 || !cnx_x->path[path_index_x]->path_abandon_received) {
                DBG_PRINTF("%s", "No PATH_ABANDON reply for path 1.\n");
                ret = -1;
            }
        }
    }
    else if (ret == 0) {
        picoquic_local_cnxid_list_t* local_cnxid_list = picoquic_find_or_create_local_cnxid_list(test_ctx->cnx_client, 1, 0);
        picoquic_local_cnxid_t* l_cid = (local_cnxid_list == NULL) ? NULL : local_cnxid_list->local_cnxid_first;

        while (ret == 0 && l_cid != NULL) {
            uint8_t frame[256];
            int more_data = 0;
            int is_pure_ack = 1;
            uint8_t* bytes_next = picoquic_format_new_connection_id_frame(test_ctx->cnx_client, local_cnxid_list,
                frame, frame + sizeof(frame), &more_data, &is_pure_ack, l_cid);

            ret = (bytes_next == frame) ? -1 : picoquic_queue_misc_frame(test_ctx->cnx_client, frame,
                (size_t)(bytes_next - frame), is_pure_ack, picoquic_packet_context_application);
            l_cid = l_cid->next;
        }
    }
    return ret;
}

/* The first packet of path 1 reaches the server before it has a client CID for that path. The packet holds
 * a new CID frame and a path challenge, in one order or the other: the server must then send the response. */
static int multipath_test_cid_and_challenge(picoquic_test_tls_api_ctx_t* test_ctx, uint64_t simulated_time, int is_cid_first)
{
    int ret = 0;
    picoquic_cnx_t* cnx = test_ctx->cnx_server;
    picoquic_local_cnxid_list_t* list_c = picoquic_find_or_create_local_cnxid_list(test_ctx->cnx_client, 1, 0);
    picoquic_local_cnxid_list_t* list_s = picoquic_find_or_create_local_cnxid_list(cnx, 1, 0);
    picoquic_packet_header ph;
    picoquic_tuple_t* tuple = NULL;
    int path_id = -1;
    uint8_t frames[256];
    uint8_t* bytes = frames;
    uint8_t* bytes_max = frames + sizeof(frames);
    int more_data = 0;
    int is_pure_ack = 1;

    if (list_c == NULL || list_c->local_cnxid_first == NULL || list_s == NULL || list_s->local_cnxid_first == NULL) {
        DBG_PRINTF("%s", "No local CID for path 1.\n");
        ret = -1;
    }
    else {
        /* A very long retransmit timer on path 0 must not extend the wait beyond its cap */
        uint64_t retransmit_timer_0 = cnx->path[0]->retransmit_timer;

        cnx->path[0]->retransmit_timer = 100 * PICOQUIC_LARGE_RETRANSMIT_TIMER;
        memset(&ph, 0, sizeof(ph));
        ph.l_cid = list_s->local_cnxid_first;
        ph.dest_cnx_id = ph.l_cid->cnx_id;
        ret = picoquic_find_incoming_path(cnx, &ph, (struct sockaddr*)&test_ctx->client_addr_2, (struct sockaddr*)&test_ctx->server_addr,
            0, simulated_time, &path_id, &tuple);
        cnx->path[0]->retransmit_timer = retransmit_timer_0;
    }
    if (ret == 0 && (path_id < 0 || tuple == NULL || tuple->p_remote_cnxid != NULL ||
        tuple->demotion_time != simulated_time + (PICOQUIC_LARGE_RETRANSMIT_TIMER << PICOQUIC_CHALLENGE_REPEAT_MAX))) {
        DBG_PRINTF("%s", "Server path 1 is not waiting for a peer CID, or its wait has no cap.\n");
        ret = -1;
    }
    if (ret == 0) {
        /* The packet of a path challenge is padded: that sets what the server may send back */
        tuple->bytes_received += PICOQUIC_ENFORCED_INITIAL_MTU;
        if (is_cid_first) {
            bytes = picoquic_format_new_connection_id_frame(test_ctx->cnx_client, list_c, bytes, bytes_max, &more_data, &is_pure_ack,
                list_c->local_cnxid_first);
        }
        bytes = picoquic_format_path_challenge_frame(bytes, bytes_max, &more_data, &is_pure_ack, 0x0102030405060708ull);
        if (!is_cid_first) {
            bytes = picoquic_format_new_connection_id_frame(test_ctx->cnx_client, list_c, bytes, bytes_max, &more_data, &is_pure_ack,
                list_c->local_cnxid_first);
        }
        if (more_data || picoquic_decode_frames(cnx, cnx->path[path_id], frames, (size_t)(bytes - frames), NULL, picoquic_epoch_1rtt,
            (struct sockaddr*)&test_ctx->client_addr_2, (struct sockaddr*)&test_ctx->server_addr, 0, 0, ph.l_cid, simulated_time) != 0 ||
            tuple->p_remote_cnxid == NULL || !tuple->response_required) {
            DBG_PRINTF("%s", "Server path 1 has no peer CID or no pending response.\n");
            ret = -1;
        }
    }
    if (ret == 0) {
        /* The next packet of the server goes to the new address and carries the response */
        uint8_t send_buffer[PICOQUIC_MAX_PACKET_SIZE];
        size_t send_length = 0;
        struct sockaddr_storage addr_to;
        struct sockaddr_storage addr_from;
        int if_index = 0;

        if (picoquic_prepare_packet(cnx, simulated_time, send_buffer, sizeof(send_buffer), &send_length,
            &addr_to, &addr_from, &if_index) != 0 || send_length == 0 || tuple->response_required ||
            picoquic_compare_addr((struct sockaddr*)&addr_to, (struct sockaddr*)&test_ctx->client_addr_2) != 0) {
            DBG_PRINTF("%s", "The server did not send the path response.\n");
            ret = -1;
        }
    }
    return ret;
}

/* A client sends path challenges on many path IDs, from many addresses, and never sends a CID for them.
 * The server keeps at most PICOQUIC_NB_PATH_TARGET paths and one tuple per waiting path, also when the
 * client goes on after the wait of the server ends. When the client stops, only path 0 remains. */
static int multipath_test_flood_challenges(picoquic_test_tls_api_ctx_t* test_ctx, uint64_t* simulated_time)
{
    int ret = tls_api_wait_for_timeout(test_ctx, simulated_time, 100000);
    picoquic_cnx_t* cnx = test_ctx->cnx_server;
    int nb_path_ids = 0;
    int nb_paths_max = 0;
    uint64_t path_id_max = 0;

    /* 60 rounds in 6 seconds: the wait of the server ends, and paths for the next path IDs replace the first ones */
    for (int round = 0; ret == 0 && round < 60; round++) {
        nb_path_ids = 0;
        for (picoquic_local_cnxid_list_t* list = cnx->first_local_cnxid_list; ret == 0 && list != NULL; list = list->next_list) {
            picoquic_remote_cnxid_stash_t* stash = picoquic_find_or_create_remote_cnxid_stash(cnx, list->unique_path_id, 0);

            if (list->unique_path_id == 0 || list->local_cnxid_first == NULL) {
                continue;
            }
            if (stash != NULL && picoquic_find_path_by_unique_id(cnx, list->unique_path_id) < 0) {
                /* The server has no client CID for that path ID */
                picoquic_delete_remote_cnxid_stash(cnx, stash);
            }
            nb_path_ids++;
            for (int i = 0; ret == 0 && i < 4; i++) {
                struct sockaddr_in addr_from = test_ctx->client_addr_2;
                picoquic_packet_header ph;
                picoquic_tuple_t* tuple = NULL;
                int path_id = -1;
                uint8_t frame[16];
                int more_data = 0;
                int is_pure_ack = 1;
                uint8_t* bytes = picoquic_format_path_challenge_frame(frame, frame + sizeof(frame), &more_data, &is_pure_ack,
                    0x0102030405060708ull + (uint64_t)round);

                addr_from.sin_port += (uint16_t)(1 + 4 * list->unique_path_id + i);
                memset(&ph, 0, sizeof(ph));
                ph.l_cid = list->local_cnxid_first;
                ph.dest_cnx_id = ph.l_cid->cnx_id;
                /* The server refuses the path when it holds too many: that is not an error of the test */
                if (picoquic_find_incoming_path(cnx, &ph, (struct sockaddr*)&addr_from, (struct sockaddr*)&test_ctx->server_addr,
                    0, *simulated_time, &path_id, &tuple) == 0 && path_id >= 0 &&
                    picoquic_decode_frames(cnx, cnx->path[path_id], frame, (size_t)(bytes - frame), NULL, picoquic_epoch_1rtt,
                        (struct sockaddr*)&addr_from, (struct sockaddr*)&test_ctx->server_addr, 0, 0, ph.l_cid, *simulated_time) != 0) {
                    DBG_PRINTF("Cannot decode the challenge on path ID %" PRIu64 ".\n", list->unique_path_id);
                    ret = -1;
                }
            }
        }
        if (ret == 0) {
            if (cnx->nb_paths > nb_paths_max) {
                nb_paths_max = cnx->nb_paths;
            }
            for (int i = 1; ret == 0 && i < cnx->nb_paths; i++) {
                if (cnx->path[i]->first_tuple->p_remote_cnxid != NULL || cnx->path[i]->first_tuple->next_tuple != NULL) {
                    DBG_PRINTF("Server path %d has a peer CID or several tuples.\n", i);
                    ret = -1;
                }
                if (cnx->path[i]->unique_path_id > path_id_max) {
                    path_id_max = cnx->path[i]->unique_path_id;
                }
            }
            if (cnx->nb_paths > PICOQUIC_NB_PATH_TARGET) {
                DBG_PRINTF("The server holds %d paths.\n", cnx->nb_paths);
                ret = -1;
            }
        }
        if (ret == 0) {
            picoquic_reinsert_by_wake_time(test_ctx->qserver, cnx, *simulated_time);
            ret = tls_api_wait_for_timeout(test_ctx, simulated_time, 100000);
        }
    }
    if (ret == 0 && (nb_path_ids < PICOQUIC_NB_PATH_TARGET || nb_paths_max != PICOQUIC_NB_PATH_TARGET)) {
        DBG_PRINTF("The test used %d path IDs and the server held at most %d paths: the limit was not reached.\n",
            nb_path_ids, nb_paths_max);
        ret = -1;
    }
    if (ret == 0 && path_id_max < PICOQUIC_NB_PATH_TARGET) {
        DBG_PRINTF("The highest path ID with a path is %" PRIu64 ": the wait of the server did not end.\n", path_id_max);
        ret = -1;
    }
    if (ret == 0) {
        /* The client stops: the server abandons the waiting paths, then deletes them */
        ret = tls_api_wait_for_timeout(test_ctx, simulated_time, 3000000);
        if (ret == 0 && (cnx->nb_paths != 1 || cnx->cnx_state != picoquic_state_ready ||
            test_ctx->cnx_client->cnx_state != picoquic_state_ready)) {
            DBG_PRINTF("After the challenges stop, the server has %d paths.\n", cnx->nb_paths);
            ret = -1;
        }
    }
    return ret;
}

static void multipath_test_drop_queued_packets(picoquictest_sim_link_t* link)
{
    picoquictest_sim_packet_t* packet;

    while ((packet = link->first_packet) != NULL) {
        link->first_packet = packet->next_packet;
        link->packets_dropped++;
        free(packet);
    }
    link->last_packet = NULL;
}

/* Break path 0 just after the server sends the last byte of stream 8, which has no affinity.
 * Stream 4 is pinned to the backup path 1 and still sends, but the lost data of stream 8 must not wait. */
static int multipath_test_af_promote_break(picoquic_test_tls_api_ctx_t* test_ctx, uint64_t* simulated_time)
{
    int ret = 0;
    uint64_t time_limit = *simulated_time + 3000000;
    picoquic_stream_head_t* stream = NULL;
    test_api_stream_t* stream_8 = &test_ctx->test_stream[1];
    test_api_stream_t* stream_4 = &test_ctx->test_stream[0];

    while (ret == 0 && *simulated_time < time_limit &&
        ((stream = picoquic_find_stream(test_ctx->cnx_server, 8)) == NULL || !stream->fin_sent)) {
        int was_active = 0;
        ret = tls_api_one_sim_round(test_ctx, simulated_time, 0, &was_active);
    }
    if (ret == 0 && (stream == NULL || !stream->fin_sent || stream_8->r_recv_nb >= stream_8->r_len)) {
        DBG_PRINTF("%s", "Stream 8 is not fully sent, or already received, before the break.");
        ret = -1;
    }
    else if (ret == 0 && (test_ctx->cnx_server->nb_paths < 2 || !test_ctx->cnx_server->path[1]->path_is_backup)) {
        DBG_PRINTF("%s", "Path 1 is not a backup path before the break.");
        ret = -1;
    }
    if (ret == 0) {
        /* The packets on the link are lost too */
        multipath_test_drop_queued_packets(test_ctx->s_to_c_link);
        multipath_test_drop_queued_packets(test_ctx->c_to_s_link);
        multipath_test_kill_links(test_ctx, 0);
        time_limit = *simulated_time + 1000000;
        while (ret == 0 && *simulated_time < time_limit && stream_8->r_recv_nb < stream_8->r_len) {
            int was_active = 0;
            ret = tls_api_one_sim_round(test_ctx, simulated_time, 0, &was_active);
        }
        if (ret == 0 && stream_8->r_recv_nb < stream_8->r_len) {
            DBG_PRINTF("One second after the break, stream 8 has %" PRIu64 " of %" PRIu64 " bytes.",
                (uint64_t)stream_8->r_recv_nb, (uint64_t)stream_8->r_len);
            ret = -1;
        }
        else if (ret == 0 && stream_4->r_recv_nb >= stream_4->r_len) {
            DBG_PRINTF("%s", "Stream 4 ended before stream 8, so the backup path did not stay pinned.");
            ret = -1;
        }
    }
    return ret;
}

int multipath_test_one(uint64_t max_completion_microsec, multipath_test_enum_t test_id)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t loss_mask_backup = 0x0421084210842108ull; /* One packet in 5 */
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    test_datagram_send_recv_ctx_t dg_ctx = { 0 };
    picoquic_connection_id_t initial_cid = { {0x1b, 0x11, 0xc0, 4, 5, 6, 7, 8}, 8 };
    picoquic_tp_t server_parameters;
    uint64_t original_r_cid_sequence = 0;
    size_t send_buffer_size = 0;
    int ret;

    initial_cid.id[2] = (int)test_id;

    if (test_id == multipath_test_perf) {
        send_buffer_size = 65536;
    }

    /* Create the context but delay initialization, so the multipath option can be set */
    ret = tls_api_init_ctx_ex2(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid,
        8, 0, send_buffer_size, 0);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    if (ret == 0) {
        int is_sat_test = (test_id == multipath_test_sat_plus);
        if (is_sat_test || test_id == multipath_test_break1 || test_id == multipath_test_break2 || test_id == multipath_test_back1) {
            /* Reduce the throughput of path #0 to 1 mbps.
             * This is used to simulate an asymmetric "satellite and landline" scenario,
             * or to simulate a long transfer and test broken path detection or repair */
            multipath_test_sat_links(test_ctx, 0);
        }
        else if (test_id == multipath_test_perf) {
            multipath_test_perf_links(test_ctx, 0);
            picoquic_set_default_congestion_algorithm(test_ctx->qserver, picoquic_bbr_algorithm);
        }
        else if (test_id == multipath_test_ack_break || test_id == multipath_test_ack_break_c2s) {
            /* Path 0 is slow, so the short path 1 becomes the nominal ACK path */
            test_ctx->c_to_s_link->microsec_latency = 100000;
            test_ctx->s_to_c_link->microsec_latency = 100000;
        }
        test_ctx->c_to_s_link->queue_delay_max = 2 * test_ctx->c_to_s_link->microsec_latency;
        test_ctx->s_to_c_link->queue_delay_max = 2 * test_ctx->s_to_c_link->microsec_latency;

        if (test_id == multipath_test_rotation) {
            picoquic_set_default_crypto_epoch_length(test_ctx->qserver, 200);
        }

        if (test_id == multipath_test_callback || test_id == multipath_test_quality || test_id == multipath_test_quality_server || test_id == multipath_test_stream_af) {
            multipath_init_callbacks(test_ctx, test_id);
        }

        if (test_id == multipath_test_datagram || test_id == multipath_test_dg_af) {
            multipath_init_datagram_ctx(test_ctx, &dg_ctx);
        }

        picoquic_set_qlog(test_ctx->qserver, ".");
        test_ctx->qserver->use_long_log = 1;
        /* set the binary log on the client side */
        picoquic_set_qlog(test_ctx->qclient, ".");
        test_ctx->qclient->use_long_log = 1;
        /* Set the multipath option at both client and server */
        multipath_init_params(&server_parameters, is_sat_test);
        if (test_id == multipath_test_datagram || test_id == multipath_test_dg_af) {
            server_parameters.max_datagram_frame_size = 1536;
            test_ctx->cnx_client->local_parameters.max_datagram_frame_size = 1536;
        }
        if (test_id == multipath_test_discovery) {
            server_parameters.address_discovery_mode = 1;
            test_ctx->cnx_client->local_parameters.address_discovery_mode = 3;
        }
        if (test_id == multipath_test_just_one) {
            server_parameters.initial_max_path_id = 1;
        }
        else if (test_id == multipath_test_challenge_flood) {
            /* More path IDs than the number of paths that a connection can hold */
            server_parameters.initial_max_path_id = 2 * PICOQUIC_NB_PATH_TARGET;
        }

        picoquic_set_default_tp(test_ctx->qserver, &server_parameters);
        test_ctx->cnx_client->local_parameters.enable_time_stamp = 3;

        test_ctx->cnx_client->local_parameters.initial_max_path_id = (test_id == multipath_test_challenge_flood) ? 2 * PICOQUIC_NB_PATH_TARGET : 3;
    }

    /* establish the connection */
    if (ret == 0) {
        /* Initialize the client connection */
        picoquic_start_client_cnx(test_ctx->cnx_client);
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 2 * test_ctx->s_to_c_link->microsec_latency, &simulated_time);
    }
    /* verify that multipath is negotiated on both sides */
    if (ret == 0 && (!test_ctx->cnx_client->is_multipath_enabled || !test_ctx->cnx_server->is_multipath_enabled)) {
        DBG_PRINTF("Multipath not fully negotiated (c=%d, s=%d)",
            test_ctx->cnx_client->is_multipath_enabled, test_ctx->cnx_server->is_multipath_enabled);
        ret = -1;
    }
    /* verify that both sides have the same vision of max path id*/
    if (ret == 0 && (test_ctx->cnx_client->max_path_id_local != test_ctx->cnx_server->max_path_id_remote ||
        test_ctx->cnx_client->max_path_id_remote != test_ctx->cnx_server->max_path_id_local)) {
        DBG_PRINTF("No agreement on max path if (c=%u/%u, s=%u/%u)",
            (uint32_t)test_ctx->cnx_client->max_path_id_local, (uint32_t)test_ctx->cnx_client->max_path_id_remote,
            (uint32_t)test_ctx->cnx_server->max_path_id_local, (uint32_t)test_ctx->cnx_server->max_path_id_remote);
        ret = -1;
    }

    /* wait until the client (and thus the server) is ready */
    if (ret == 0) {
        ret = wait_client_connection_ready(test_ctx, &simulated_time);
    }

    if (ret == 0 && test_id == multipath_test_ab1) {
        for (int i = 0; ret == 0 && i < 7; i++) {
            ret = multipath_test_abandon_cycle(test_ctx, &simulated_time);
        }
    }

    /* Prepare to send data */
    if (ret == 0) {
        if (test_id == multipath_test_sat_plus || test_id == multipath_test_perf) {
            ret = test_api_init_send_recv_scenario(test_ctx, test_scenario_multipath_long, sizeof(test_scenario_multipath_long));
        } else if (test_id == multipath_test_stream_af_backup) {
            ret = test_api_init_send_recv_scenario(test_ctx, test_scenario_multipath_af_backup, sizeof(test_scenario_multipath_af_backup));
        } else if (test_id == multipath_test_stream_af_repeat || test_id == multipath_test_stream_af_break ||
            test_id == multipath_test_stream_af_backup_loss) {
            ret = test_api_init_send_recv_scenario(test_ctx, test_scenario_multipath_af_single, sizeof(test_scenario_multipath_af_single));
        } else if (test_id == multipath_test_stream_af_promote) {
            ret = test_api_init_send_recv_scenario(test_ctx, test_scenario_multipath_af_promote, sizeof(test_scenario_multipath_af_promote));
        } else {
            ret = test_api_init_send_recv_scenario(test_ctx, test_scenario_multipath, sizeof(test_scenario_multipath));
        }

        if (ret != 0)
        {
            DBG_PRINTF("Init send receive scenario returns %d\n", ret);
        }
    }

    /* Add the multipath links and initiate the path creation */
    if (ret == 0) {
        ret = multipath_test_add_links(test_ctx, 0);
        if (ret == 0) {
            if (test_id == multipath_test_sat_plus) {
                /* Simulate an asymmetric "satellite and landline" scenario */
                multipath_test_sat_links(test_ctx, 1);
            }
            else if (test_id == multipath_test_perf) {
                multipath_test_perf_links(test_ctx, 1);
            }
            else if (test_id == multipath_test_fail) {
                /* Kill link #1 in server to client direction. This will cause path challenges to fail */
                multipath_test_kill_server_links(test_ctx, 1);
            }
        }
    }

    if (ret == 0 && (test_id == multipath_test_late_cid || test_id == multipath_test_late_cid_abandon ||
        test_id == multipath_test_late_cid_server_abandon || test_id == multipath_test_late_cid_timeout ||
        test_id == multipath_test_late_cid_challenge_fail ||
        test_id == multipath_test_bundle_cid || test_id == multipath_test_cid_before_challenge ||
        test_id == multipath_test_cid_after_challenge || test_id == multipath_test_abandon_unused)) {
        /* The server loses the client CIDs of path 1, as if PATH_NEW_CONNECTION_ID was lost */
        picoquic_remote_cnxid_stash_t* stash = picoquic_find_or_create_remote_cnxid_stash(test_ctx->cnx_server, 1, 0);
        picoquic_local_cnxid_list_t* local_cnxid_list = picoquic_find_or_create_local_cnxid_list(test_ctx->cnx_client, 1, 0);

        if (stash == NULL || local_cnxid_list == NULL) {
            DBG_PRINTF("%s", "No CID stash for path 1 on the server, or no CID on the client.\n");
            ret = -1;
        }
        else {
            picoquic_delete_remote_cnxid_stash(test_ctx->cnx_server, stash);
            /* Only two tests have a client that knows of the loss, and sends a CID with its challenge */
            for (picoquic_local_cnxid_t* l_cid = local_cnxid_list->local_cnxid_first; l_cid != NULL; l_cid = l_cid->next) {
                l_cid->is_acked = (test_id != multipath_test_bundle_cid && test_id != multipath_test_abandon_unused);
            }
        }
    }

    if (ret == 0 && (test_id == multipath_test_cid_before_challenge || test_id == multipath_test_cid_after_challenge)) {
        ret = multipath_test_cid_and_challenge(test_ctx, simulated_time, test_id == multipath_test_cid_before_challenge);
    }

    if (ret == 0 && test_id == multipath_test_challenge_flood) {
        ret = multipath_test_flood_challenges(test_ctx, &simulated_time);
    }

    if (ret == 0 && test_id == multipath_test_abandon_unused) {
        /* The server abandons path ID 1 before use, while the first packet of the client for that path is on its way */
        ret = picoquic_abandon_path(test_ctx->cnx_server, 1, 0, simulated_time);
        if (ret == 0) {
            /* A CID of the client for that path ID comes late: the server must not keep it */
            picoquic_local_cnxid_list_t* local_cnxid_list = picoquic_find_or_create_local_cnxid_list(test_ctx->cnx_client, 1, 0);
            uint8_t frame[256];
            int more_data = 0;
            int is_pure_ack = 1;
            uint8_t* bytes_next = (local_cnxid_list == NULL) ? frame : picoquic_format_new_connection_id_frame(test_ctx->cnx_client,
                local_cnxid_list, frame, frame + sizeof(frame), &more_data, &is_pure_ack, local_cnxid_list->local_cnxid_first);

            if (bytes_next == frame ||
                picoquic_decode_frames(test_ctx->cnx_server, test_ctx->cnx_server->path[0], frame, (size_t)(bytes_next - frame), NULL,
                    picoquic_epoch_1rtt, NULL, NULL, 0, 0, NULL, simulated_time) != 0 ||
                picoquic_find_or_create_remote_cnxid_stash(test_ctx->cnx_server, 1, 0) != NULL) {
                DBG_PRINTF("%s", "The server kept a CID for a path ID that it abandoned.\n");
                ret = -1;
            }
        }
    }

    if (ret == 0) {
        ret = picoquic_probe_new_path(test_ctx->cnx_client, (struct sockaddr*) & test_ctx->server_addr,
            (struct sockaddr*) & test_ctx->client_addr_2, simulated_time);
    }

    if (ret == 0 && test_id == multipath_test_challenge_flood) {
        /* The flood test removed the client CIDs at the server: the client sends one with its challenge.
         * The transfer ended during the flood and the client sleeps: wake it up. */
        for (picoquic_local_cnxid_list_t* list = test_ctx->cnx_client->first_local_cnxid_list; list != NULL; list = list->next_list) {
            for (picoquic_local_cnxid_t* l_cid = list->local_cnxid_first; list->unique_path_id != 0 && l_cid != NULL; l_cid = l_cid->next) {
                l_cid->is_acked = 0;
            }
        }
        picoquic_reinsert_by_wake_time(test_ctx->qclient, test_ctx->cnx_client, simulated_time);
    }

    if (ret == 0 && (test_id == multipath_test_late_cid || test_id == multipath_test_late_cid_abandon ||
        test_id == multipath_test_late_cid_server_abandon || test_id == multipath_test_late_cid_timeout ||
        test_id == multipath_test_late_cid_challenge_fail)) {
        ret = multipath_test_late_cid_check(test_ctx, &simulated_time, test_id);
    }

    if (ret == 0 && test_id == multipath_test_abandon_unused) {
        /* The packet of the client holds its CID and a challenge: the server must not create the abandoned path */
        ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, 100000);
        if (ret == 0 && picoquic_find_path_by_unique_id(test_ctx->cnx_server, 1) >= 0) {
            DBG_PRINTF("%s", "The server created a path for a path ID that it abandoned.\n");
            ret = -1;
        }
    }

    if (ret == 0 && test_id == multipath_test_bundle_cid) {
        /* The client sent a CID with its challenge: 100 ms later, server path 1 has a peer CID */
        ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, 100000);
        if (ret == 0) {
            int path_index = picoquic_find_path_by_unique_id(test_ctx->cnx_server, 1);

            if (path_index < 0 || test_ctx->cnx_server->path[path_index]->first_tuple->p_remote_cnxid == NULL) {
                DBG_PRINTF("%s", "Server path 1 has no peer CID after the challenge.\n");
                ret = -1;
            }
        }
    }

    /* Check that the two paths are established */
    if (ret == 0 && test_id != multipath_test_fail && test_id != multipath_test_late_cid_abandon &&
        test_id != multipath_test_late_cid_server_abandon && test_id != multipath_test_late_cid_timeout &&
        test_id != multipath_test_late_cid_challenge_fail &&
        test_id != multipath_test_abandon_unused) {
        ret = wait_multipath_ready(test_ctx, &simulated_time);
    }
    if (ret == 0 && test_id == multipath_test_late_cid) {
        /* The wait for a peer CID must not count in the RTT of path 1 */
        int path_index = picoquic_find_path_by_unique_id(test_ctx->cnx_server, 1);

        if (path_index < 0 ||
            test_ctx->cnx_server->path[path_index]->rtt_min == 0 ||
            test_ctx->cnx_server->path[path_index]->rtt_min > 2 * test_ctx->cnx_server->path[0]->rtt_min) {
            DBG_PRINTF("Server RTT min, path 1: %" PRIu64 ", path 0: %" PRIu64 "\n",
                (path_index < 0) ? 0 : test_ctx->cnx_server->path[path_index]->rtt_min, test_ctx->cnx_server->path[0]->rtt_min);
            ret = -1;
        }
    }
     if (ret == 0){
        if (test_id == multipath_test_stream_af || test_id == multipath_test_ack_break ||
            test_id == multipath_test_ack_break_c2s || test_id == multipath_test_stream_af_repeat ||
            test_id == multipath_test_stream_af_break) {
            /* On a slow path 0, wait until the request for stream 4 reaches the server */
            for (int i = 0; ret == 0 && i < 100 && picoquic_find_stream(test_ctx->cnx_server, 4) == NULL; i++) {
                ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, 10000);
            }
            if (ret == 0) {
                ret = picoquic_set_stream_path_affinity(test_ctx->cnx_server, 4, 0);
            }
            if (ret != 0) {
                DBG_PRINTF("Cannot set stream affinity, ret = %d", ret);
            }
        }
        else if (test_id == multipath_test_backup ||
            test_id == multipath_test_standup) {
            ret = picoquic_set_path_status(test_ctx->cnx_client, 1, picoquic_path_status_backup);
        }
        else if (test_id == multipath_test_stream_af_backup || test_id == multipath_test_stream_af_backup_loss ||
            test_id == multipath_test_stream_af_promote) {
            /* Path 1 is marked backup, but stream 4's affinity is pinned to it anyway.
             * Affinity should win: the stream's data must still go out on path 1. */
            ret = picoquic_set_path_status(test_ctx->cnx_client, 1, picoquic_path_status_backup);
            if (ret == 0) {
                ret = picoquic_set_stream_path_affinity(test_ctx->cnx_server, 4, 1);
            }
            if (ret != 0) {
                DBG_PRINTF("Cannot set backup path and stream affinity, ret = %d", ret);
            }
            if (test_id == multipath_test_stream_af_backup_loss) {
                /* Server to client losses on the backup path, until the end of the transfer */
                test_ctx->s_to_c_link_2->loss_mask = &loss_mask_backup;
            }
        }
    }

    if (ret == 0 && test_id == multipath_test_stream_af_promote) {
        ret = multipath_test_af_promote_break(test_ctx, &simulated_time);
    }

    if (ret == 0 && (test_id == multipath_test_drop_first || test_id == multipath_test_drop_second ||
        test_id == multipath_test_renew || test_id == multipath_test_nat || test_id == multipath_test_nat_challenge ||
        test_id == multipath_test_break1 || test_id == multipath_test_break2 || test_id == multipath_test_break3 ||
        test_id == multipath_test_back0 || test_id == multipath_test_back1 || test_id == multipath_test_standup ||
        test_id == multipath_test_abandon || test_id == multipath_test_tunnel || test_id == multipath_test_break_both ||
        test_id == multipath_test_drop_first_c2s || test_id == multipath_test_drop_first_s2c ||
        test_id == multipath_test_nat_abandon || test_id == multipath_test_ack_break ||
        test_id == multipath_test_ack_break_c2s || test_id == multipath_test_stream_af_break)) {
        /* If testing a final link drop before completion, perform a 
         * partial sending loop and then kill the initial link.
         * For the tunnel scenario, do the same but kill both links.
         */
        if (ret == 0) {
            uint64_t timeout = 640000;

            ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, timeout);

            if (ret != 0)
            {
                DBG_PRINTF("Wait for %" PRIu64 "us returns %d\n", timeout, ret);
            }
        }
        if (ret == 0 && (test_id == multipath_test_ack_break || test_id == multipath_test_ack_break_c2s) &&
            (test_ctx->cnx_client->nb_paths != 2 || !test_ctx->cnx_client->path[1]->is_nominal_ack_path)) {
            DBG_PRINTF("%s", "Client ACKs are not on path 1 when it breaks.\n");
            ret = -1;
        }
        if (ret == 0) {
            if (test_id == multipath_test_renew) {
                ret = picoquic_renew_connection_id(test_ctx->cnx_client, 1);
            }
            else if (test_id == multipath_test_nat || test_id == multipath_test_nat_challenge ||
                test_id == multipath_test_nat_abandon) {
                /* Change the client address */
                test_ctx->client_addr_natted = test_ctx->client_addr;
                test_ctx->client_addr_natted.sin_port += 7;
                test_ctx->client_use_nat = 1;
                if (test_id == multipath_test_nat_challenge) {
                    test_ctx->cnx_client->path[0]->first_tuple->challenge_required = 1;
                }
                else if (test_id == multipath_test_nat_abandon) {
                    /* Abandon path 0 while the server still has a tuple for the old address */
                    ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, 100000);
                    if (ret == 0 && (test_ctx->cnx_server->path[0]->first_tuple->next_tuple == NULL ||
                        test_ctx->cnx_server->path[0]->first_tuple->next_tuple->p_remote_cnxid == NULL)) {
                        DBG_PRINTF("%s", "No second tuple with a peer CID on server path 0.\n");
                        ret = -1;
                    }
                    if (ret == 0) {
                        ret = picoquic_abandon_path(test_ctx->cnx_client, 0, 0, simulated_time);
                    }
                }
            }
            else if (test_id == multipath_test_abandon) {
                /* Client abandons the path, causes it to be demoted. Server should follow suit. */
                picoquic_abandon_path(test_ctx->cnx_client, 0, 0,
                    simulated_time);
            }
            else if (test_id == multipath_test_break2) {
                /* Trigger "destination unreachable" error on next socket call to link 1 */
                multipath_test_set_unreachable(test_ctx, 1);
            }
            else if (test_id == multipath_test_back0 || test_id == multipath_test_break3) {
                /* Trigger "destination unreachable" error on next socket call to link 0 */
                multipath_test_set_unreachable(test_ctx, 0);
            }
            else if (test_id == multipath_test_tunnel) {
                /* Break both links */
                multipath_test_kill_links(test_ctx, 0);
                multipath_test_kill_links(test_ctx, 1);
            }
            else if (test_id == multipath_test_break_both) {
                /* Break both paths, program them to return socket errors */
                multipath_test_set_unreachable(test_ctx, 0);
                multipath_test_set_unreachable(test_ctx, 1);
            }
            else if (test_id == multipath_test_drop_first_c2s) {
                /* Only the client to server direction of path 0 fails */
                multipath_test_kill_client_links(test_ctx, 0);
            }
            else if (test_id == multipath_test_ack_break_c2s) {
                /* Only the ACK direction of the nominal ACK path fails */
                multipath_test_kill_client_links(test_ctx, 1);
            }
            else if (test_id == multipath_test_drop_first_s2c) {
                /* Only the server to client direction of path 0 fails */
                multipath_test_kill_server_links(test_ctx, 0);
            } else {
                multipath_test_kill_links(test_ctx, 
                    (test_id == multipath_test_drop_first || test_id == multipath_test_stream_af_break ||
                        test_id == multipath_test_standup) ? 0 : 1);
            }
        }
    }
    if (ret == 0 && test_id == multipath_test_stream_af_break) {
        /* One second later, path 0 is in PTO mode. The lost data of stream 4 must have arrived
         * through path 1, and the stream stays pinned to path 0. */
        picoquic_stream_head_t* stream = NULL;

        ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, 1000000);
        if (ret == 0 && ((stream = picoquic_find_stream(test_ctx->cnx_server, 4)) == NULL ||
            stream->affinity_path != test_ctx->cnx_server->path[0])) {
            DBG_PRINTF("%s", "Stream 4 is not pinned to server path 0 after the break.");
            ret = -1;
        }
        else if (ret == 0 && (test_ctx->test_finished || test_ctx->cnx_server->path[0]->nb_losses_found == 0)) {
            DBG_PRINTF("%s", "The transfer ended before the break, or server path 0 lost nothing.");
            ret = -1;
        }
        else if (ret == 0 && test_ctx->test_stream[0].r_recv_nb < stream->sent_offset) {
            DBG_PRINTF("Client received %" PRIu64 " bytes of the %" PRIu64 " sent on stream 4.",
                (uint64_t)test_ctx->test_stream[0].r_recv_nb, stream->sent_offset);
            ret = -1;
        }
        else if (ret == 0) {
            /* The application moves the stream away from the broken path.
             * picoquic_set_stream_path_affinity does not wake the connection, so the test wakes it. */
            ret = picoquic_set_stream_path_affinity(test_ctx->cnx_server, 4, UINT64_MAX);
            picoquic_reinsert_by_wake_time(test_ctx->qserver, test_ctx->cnx_server, simulated_time);
        }
    }
    /* For the "backup scenario", wait a small interval, then bring the path # 1 back up
     * For the "tunnel" scenario, do the same but wait 5 seconds and then restore both links.
     */
    if (ret == 0 && (test_id == multipath_test_back0 || test_id == multipath_test_back1 || test_id == multipath_test_tunnel)) {
        uint64_t timeout = (test_id == multipath_test_tunnel)?5000000:1000000;

        ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, timeout);

        if (ret != 0)
        {
            DBG_PRINTF("Wait for %" PRIu64 "us returns %d\n", timeout, ret);
        }
        else if (test_id == multipath_test_back0) {
            multipath_test_set_reachable(test_ctx, 0);
            
            ret = picoquic_probe_new_path(test_ctx->cnx_client, (struct sockaddr*)&test_ctx->server_addr,
                    (struct sockaddr*)&test_ctx->client_addr, simulated_time);
            if (ret != 0) {
                DBG_PRINTF("Create path on default address returns %d\n", ret);
            }
        }
        else {
            if (test_id == multipath_test_tunnel) {
                multipath_test_unkill_links(test_ctx, 0, simulated_time);
            }
            multipath_test_unkill_links(test_ctx, 1, simulated_time);
        }
    }
    /* In the "abandon" scenario, allow for a bit more than 1 second of delay for clearing of paths */
    if (ret == 0 && (test_id == multipath_test_abandon || test_id == multipath_test_nat_abandon ||
        test_id == multipath_test_late_cid_abandon || test_id == multipath_test_late_cid_server_abandon ||
        test_id == multipath_test_late_cid_timeout || test_id == multipath_test_late_cid_challenge_fail ||
        test_id == multipath_test_abandon_unused)) {
        /* The client path of the timeout test has a longer timer, and takes longer to clear */
        uint64_t timeout = (test_id == multipath_test_late_cid_timeout) ? 1700000 : 1100000;

        ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, timeout);

        if (ret != 0)
        {
            DBG_PRINTF("Wait for %" PRIu64 "us returns %d\n", timeout, ret);
        }
    }

    /* In the datagram scenarios, trigger the datagram transmission */
    if (ret == 0 && (test_id == multipath_test_datagram || test_id == multipath_test_dg_af)) {
        ret = multipath_set_datagram_ready(test_ctx, &dg_ctx, test_id);
    }

    /* Perform a final data sending loop, this time to completion  */
    if (ret == 0) { 
        if (test_id == multipath_test_datagram || test_id == multipath_test_dg_af) {
            ret = multipath_datagram_send_loop(test_ctx, &dg_ctx, &loss_mask, &simulated_time);
        }
        else if (!test_ctx->test_finished ||
            !picoquic_is_cnx_backlog_empty(test_ctx->cnx_client) ||
            !picoquic_is_cnx_backlog_empty(test_ctx->cnx_server)){
            ret = tls_api_data_sending_loop(test_ctx, &loss_mask, &simulated_time, 0);
        }

        if (ret != 0)
        {
            DBG_PRINTF("Data sending loop returns %d\n", ret);
        }
    }

    /* In the "socket error on path 0" scenario, the failing path is only removed after the
     * path challenge fails and the demotion delay expires. The transfer may well complete
     * before that, so allow for some delay for the clearing of paths. */
    if (ret == 0 && test_id == multipath_test_break3) {
        uint64_t timeout = 1100000;

        ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, timeout);

        if (ret != 0)
        {
            DBG_PRINTF("Wait for %" PRIu64 "us returns %d\n", timeout, ret);
        }
    }

    if (ret == 0 && test_id == multipath_test_keep_alive) {
        ret = multipath_test_do_keep_alive(test_ctx, &simulated_time);
    }

    /* Check that the transmission succeeded */
    if (ret == 0) {
        ret = tls_api_one_scenario_body_verify(test_ctx, &simulated_time, max_completion_microsec);
    }

    if (ret == 0 && (test_id == multipath_test_basic || test_id == multipath_test_just_one)) {
        if ((ret = multipath_verify_all_cid_available(test_ctx->cnx_client)) != 0) {
            DBG_PRINTF("%s", "Not received all CID from server");
        }
        else if ((ret = multipath_verify_all_cid_available(test_ctx->cnx_server)) != 0) {
            DBG_PRINTF("%s", "Not received all CID from client");
        }
    }

    if (ret == 0 && test_id == multipath_test_fail) {
        if (test_ctx->cnx_client->nb_paths != 1 ||
            (test_ctx->cnx_server != NULL && test_ctx->cnx_server->nb_paths != 1)) {
            DBG_PRINTF("Delete failing path failed, client = %d paths, server = %d paths\n",
                test_ctx->cnx_client->nb_paths,
                (test_ctx->cnx_server == NULL) ? 0 : test_ctx->cnx_server->nb_paths);
            ret = -1;
        }
    }

    if (ret == 0 && test_id == multipath_test_renew) {
        if (test_ctx->cnx_client->path[1]->first_tuple->p_remote_cnxid->sequence == original_r_cid_sequence) {
            DBG_PRINTF("Remote CID on client path 1 is still %" PRIu64 "\n", original_r_cid_sequence);
            ret = -1;
        } else if (test_ctx->cnx_server->path[1]->first_tuple->p_remote_cnxid->sequence == original_r_cid_sequence) {
            DBG_PRINTF("Remote CID on server path 1 is still %" PRIu64 "\n", original_r_cid_sequence);
            ret = -1;
        }
        else if (test_ctx->cnx_server->path[1]->first_tuple->p_local_cnxid->sequence == original_r_cid_sequence) {
            DBG_PRINTF("Local CID on server path 1 is still %" PRIu64 "\n", original_r_cid_sequence);
            ret = -1;
        }
    }

    if (ret == 0 && test_id == multipath_test_rotation) {
        if (test_ctx->cnx_server->nb_crypto_key_rotations == 0) {
            DBG_PRINTF("%s", "No key rotation observed.\n");
            ret = -1;
        }
    }

    if (ret == 0) {
        uint64_t mask = 0;
        for (int i = 0; ret == 0 && i < test_ctx->cnx_client->nb_paths; i++) {
            if (test_ctx->cnx_client->path[i]->unique_path_id > 63) {
                DBG_PRINTF("Path ID[%d] = %" PRIu64 ", too big!", i, test_ctx->cnx_client->path[i]->unique_path_id);
                ret = -1;
            }
            else if ((mask & (1ull << test_ctx->cnx_client->path[i]->unique_path_id)) != 0) {
                DBG_PRINTF("Path ID[%d] = %" PRIu64 ", reuse!", i, test_ctx->cnx_client->path[i]->unique_path_id);
                ret = -1;
            }
            else if (test_ctx->cnx_client->path[i]->first_tuple->p_local_cnxid != NULL && test_ctx->cnx_client->path[i]->unique_path_id !=
                test_ctx->cnx_client->path[i]->first_tuple->p_local_cnxid->path_id) {
                DBG_PRINTF("Path ID[%d] = %" PRIu64 ", vs. local CID path id: %" PRIu64,
                    i, test_ctx->cnx_client->path[i]->unique_path_id,
                    i, test_ctx->cnx_client->path[i]->first_tuple->p_local_cnxid->path_id);
                ret = -1;
            }
        }
    }


    if (ret == 0 && (test_id == multipath_test_nat || test_id == multipath_test_nat_challenge)) {
        /* Check that the path 0 has the new address */
        if (test_ctx->cnx_server->nb_paths < 2 ||
            test_ctx->cnx_client->nb_paths < 2 ||
            test_ctx->cnx_server->path[0]->unique_path_id != 0 ||
            test_ctx->cnx_client->path[0]->unique_path_id != 0 ||
            picoquic_compare_addr((struct sockaddr*)&test_ctx->cnx_server->path[0]->first_tuple->peer_addr,
                (struct sockaddr*)&test_ctx->client_addr_natted) != 0) {
            DBG_PRINTF("%s", "NAT traversal looks wrong.\n");
            ret = -1;
        }
    }

    if (ret == 0 && (test_id == multipath_test_break1 || test_id == multipath_test_break2 || test_id == multipath_test_break3 ||
        test_id == multipath_test_abandon || test_id == multipath_test_nat_abandon || test_id == multipath_test_late_cid_abandon ||
        test_id == multipath_test_late_cid_server_abandon || test_id == multipath_test_late_cid_timeout ||
        test_id == multipath_test_late_cid_challenge_fail ||
        test_id == multipath_test_abandon_unused)) {
        if (test_ctx->cnx_server->nb_paths != 1) {
            DBG_PRINTF("After break, %d paths on server connection.\n", test_ctx->cnx_server->nb_paths);
            ret = -1;
        } else if (test_ctx->cnx_client->nb_paths != 1) {
            DBG_PRINTF("After break, %d paths on client connection.\n", test_ctx->cnx_client->nb_paths);
            ret = -1;
        }
    }

    if (ret == 0 && (test_id == multipath_test_back0 || test_id == multipath_test_back1)) {
        if (test_ctx->cnx_server->nb_paths != 2) {
            DBG_PRINTF("After break and back, %d paths on server connection.\n", test_ctx->cnx_server->nb_paths);
            ret = -1;
        }
        else if (test_ctx->cnx_client->nb_paths != 2) {
            DBG_PRINTF("After break and back, %d paths on client connection.\n", test_ctx->cnx_client->nb_paths);
            ret = -1;
        }
    }

    if (ret == 0 && (test_id == multipath_test_ack_break || test_id == multipath_test_ack_break_c2s) &&
        test_ctx->cnx_server->nb_retransmission_total > 20) {
        /* If the client does not notice that its ACKs are lost, the server repeats data that was received */
        DBG_PRINTF("After ACK path break, %" PRIu64 " retransmissions on server.\n", test_ctx->cnx_server->nb_retransmission_total);
        ret = -1;
    }

    if (ret == 0 && test_id == multipath_test_stream_af) {
        if (test_ctx->cnx_server->nb_paths != 2) {
            DBG_PRINTF("After break and back, %d paths on server connection.\n", test_ctx->cnx_server->nb_paths);
            ret = -1;
        }
        else if (test_ctx->cnx_server->path[0]->delivered < 1400000) {
            DBG_PRINTF("Not enough data delivered on server path 0 (%" PRIu64 ").\n", test_ctx->cnx_server->path[0]->delivered);
            ret = -1;
        }
        else if (test_ctx->cnx_server->path[1]->delivered > 600000) {
            DBG_PRINTF("Too much data delivered on server path 1 (%" PRIu64 ").\n",
                test_ctx->cnx_server->path[1]->delivered);
            ret = -1;
        }
    }

    if (ret == 0 && test_id == multipath_test_stream_af_backup_loss) {
        /* Stream 4 is pinned to the backup path 1, so path 1 must resend its lost data */
        if (test_ctx->cnx_server->nb_paths != 2) {
            DBG_PRINTF("%d paths on server connection.", test_ctx->cnx_server->nb_paths);
            ret = -1;
        }
        else if (test_ctx->cnx_server->path[1]->nb_losses_found == 0) {
            DBG_PRINTF("%s", "No loss on server path 1, nothing to retransmit.");
            ret = -1;
        }
        else if (test_ctx->cnx_server->path[0]->delivered > 50000) {
            DBG_PRINTF("Too much data delivered on server path 0 (%" PRIu64 ").", test_ctx->cnx_server->path[0]->delivered);
            ret = -1;
        }
    }

    if (ret == 0 && test_id == multipath_test_stream_af_repeat) {
        /* Stream 4 is pinned to path 0, so path 0 must resend its lost data */
        if (test_ctx->cnx_server->nb_paths != 2) {
            DBG_PRINTF("%d paths on server connection.", test_ctx->cnx_server->nb_paths);
            ret = -1;
        }
        else if (test_ctx->cnx_server->path[0]->nb_losses_found == 0) {
            DBG_PRINTF("%s", "No loss on server path 0, nothing to retransmit.");
            ret = -1;
        }
        else if (test_ctx->cnx_server->path[1]->delivered > 10000) {
            DBG_PRINTF("Too much data delivered on server path 1 (%" PRIu64 ").", test_ctx->cnx_server->path[1]->delivered);
            ret = -1;
        }
    }

    /* In the datagram scenarios, verify the datagram transmission */
    if (ret == 0 && (test_id == multipath_test_datagram || test_id == multipath_test_dg_af)) {
        ret = multipath_verify_datagram_sent(&dg_ctx, test_id);
    }

    /* In the backup scenario, verify that the flag is set
    * correctly at the server, and that not too much data is
    * sent on backup path.
    */
    if (ret == 0 && (test_id == multipath_test_backup)) {
        if (!test_ctx->cnx_server->path[1]->path_is_backup) {
            DBG_PRINTF("Backup not set on server path 1 (%d).\n", test_ctx->cnx_server->path[1]->path_is_backup);
            ret = -1;
        }
        else if (test_ctx->cnx_server->path[1]->delivered > 50000) {
            DBG_PRINTF("Too much data delivered on server path 1 (%" PRIu64 ").\n", test_ctx->cnx_server->path[1]->delivered);
            ret = -1;
        }
    }

    /* In the stream-affinity-on-backup-path scenario, verify that the path
     * is indeed marked backup, but that stream 4's affinity still routed its
     * data there -- i.e. affinity overrides the backup exclusion instead of
     * the stream stalling forever.
     */
    if (ret == 0 && test_id == multipath_test_stream_af_backup) {
        if (!test_ctx->cnx_server->path[1]->path_is_backup) {
            DBG_PRINTF("Backup not set on server path 1 (%d).\n", test_ctx->cnx_server->path[1]->path_is_backup);
            ret = -1;
        }
        else if (test_ctx->cnx_server->path[1]->delivered < 900000) {
            DBG_PRINTF("Not enough data delivered on backup-but-affinity server path 1 (%" PRIu64 ").\n",
                test_ctx->cnx_server->path[1]->delivered);
            ret = -1;
        }
        else if (test_ctx->cnx_server->path[1]->delivered > 1100000) {
            /* Stream 4 (affinity-pinned) carries ~1MB. Stream 8 is NOT pinned and should
             * stay off the backup path entirely -- if it leaked onto path 1 too, delivered
             * would be closer to 2MB than 1MB. */
            DBG_PRINTF("Too much data delivered on backup-but-affinity server path 1 (%" PRIu64 "), non-affinity stream may have leaked onto it.\n",
                test_ctx->cnx_server->path[1]->delivered);
            ret = -1;
        }
    }

    if (ret == 0 && test_id == multipath_test_discovery) {
        if (test_ctx->nb_address_observed < 2) {
            DBG_PRINTF("Got % addresses observed", test_ctx->nb_address_observed);
            ret = -1;
        }
        for (int p = 0; p < 2; p++) {
            if (picoquic_compare_addr(
                (struct sockaddr*)&test_ctx->cnx_client->path[p]->first_tuple->local_addr,
                (struct sockaddr*)&test_ctx->cnx_client->path[p]->first_tuple->observed_addr) != 0) {
                char text1[256];
                char text2[256];

                DBG_PRINTF("Path %d, Local: %s, observed: %s", p,
                    picoquic_addr_text((struct sockaddr*)&test_ctx->cnx_client->path[p]->first_tuple->local_addr, text1, sizeof(text1)),
                    picoquic_addr_text((struct sockaddr*)&test_ctx->cnx_client->path[p]->first_tuple->observed_addr, text2, sizeof(text2)));
                ret = -1;
            }
        }
    }

    if (test_id == multipath_test_break_both) {
        /* exception: this test is supposed to fail, because both links
        * are unreachable. */
        if (ret == 0) {
            ret = -1;
        }
        else {
            ret = 0;
        }
    }
    /* Delete the context */
    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }

    /* Check the multipath event logs if collected. */
    if (ret == 0 && (test_id == multipath_test_callback || test_id == multipath_test_quality || test_id == multipath_test_quality_server)) {
        ret = multipath_verify_callbacks(test_id);
    }

    return ret;
}

/* Basic multipath test. Set up two links in parallel, verify that both are used and that
 * the overall transmission is shorter than if only one link was used.
 */

int multipath_basic_test(void)
{
    uint64_t max_completion_microsec = 1060000;

    return multipath_test_one(max_completion_microsec, multipath_test_basic);
}

/* Multipath fail test. Same as basic, but the multipath setup is expected to fail.
*/

int multipath_fail_test(void)
{
    uint64_t max_completion_microsec = 2000000;

    return multipath_test_one(max_completion_microsec, multipath_test_fail);
}

/* Multipath abandon path 1. Same as basic, but abandon a path before it is
* even established. And then repeat a cycle of abandon path / wait for
* new CID to make sure that the peer properly provisions new CID. And then
* create a path for real and use it.
*/

int multipath_ab1_test(void)
{
    uint64_t max_completion_microsec = 3000000;

    return multipath_test_one(max_completion_microsec, multipath_test_ab1);
}

/* Drop first multipath test. Set up two links in parallel, start using them, then
 * drop the first one of them. Check that the transmission succeeds.
 */

int multipath_drop_first_test(void)
{
    uint64_t max_completion_microsec = 1490000;

    return multipath_test_one(max_completion_microsec, multipath_test_drop_first);
}

/* Drop second multipath test. Set up two links in parallel, start using them, then
 * drop the second one of them. Check that the transmission succeeds.
 */

int multipath_drop_second_test(void)
{
    uint64_t max_completion_microsec = 1350000;

    return multipath_test_one(max_completion_microsec, multipath_test_drop_second);
}

/* Same as drop first, but only the client to server direction of path 0 fails. */
int multipath_drop_first_c2s_test(void)
{
    uint64_t max_completion_microsec = 1060000;

    return multipath_test_one(max_completion_microsec, multipath_test_drop_first_c2s);
}

/* Same as drop first, but only the server to client direction of path 0 fails. */
int multipath_drop_first_s2c_test(void)
{
    uint64_t max_completion_microsec = 1300000;

    return multipath_test_one(max_completion_microsec, multipath_test_drop_first_s2c);
}

/* Simulate the combination of a satellite link and a low latency low bandwidth
 * terrestrial link
 */
int multipath_sat_plus_test(void)
{
    uint64_t max_completion_microsec = 10000000;

    return  multipath_test_one(max_completion_microsec, multipath_test_sat_plus);
}

/* Test the renewal of the connection ID on a path
 */
int multipath_renew_test(void)
{
    uint64_t max_completion_microsec = 3000000;

    return  multipath_test_one(max_completion_microsec, multipath_test_renew);
}

/* Test key rotation in a multipath setup
 */
int multipath_rotation_test(void)
{
    uint64_t max_completion_microsec = 3000000;

    return  multipath_test_one(max_completion_microsec, multipath_test_rotation);
}

/* Test nat traversal in a multipath setup */
int multipath_nat_test(void)
{
    uint64_t max_completion_microsec = 3000000;

    return  multipath_test_one(max_completion_microsec, multipath_test_nat);
}

int multipath_nat_challenge_test(void)
{
    uint64_t max_completion_microsec = 3000000;

    return  multipath_test_one(max_completion_microsec, multipath_test_nat_challenge);
}


/* Test that breaking paths are removed after some time
 */
int multipath_break1_test(void)
{
    uint64_t max_completion_microsec = 10800000;

    return  multipath_test_one(max_completion_microsec, multipath_test_break1);
}

/* Test reaction to socket error on second path
 */
int multipath_socket_error_test(void)
{
    uint64_t max_completion_microsec = 11100000;

    return  multipath_test_one(max_completion_microsec, multipath_test_break2);
}

/* Test reaction to socket error on first path
 */
int multipath_socket0_error_test(void)
{
    uint64_t max_completion_microsec = 10900000;

    return  multipath_test_one(max_completion_microsec, multipath_test_break3);
}

/* After a socket error on a path, picoquic starts a new challenge on that path and
 * keeps the connection. With demote_path1_first, path 1 is demoted and the error hits path 0.
 * With reprobe_path1, a new path 2 reuses the addresses of the demoted path 1: the error hits path 2, never path 1. */
static int multipath_unreachable_one(int demote_path1_first, int reprobe_path1)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t time_out;
    int was_active = 0;
    int target = (reprobe_path1) ? 2 : ((demote_path1_first) ? 0 : 1);
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_connection_id_t initial_cid = { {0x1b, 0x11, 0xd2, 4, 5, 6, 7, 8}, 8 };
    picoquic_tp_t server_parameters;
    int ret;

    initial_cid.id[3] = (uint8_t)(demote_path1_first + reprobe_path1);
    ret = tls_api_init_ctx_ex2(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid,
        8, 0, 0, 0);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    if (ret == 0) {
        multipath_init_params(&server_parameters, 0);
        picoquic_set_default_tp(test_ctx->qserver, &server_parameters);
        test_ctx->cnx_client->local_parameters.initial_max_path_id = 3;
        picoquic_start_client_cnx(test_ctx->cnx_client);
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 2 * test_ctx->s_to_c_link->microsec_latency, &simulated_time);
    }

    if (ret == 0) {
        ret = wait_client_connection_ready(test_ctx, &simulated_time);
    }

    if (ret == 0) {
        ret = multipath_test_add_links(test_ctx, 0);
    }

    if (ret == 0) {
        ret = picoquic_probe_new_path(test_ctx->cnx_client, (struct sockaddr*)&test_ctx->server_addr,
            (struct sockaddr*)&test_ctx->client_addr_2, simulated_time);
    }

    if (ret == 0) {
        ret = wait_multipath_ready(test_ctx, &simulated_time);
    }

    if (ret == 0) {
        picoquic_cnx_t* cnx = test_ctx->cnx_client;

        if (demote_path1_first) {
            ret = picoquic_abandon_path(cnx, cnx->path[1]->unique_path_id, 0, simulated_time);
            picoquic_demote_requested_paths(cnx, simulated_time);
            if (ret == 0 && (!cnx->path[1]->path_is_demoted || cnx->path[1]->first_tuple->p_remote_cnxid != NULL)) {
                DBG_PRINTF("%s", "Path 1 was not demoted before the socket error");
                ret = -1;
            }
            if (ret == 0) {
                /* A socket error on a demoted path does not start a challenge */
                picoquic_notify_destination_unreachable(cnx, simulated_time,
                    (struct sockaddr*)&cnx->path[1]->first_tuple->peer_addr,
                    (struct sockaddr*)&cnx->path[1]->first_tuple->local_addr, 0, 0);
                if (!cnx->path[1]->first_tuple->challenge_verified) {
                    DBG_PRINTF("%s", "Demoted path 1 was challenged after the socket error");
                    ret = -1;
                }
            }
        }
        if (ret == 0 && reprobe_path1) {
            /* Validate a new path on the addresses of path 1, before path 1 is deleted */
            ret = picoquic_probe_new_path(cnx, (struct sockaddr*)&test_ctx->server_addr,
                (struct sockaddr*)&test_ctx->client_addr_2, simulated_time);
            time_out = simulated_time + 2000000;
            while (ret == 0 && simulated_time < time_out && cnx->nb_paths == 3 &&
                !cnx->path[target]->first_tuple->challenge_verified) {
                ret = tls_api_one_sim_round(test_ctx, &simulated_time, time_out, &was_active);
            }
            if (ret == 0 && (cnx->nb_paths != 3 || !cnx->path[1]->path_is_demoted ||
                !cnx->path[target]->first_tuple->challenge_verified)) {
                DBG_PRINTF("New path was not verified before path 1 was deleted, nb paths %d", cnx->nb_paths);
                ret = -1;
            }
        }
        if (ret == 0) {
            picoquic_notify_destination_unreachable(cnx, simulated_time,
                (struct sockaddr*)&cnx->path[target]->first_tuple->peer_addr,
                (struct sockaddr*)&cnx->path[target]->first_tuple->local_addr, 0, 0);
        }
        if (ret == 0 && (cnx->cnx_state != picoquic_state_ready || cnx->path[target]->path_is_demoted ||
            !cnx->path[target]->first_tuple->challenge_required ||
            cnx->path[target]->first_tuple->challenge_verified)) {
            DBG_PRINTF("Path %d was not challenged after the socket error, state %d, demoted %d",
                target, cnx->cnx_state, cnx->path[target]->path_is_demoted);
            ret = -1;
        }
        if (ret == 0 && reprobe_path1 && !cnx->path[1]->first_tuple->challenge_verified) {
            DBG_PRINTF("%s", "Demoted path 1 was also challenged after the socket error");
            ret = -1;
        }
    }

    /* The links work, so the challenge succeeds and the connection continues */
    time_out = simulated_time + 2000000;
    while (ret == 0 && simulated_time < time_out &&
        test_ctx->cnx_client->cnx_state == picoquic_state_ready && test_ctx->cnx_client->nb_paths > target &&
        !test_ctx->cnx_client->path[target]->first_tuple->challenge_verified) {
        ret = tls_api_one_sim_round(test_ctx, &simulated_time, time_out, &was_active);
    }

    if (ret == 0 && (test_ctx->cnx_client->cnx_state != picoquic_state_ready || test_ctx->cnx_client->nb_paths <= target ||
        !test_ctx->cnx_client->path[target]->first_tuple->challenge_verified)) {
        DBG_PRINTF("Path %d was not verified after the socket error, state %d, error 0x%" PRIx64,
            target, test_ctx->cnx_client->cnx_state, test_ctx->cnx_client->local_error);
        ret = -1;
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }

    return ret;
}

/* The client abandons the path on which a packet is being prepared, from the callback raised by that preparation.
 * The path must be demoted soon after that, and the connection must continue on the other path. */
typedef enum {
    multipath_abandon_cb_stream = 0, /* prepare_to_send, data is provided */
    multipath_abandon_cb_no_data, /* prepare_to_send, no data is provided */
    multipath_abandon_cb_datagram, /* prepare_datagram */
    multipath_abandon_cb_lost, /* datagram_lost, detected by timer, the callback may not cause a packet to be sent */
    multipath_abandon_cb_max
} multipath_abandon_cb_enum;

typedef struct st_multipath_abandon_cb_ctx_t {
    multipath_abandon_cb_enum mode;
    int is_abandoned;
    uint64_t path_id;
    uint64_t abandon_time;
    int nb_prepared_after;
    int nb_errors;
} multipath_abandon_cb_ctx_t;

static int multipath_abandon_test_callback(picoquic_cnx_t* cnx,
    uint64_t stream_id, uint8_t* bytes, size_t length,
    picoquic_call_back_event_t fin_or_event, void* callback_ctx, void* UNUSED(stream_ctx))
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(stream_ctx);
#endif
    multipath_abandon_cb_ctx_t* cb_ctx = (multipath_abandon_cb_ctx_t*)callback_ctx;
    int is_target = 0;
    uint8_t* buffer = NULL;

    if (cb_ctx != NULL) {
        switch (fin_or_event) {
        case picoquic_callback_prepare_to_send:
            is_target = (cb_ctx->mode == multipath_abandon_cb_stream || cb_ctx->mode == multipath_abandon_cb_no_data);
            cb_ctx->nb_prepared_after += cb_ctx->is_abandoned;
            if (cb_ctx->mode == multipath_abandon_cb_no_data) {
                (void)picoquic_provide_stream_data_buffer(bytes, 0, 0, 0);
            }
            else {
                buffer = picoquic_provide_stream_data_buffer(bytes, length, 0, 1);
            }
            break;
        case picoquic_callback_prepare_datagram:
            is_target = (cb_ctx->mode == multipath_abandon_cb_datagram);
            cb_ctx->nb_prepared_after += cb_ctx->is_abandoned;
            length = (length > 100) ? 100 : length;
            buffer = picoquic_provide_datagram_buffer_ex(bytes, length, picoquic_datagram_active_any_path);
            break;
        case picoquic_callback_datagram_lost:
            is_target = (cb_ctx->mode == multipath_abandon_cb_lost);
            break;
        default:
            break;
        }
        if (buffer != NULL) {
            memset(buffer, 0xAA, length);
        }
        if (is_target && !cb_ctx->is_abandoned) {
            /* The stream is pinned to path 1, the datagram callback carries the path ID */
            cb_ctx->path_id = (fin_or_event == picoquic_callback_prepare_to_send) ? 1 :
                ((fin_or_event == picoquic_callback_prepare_datagram) ? stream_id : cnx->path[cnx->last_path_polled]->unique_path_id);
            cb_ctx->is_abandoned = 1;
            cb_ctx->abandon_time = picoquic_get_quic_time(cnx->quic);
            if (picoquic_abandon_path(cnx, cb_ctx->path_id, 0, cb_ctx->abandon_time) != 0 ||
                picoquic_abandon_path(cnx, 1 - cb_ctx->path_id, 0, cb_ctx->abandon_time) != PICOQUIC_ERROR_PATH_LAST_REMAINING) {
                cb_ctx->nb_errors++;
            }
        }
    }
    return 0;
}

static int multipath_abandon_callback_one(multipath_abandon_cb_enum mode)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t time_out;
    int was_active = 0;
    int path_index = -1;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_connection_id_t initial_cid = { {0x1b, 0x11, 0xab, 4, 5, 6, 7, 8}, 8 };
    picoquic_tp_t server_parameters;
    multipath_abandon_cb_ctx_t cb_ctx = { 0 };
    int ret;

    cb_ctx.mode = mode;
    initial_cid.id[3] = (uint8_t)mode;
    ret = tls_api_init_ctx_ex2(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid,
        8, 0, 0, 0);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    if (ret == 0) {
        multipath_init_params(&server_parameters, 0);
        server_parameters.max_datagram_frame_size = PICOQUIC_MAX_PACKET_SIZE;
        picoquic_set_default_tp(test_ctx->qserver, &server_parameters);
        test_ctx->cnx_client->local_parameters.initial_max_path_id = 3;
        test_ctx->cnx_client->local_parameters.max_datagram_frame_size = PICOQUIC_MAX_PACKET_SIZE;
        picoquic_enable_path_callbacks(test_ctx->cnx_client, 1);
        picoquic_start_client_cnx(test_ctx->cnx_client);
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 2 * test_ctx->s_to_c_link->microsec_latency, &simulated_time);
    }

    if (ret == 0) {
        ret = wait_client_connection_ready(test_ctx, &simulated_time);
    }

    if (ret == 0) {
        ret = multipath_test_add_links(test_ctx, 0);
    }

    if (ret == 0) {
        ret = picoquic_probe_new_path(test_ctx->cnx_client, (struct sockaddr*)&test_ctx->server_addr,
            (struct sockaddr*)&test_ctx->client_addr_2, simulated_time);
    }

    if (ret == 0) {
        ret = wait_multipath_ready(test_ctx, &simulated_time);
    }

    if (ret == 0) {
        picoquic_set_callback(test_ctx->cnx_server, multipath_abandon_test_callback, NULL);
        picoquic_set_callback(test_ctx->cnx_client, multipath_abandon_test_callback, &cb_ctx);
        /* Wait until the connection is idle, so only the abandon can cause the next packet */
        ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, 1000000);
    }

    if (ret == 0) {
        if (mode == multipath_abandon_cb_stream || mode == multipath_abandon_cb_no_data) {
            uint64_t stream_id = picoquic_get_next_local_stream_id(test_ctx->cnx_client, 0);
            ret = picoquic_mark_active_stream(test_ctx->cnx_client, stream_id, 1, NULL);
            if (ret == 0) {
                ret = picoquic_set_stream_path_affinity(test_ctx->cnx_client, stream_id, 1);
            }
        }
        else {
            ret = picoquic_mark_datagram_ready(test_ctx->cnx_client, 1);
        }
    }

    if (ret == 0 && mode == multipath_abandon_cb_lost) {
        /* Send some datagrams, then lose all packets, so the losses are found by timer while preparing packets */
        ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, 50000);
        loss_mask = UINT64_MAX;
    }

    time_out = simulated_time + 2000000;
    while (ret == 0 && !cb_ctx.is_abandoned && simulated_time < time_out) {
        ret = tls_api_one_sim_round(test_ctx, &simulated_time, time_out, &was_active);
    }
    loss_mask = 0;

    /* The path is demoted at once, even if no packet was sent after the callback */
    if (ret == 0) {
        ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, 1000);
    }
    if (ret == 0) {
        path_index = picoquic_find_path_by_unique_id(test_ctx->cnx_client, cb_ctx.path_id);
        if (!cb_ctx.is_abandoned || cb_ctx.nb_errors != 0 ||
            (path_index >= 0 && !test_ctx->cnx_client->path[path_index]->path_is_demoted)) {
            DBG_PRINTF("Mode %d, abandoned %d, %d errors, path %" PRIu64 " was not demoted", mode,
                cb_ctx.is_abandoned, cb_ctx.nb_errors, cb_ctx.path_id);
            ret = -1;
        }
    }

    /* The peer gets the PATH_ABANDON, and the client keeps sending */
    if (ret == 0) {
        cb_ctx.nb_prepared_after = 0;
        ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, 1000000);
    }
    if (ret == 0) {
        path_index = picoquic_find_path_by_unique_id(test_ctx->cnx_server, cb_ctx.path_id);
        if (test_ctx->cnx_client->cnx_state != picoquic_state_ready ||
            test_ctx->cnx_server->cnx_state != picoquic_state_ready ||
            (path_index >= 0 && !test_ctx->cnx_server->path[path_index]->path_abandon_received) ||
            (mode != multipath_abandon_cb_no_data && cb_ctx.nb_prepared_after == 0)) {
            DBG_PRINTF("Mode %d, client state %d, server state %d, path index %d, prepared %d", mode,
                test_ctx->cnx_client->cnx_state, test_ctx->cnx_server->cnx_state, path_index, cb_ctx.nb_prepared_after);
            ret = -1;
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }

    return ret;
}

int multipath_abandon_callback_test(void)
{
    int ret = 0;

    for (int mode = 0; ret == 0 && mode < (int)multipath_abandon_cb_max; mode++) {
        ret = multipath_abandon_callback_one((multipath_abandon_cb_enum)mode);
        if (ret != 0) {
            DBG_PRINTF("Abandon from callback fails in mode %d", mode);
        }
    }

    return ret;
}

/* The peer abandons a path that the application just abandoned: the other path still works, no error. */
int multipath_abandon_both_ends_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_tp_t server_parameters;
    uint8_t frame[2] = { 1, 0 }; /* path ID and reason, the frame type is already skipped */
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    if (ret == 0) {
        multipath_init_params(&server_parameters, 0);
        picoquic_set_default_tp(test_ctx->qserver, &server_parameters);
        test_ctx->cnx_client->local_parameters.initial_max_path_id = 3;
        (void)picoquic_start_client_cnx(test_ctx->cnx_client);
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 2 * test_ctx->s_to_c_link->microsec_latency, &simulated_time);
    }

    if (ret == 0) {
        ret = wait_client_connection_ready(test_ctx, &simulated_time);
    }

    if (ret == 0) {
        ret = multipath_test_add_links(test_ctx, 0);
    }

    if (ret == 0) {
        ret = picoquic_probe_new_path(test_ctx->cnx_client, (struct sockaddr*)&test_ctx->server_addr,
            (struct sockaddr*)&test_ctx->client_addr_2, simulated_time);
    }

    if (ret == 0) {
        ret = wait_multipath_ready(test_ctx, &simulated_time);
    }

    if (ret == 0 &&
        (picoquic_abandon_path(test_ctx->cnx_client, 1, 0, simulated_time) != 0 ||
            picoquic_decode_path_abandon_frame(frame, frame + sizeof(frame), test_ctx->cnx_client, simulated_time) == NULL ||
            tls_api_wait_for_timeout(test_ctx, &simulated_time, 500000) != 0 ||
            test_ctx->cnx_client->cnx_state != picoquic_state_ready ||
            test_ctx->cnx_server->cnx_state != picoquic_state_ready)) {
        DBG_PRINTF("Path 1 abandoned by both ends, client state %d", test_ctx->cnx_client->cnx_state);
        ret = -1;
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }

    return ret;
}

/* The application probes a new path when told that the abandoned path is deleted: the new path must be kept. */
typedef struct st_multipath_probe_cb_ctx_t {
    picoquic_test_tls_api_ctx_t* test_ctx;
    int nb_deleted;
    int probe_ret;
} multipath_probe_cb_ctx_t;

static int multipath_probe_on_deleted_callback(picoquic_cnx_t* cnx,
    uint64_t UNUSED(stream_id), uint8_t* UNUSED(bytes), size_t UNUSED(length),
    picoquic_call_back_event_t fin_or_event, void* callback_ctx, void* UNUSED(stream_ctx))
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(stream_id);
    UNREFERENCED_PARAMETER(bytes);
    UNREFERENCED_PARAMETER(length);
    UNREFERENCED_PARAMETER(stream_ctx);
#endif
    multipath_probe_cb_ctx_t* cb_ctx = (multipath_probe_cb_ctx_t*)callback_ctx;

    if (fin_or_event == picoquic_callback_path_deleted) {
        cb_ctx->nb_deleted++;
        if (cb_ctx->nb_deleted == 1) {
            cb_ctx->probe_ret = picoquic_probe_new_path(cnx, (struct sockaddr*)&cb_ctx->test_ctx->server_addr,
                (struct sockaddr*)&cb_ctx->test_ctx->client_addr_2, picoquic_get_quic_time(cnx->quic));
        }
    }
    return 0;
}

int multipath_probe_on_deleted_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_tp_t server_parameters;
    multipath_probe_cb_ctx_t cb_ctx = { NULL, 0, -1 };
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    if (ret == 0) {
        multipath_init_params(&server_parameters, 0);
        picoquic_set_default_tp(test_ctx->qserver, &server_parameters);
        test_ctx->cnx_client->local_parameters.initial_max_path_id = 3;
        picoquic_enable_path_callbacks(test_ctx->cnx_client, 1);
        (void)picoquic_start_client_cnx(test_ctx->cnx_client);
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 2 * test_ctx->s_to_c_link->microsec_latency, &simulated_time);
    }

    if (ret == 0) {
        ret = wait_client_connection_ready(test_ctx, &simulated_time);
    }

    if (ret == 0) {
        ret = multipath_test_add_links(test_ctx, 0);
    }

    if (ret == 0) {
        ret = picoquic_probe_new_path(test_ctx->cnx_client, (struct sockaddr*)&test_ctx->server_addr,
            (struct sockaddr*)&test_ctx->client_addr_2, simulated_time);
    }

    if (ret == 0) {
        ret = wait_multipath_ready(test_ctx, &simulated_time);
    }

    if (ret == 0) {
        cb_ctx.test_ctx = test_ctx;
        picoquic_set_callback(test_ctx->cnx_client, multipath_probe_on_deleted_callback, &cb_ctx);
        ret = picoquic_abandon_path(test_ctx->cnx_client, 1, 0, simulated_time);
    }

    if (ret == 0) {
        ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, 2000000);
    }

    if (ret == 0 && (cb_ctx.nb_deleted != 1 || cb_ctx.probe_ret != 0 || test_ctx->cnx_client->nb_paths != 2 ||
        !test_ctx->cnx_client->path[1]->first_tuple->challenge_verified ||
        test_ctx->cnx_client->path[1]->path_is_demoted)) {
        DBG_PRINTF("Path probed on deletion was not kept: %d deleted, probe returns %d, %d paths", cb_ctx.nb_deleted,
            cb_ctx.probe_ret, test_ctx->cnx_client->nb_paths);
        ret = -1;
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }

    return ret;
}

int multipath_unreachable_test(void)
{
    return multipath_unreachable_one(0, 0);
}

int multipath_unreachable_last_test(void)
{
    return multipath_unreachable_one(1, 0);
}

int multipath_unreachable_reprobe_test(void)
{
    return multipath_unreachable_one(1, 1);
}

/* The server pins a stream to a path, and only subscribes to the updates of that path.
 * It learns that the path stops working, then moves the stream, abandons the path, or waits until it works again. */
#define MULTIPATH_TIMEOUT_REACT 2

typedef enum {
    multipath_timeout_wait = 0,
    multipath_timeout_move,
    multipath_timeout_abandon,
    multipath_timeout_abandon_on_quality /* Abandon at the first update after the break, whatever its cause */
} multipath_timeout_action_enum;

typedef struct st_multipath_timeout_ctx_t {
    multipath_timeout_action_enum action;
    uint64_t path_id;
    int is_broken;
    int is_abandoned;
    int nb_calls;
    int nb_errors;
    uint64_t nb_timeouts;
    uint64_t max_timeouts;
} multipath_timeout_ctx_t;

static void multipath_timeout_quality_fn(picoquic_cnx_t* cnx, uint64_t unique_path_id, void* app_path_ctx, void* path_quality_ctx)
{
    multipath_timeout_ctx_t* timeout_ctx = (multipath_timeout_ctx_t*)path_quality_ctx;
    picoquic_path_quality_t quality = { 0 };

    timeout_ctx->nb_calls++;
    if (unique_path_id != timeout_ctx->path_id || app_path_ctx != path_quality_ctx ||
        picoquic_get_path_quality(cnx, unique_path_id, &quality) != 0 ||
        (quality.nb_timeouts == timeout_ctx->nb_timeouts && timeout_ctx->action != multipath_timeout_abandon_on_quality)) {
        DBG_PRINTF("Unexpected quality update, path %" PRIu64 ", timeouts %" PRIu64, unique_path_id, quality.nb_timeouts);
        timeout_ctx->nb_errors++;
    }
    timeout_ctx->nb_timeouts = quality.nb_timeouts;
    if (quality.nb_timeouts > timeout_ctx->max_timeouts) {
        timeout_ctx->max_timeouts = quality.nb_timeouts;
    }
    if (timeout_ctx->action == multipath_timeout_abandon_on_quality) {
        if (timeout_ctx->is_broken && !timeout_ctx->is_abandoned) {
            timeout_ctx->is_abandoned = 1;
            if (picoquic_abandon_path(cnx, unique_path_id, 0, picoquic_get_quic_time(cnx->quic)) != 0) {
                timeout_ctx->nb_errors++;
            }
        }
    }
    else if (quality.nb_timeouts == MULTIPATH_TIMEOUT_REACT) {
        if ((timeout_ctx->action == multipath_timeout_move && picoquic_set_stream_path_affinity(cnx, 4, 0) != 0) ||
            (timeout_ctx->action == multipath_timeout_abandon &&
                picoquic_abandon_path(cnx, unique_path_id, 0, picoquic_get_quic_time(cnx->quic)) != 0)) {
            timeout_ctx->nb_errors++;
        }
    }
}

static int multipath_timeout_one(multipath_timeout_action_enum action, uint64_t max_completion_microsec)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t time_out;
    int was_active = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_connection_id_t initial_cid = { {0x1b, 0x11, 0x70, 4, 5, 6, 7, 8}, 8 };
    picoquic_tp_t server_parameters;
    multipath_timeout_ctx_t timeout_ctx = { 0 };
    uint64_t pacing_rate_delta = (action == multipath_timeout_abandon_on_quality) ? 0x10000 : UINT64_MAX;
    uint64_t rtt_delta = (action == multipath_timeout_abandon_on_quality) ? 0x1000 : UINT64_MAX;
    int ret;

    /* If path 0 breaks, the timeout is detected while preparing a packet for that same path */
    timeout_ctx.path_id = (action == multipath_timeout_abandon_on_quality) ? 0 : 1;
    timeout_ctx.action = action;
    initial_cid.id[3] = (uint8_t)action;
    ret = tls_api_init_ctx_ex2(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid,
        8, 0, 0, 0);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    if (ret == 0) {
        multipath_init_params(&server_parameters, 0);
        picoquic_set_default_tp(test_ctx->qserver, &server_parameters);
        test_ctx->cnx_client->local_parameters.initial_max_path_id = 3;
        picoquic_start_client_cnx(test_ctx->cnx_client);
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 2 * test_ctx->s_to_c_link->microsec_latency, &simulated_time);
    }

    if (ret == 0) {
        ret = wait_client_connection_ready(test_ctx, &simulated_time);
    }

    if (ret == 0) {
        ret = multipath_test_add_links(test_ctx, 0);
    }

    if (ret == 0) {
        ret = picoquic_probe_new_path(test_ctx->cnx_client, (struct sockaddr*)&test_ctx->server_addr,
            (struct sockaddr*)&test_ctx->client_addr_2, simulated_time);
    }

    if (ret == 0) {
        ret = wait_multipath_ready(test_ctx, &simulated_time);
    }

    if (ret == 0) {
        ret = test_api_init_send_recv_scenario(test_ctx, test_scenario_multipath_af_single, sizeof(test_scenario_multipath_af_single));
    }

    /* When the request reaches the server, pin the response to the path that will break */
    for (int i = 0; ret == 0 && i < 100 && picoquic_find_stream(test_ctx->cnx_server, 4) == NULL; i++) {
        ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, 1000);
    }

    if (ret == 0) {
        test_ctx->path_quality_fn = multipath_timeout_quality_fn;
        test_ctx->path_quality_ctx = &timeout_ctx;
        if (picoquic_set_stream_path_affinity(test_ctx->cnx_server, 4, timeout_ctx.path_id) != 0 ||
            picoquic_set_app_path_ctx(test_ctx->cnx_server, timeout_ctx.path_id, &timeout_ctx) != 0 ||
            picoquic_subscribe_to_quality_update_per_path(test_ctx->cnx_server, timeout_ctx.path_id, pacing_rate_delta, rtt_delta) != 0) {
            DBG_PRINTF("%s", "Cannot pin stream 4, or subscribe to the path");
            ret = -1;
        }
    }

    /* While both paths work, the server is only called if it asked for rate and RTT updates */
    if (ret == 0) {
        ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, 200000);
        if (ret == 0 && ((timeout_ctx.nb_calls != 0) != (action == multipath_timeout_abandon_on_quality) || test_ctx->test_finished)) {
            DBG_PRINTF("Before the break, %d quality updates, finished: %d", timeout_ctx.nb_calls, test_ctx->test_finished);
            ret = -1;
        }
    }

    if (ret == 0) {
        multipath_test_kill_links(test_ctx, (int)timeout_ctx.path_id);
        timeout_ctx.is_broken = 1;
        time_out = simulated_time + 3000000;
        while (ret == 0 && simulated_time < time_out && timeout_ctx.max_timeouts < MULTIPATH_TIMEOUT_REACT && !timeout_ctx.is_abandoned) {
            ret = tls_api_one_sim_round(test_ctx, &simulated_time, time_out, &was_active);
        }
        if (ret == 0 && timeout_ctx.nb_timeouts != MULTIPATH_TIMEOUT_REACT && !timeout_ctx.is_abandoned) {
            DBG_PRINTF("After the break, %" PRIu64 " timeouts signalled", timeout_ctx.nb_timeouts);
            ret = -1;
        }
    }

    if (ret == 0 && action == multipath_timeout_wait) {
        multipath_test_unkill_links(test_ctx, 1, simulated_time);
        time_out = simulated_time + 3000000;
        while (ret == 0 && simulated_time < time_out && timeout_ctx.nb_timeouts != 0) {
            ret = tls_api_one_sim_round(test_ctx, &simulated_time, time_out, &was_active);
        }
        if (ret == 0 && timeout_ctx.nb_timeouts != 0) {
            DBG_PRINTF("Path 1 works again, but %" PRIu64 " timeouts signalled", timeout_ctx.nb_timeouts);
            ret = -1;
        }
    }

    if (ret == 0) {
        ret = tls_api_data_sending_loop(test_ctx, &loss_mask, &simulated_time, 0);
    }

    if (ret == 0) {
        ret = tls_api_one_scenario_body_verify(test_ctx, &simulated_time, max_completion_microsec);
    }

    if (ret == 0 && timeout_ctx.nb_errors != 0) {
        DBG_PRINTF("%d unexpected quality updates out of %d", timeout_ctx.nb_errors, timeout_ctx.nb_calls);
        ret = -1;
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }

    return ret;
}

int multipath_timeout_move_test(void)
{
    return multipath_timeout_one(multipath_timeout_move, 1200000);
}

int multipath_timeout_recover_test(void)
{
    return multipath_timeout_one(multipath_timeout_wait, 1350000);
}

int multipath_timeout_abandon_test(void)
{
    return multipath_timeout_one(multipath_timeout_abandon, 1350000);
}

int multipath_quality_abandon_test(void)
{
    return multipath_timeout_one(multipath_timeout_abandon_on_quality, 1350000);
}

/* Changes of rate or RTT only set a flag. The application is called later, by picoquic_signal_quality_changes. */
typedef struct st_quality_signal_ctx_t {
    int nb_pacing;
    int nb_quality;
} quality_signal_ctx_t;

static int quality_signal_callback(picoquic_cnx_t* UNUSED(cnx), uint64_t UNUSED(stream_id), uint8_t* UNUSED(bytes), size_t UNUSED(length),
    picoquic_call_back_event_t fin_or_event, void* callback_ctx, void* UNUSED(v_stream_ctx))
{
    quality_signal_ctx_t* signal_ctx = (quality_signal_ctx_t*)callback_ctx;

    if (fin_or_event == picoquic_callback_pacing_changed) {
        signal_ctx->nb_pacing++;
    }
    else if (fin_or_event == picoquic_callback_path_quality_changed) {
        signal_ctx->nb_quality++;
    }
    return 0;
}

static int quality_signal_check(picoquic_cnx_t* cnx, quality_signal_ctx_t* signal_ctx, char const* cause, int nb_pacing, int nb_quality)
{
    int ret = 0;
    int nb_direct = signal_ctx->nb_pacing + signal_ctx->nb_quality;

    /* At most one event per call */
    for (int i = 0; i < nb_pacing + nb_quality; i++) {
        if (!cnx->is_quality_signal_needed || !picoquic_signal_quality_changes(cnx)) {
            ret = -1;
        }
    }
    if (ret != 0 || nb_direct != 0 || picoquic_signal_quality_changes(cnx) || cnx->is_quality_signal_needed ||
        signal_ctx->nb_pacing != nb_pacing || signal_ctx->nb_quality != nb_quality) {
        DBG_PRINTF("After %s: %d direct calls, %d pacing events, %d quality events", cause, nb_direct,
            signal_ctx->nb_pacing, signal_ctx->nb_quality);
        ret = -1;
    }
    signal_ctx->nb_pacing = 0;
    signal_ctx->nb_quality = 0;
    return ret;
}

int quality_signal_test(void)
{
    uint64_t simulated_time = 1000000;
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = NULL;
    quality_signal_ctx_t signal_ctx = { 0 };
    int ret = picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time);

    if (ret == 0) {
        picoquic_set_callback(cnx, quality_signal_callback, &signal_ctx);
        picoquic_subscribe_pacing_rate_updates(cnx, 0x8000, 0x10000);
        picoquic_subscribe_to_quality_update(cnx, 0x10000, 0x1000);
        picoquic_update_pacing_rate(cnx->path[0], 1e8, 0x10000);
        ret = quality_signal_check(cnx, &signal_ctx, "pacing rate change", 1, 1);
    }
    if (ret == 0) {
        picoquic_subscribe_pacing_rate_updates(cnx, UINT64_MAX, UINT64_MAX);
        picoquic_subscribe_to_quality_update(cnx, UINT64_MAX, 0x1000);
        picoquic_update_path_rtt(cnx, cnx->path[0], picoquic_epoch_1rtt, simulated_time - 900000, simulated_time, 0, 0);
        ret = quality_signal_check(cnx, &signal_ctx, "RTT change", 0, 1);
    }
    if (ret == 0) {
        picoquic_set_path_nb_retransmit(cnx->path[0], 1);
        ret = quality_signal_check(cnx, &signal_ctx, "timeout", 0, 1);
    }

    if (cnx != NULL) {
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/* Test that abandoned paths are removed after some time
 */
int multipath_abandon_test(void)
{
    uint64_t max_completion_microsec = 3800000;

    return  multipath_test_one(max_completion_microsec, multipath_test_abandon);
}

/* NAT rebinding on path 0, then the client abandons path 0. */
int multipath_nat_abandon_test(void)
{
    uint64_t max_completion_microsec = 3800000;

    return  multipath_test_one(max_completion_microsec, multipath_test_nat_abandon);
}

/* The client opens path 1 before the server has a CID for it. */
int multipath_late_cid_test(void)
{
    uint64_t max_completion_microsec = 1060000;

    return  multipath_test_one(max_completion_microsec, multipath_test_late_cid);
}

/* The client abandons path 1 while the server still waits for its CID. */
int multipath_late_cid_abandon_test(void)
{
    uint64_t max_completion_microsec = 1900000;

    return  multipath_test_one(max_completion_microsec, multipath_test_late_cid_abandon);
}

/* The server abandons its path 1 while it still waits for the client CID. */
int multipath_late_cid_server_abandon_test(void)
{
    uint64_t max_completion_microsec = 1900000;

    return  multipath_test_one(max_completion_microsec, multipath_test_late_cid_server_abandon);
}

/* The client sends a CID of path 1 in the packet of its path challenge. */
int multipath_bundle_cid_test(void)
{
    uint64_t max_completion_microsec = 1060000;

    return  multipath_test_one(max_completion_microsec, multipath_test_bundle_cid);
}

/* The first packet of path 1 holds a new CID frame, then a path challenge. */
int multipath_cid_before_challenge_test(void)
{
    uint64_t max_completion_microsec = 1100000;

    return  multipath_test_one(max_completion_microsec, multipath_test_cid_before_challenge);
}

/* The first packet of path 1 holds a path challenge, then a new CID frame. */
int multipath_cid_after_challenge_test(void)
{
    uint64_t max_completion_microsec = 1100000;

    return  multipath_test_one(max_completion_microsec, multipath_test_cid_after_challenge);
}

/* A client that sends many path challenges and no CID does not make the server hold more paths than its limit. */
int multipath_challenge_flood_test(void)
{
    uint64_t max_completion_microsec = 9600000;

    return  multipath_test_one(max_completion_microsec, multipath_test_challenge_flood);
}

/* The server abandons a path ID before use, then the first packet of the client for that path arrives. */
int multipath_abandon_unused_test(void)
{
    uint64_t max_completion_microsec = 1900000;

    return  multipath_test_one(max_completion_microsec, multipath_test_abandon_unused);
}

/* The client never sends a CID for path 1: its challenge fails, and it abandons the path before the server does. */
int multipath_late_cid_challenge_fail_test(void)
{
    uint64_t max_completion_microsec = 3600000;

    return  multipath_test_one(max_completion_microsec, multipath_test_late_cid_challenge_fail);
}

/* The client never sends a CID for path 1: the server abandons the path after a wait. */
int multipath_late_cid_timeout_test(void)
{
    uint64_t max_completion_microsec = 4200000;

    return  multipath_test_one(max_completion_microsec, multipath_test_late_cid_timeout);
}

/* 
 * Verify that abandoning the last valid path will fail.
 *
 * This test drives the connection into that state and checks the
 * double abandon directly, by calling picoquic_delete_abandoned_paths()
 * the way a live connection would before preparing its next packet
 * -- so a still-broken tree fails this test cleanly
 * instead of crashing the test binary.
 */
int multipath_abandon_last_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_tp_t server_parameters;
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    if (ret == 0) {
        test_ctx->c_to_s_link->queue_delay_max = 2 * test_ctx->c_to_s_link->microsec_latency;
        test_ctx->s_to_c_link->queue_delay_max = 2 * test_ctx->s_to_c_link->microsec_latency;
        /* Set the multipath option at both client and server */
        multipath_init_params(&server_parameters, 0);
        picoquic_set_default_tp(test_ctx->qserver, &server_parameters);
        test_ctx->cnx_client->local_parameters.initial_max_path_id = 3;
        (void)picoquic_start_client_cnx(test_ctx->cnx_client);
    }

    /* establish the connection */
    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 2 * test_ctx->s_to_c_link->microsec_latency, &simulated_time);
    }

    if (ret == 0 && (!test_ctx->cnx_client->is_multipath_enabled || !test_ctx->cnx_server->is_multipath_enabled)) {
        DBG_PRINTF("Multipath not fully negotiated (c=%d, s=%d)",
            test_ctx->cnx_client->is_multipath_enabled, test_ctx->cnx_server->is_multipath_enabled);
        ret = -1;
    }

    if (ret == 0) {
        ret = wait_client_connection_ready(test_ctx, &simulated_time);
    }

    /* Add a second path, and wait until both sides have validated it. */
    if (ret == 0) {
        ret = multipath_test_add_links(test_ctx, 0);
    }
    if (ret == 0) {
        ret = picoquic_probe_new_path(test_ctx->cnx_client, (struct sockaddr*)&test_ctx->server_addr,
            (struct sockaddr*)&test_ctx->client_addr_2, simulated_time);
    }
    if (ret == 0) {
        ret = wait_multipath_ready(test_ctx, &simulated_time);
    }

    if (ret == 0 && test_ctx->cnx_client->nb_paths != 2) {
        DBG_PRINTF("Expected 2 paths on the client, got %d", test_ctx->cnx_client->nb_paths);
        ret = -1;
    }

    /* Abandon path 1. This is normal, supported usage: more than one path is
     * available, so the call succeeds and path 1 is marked for demotion. */
    if (ret == 0) {
        ret = picoquic_abandon_path(test_ctx->cnx_client, 1, 0, simulated_time);
        if (ret != 0) {
            DBG_PRINTF("Could not abandon path 1, ret=%d", ret);
        }
    }

    /* Abandon path 0 as well -- the last path not yet marked for demotion.
     * This call should be rejected. */
    if (ret == 0) {
        int abandon_ret = picoquic_abandon_path(test_ctx->cnx_client, 0, 0, simulated_time);

        if (abandon_ret == PICOQUIC_ERROR_PATH_LAST_REMAINING) {
            /* Expected: abandoning the last non-demoted path is refused. */
            ret = 0;
        }
        else if (abandon_ret != 0) {
            DBG_PRINTF("Abandoning the last non-demoted path returned %d, expected PICOQUIC_ERROR_PATH_LAST_REMAINING.", abandon_ret);
            ret = -1;
        }
        else {
            uint64_t next_wake_time = simulated_time;
            uint64_t future_time = simulated_time + 10000000;

            DBG_PRINTF("%s", "Abandoning the last non-demoted path wrongly succeeded.");

            /* Let both demotion timers expire, then run the path cleanup
             * that a live connection performs before sending. */
            picoquic_delete_abandoned_paths(test_ctx->cnx_client, future_time, &next_wake_time);

            if (test_ctx->cnx_client->nb_paths == 0 || test_ctx->cnx_client->path[0] == NULL) {
                DBG_PRINTF("Client left with %d paths, path[0] = %p.",
                    test_ctx->cnx_client->nb_paths,
                    (void*)test_ctx->cnx_client->path[0]);
            }
            ret = -1;
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }

    return ret;
}

/* Verify that receiving a PATH_ABANDON frame for the last remaining path
 * closes the connection, instead of marking the path demoted while still
 * using it for every subsequent packet.
 */
int multipath_abandon_last_by_peer_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_tp_t server_parameters;
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    if (ret == 0) {
        test_ctx->c_to_s_link->queue_delay_max = 2 * test_ctx->c_to_s_link->microsec_latency;
        test_ctx->s_to_c_link->queue_delay_max = 2 * test_ctx->s_to_c_link->microsec_latency;
        /* Set the multipath option at both client and server */
        multipath_init_params(&server_parameters, 0);
        picoquic_set_default_tp(test_ctx->qserver, &server_parameters);
        test_ctx->cnx_client->local_parameters.initial_max_path_id = 3;
        (void)picoquic_start_client_cnx(test_ctx->cnx_client);
    }

    /* establish the connection, with a single path on each side */
    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 2 * test_ctx->s_to_c_link->microsec_latency, &simulated_time);
    }

    if (ret == 0 && (!test_ctx->cnx_client->is_multipath_enabled || !test_ctx->cnx_server->is_multipath_enabled)) {
        DBG_PRINTF("Multipath not fully negotiated (c=%d, s=%d)",
            test_ctx->cnx_client->is_multipath_enabled, test_ctx->cnx_server->is_multipath_enabled);
        ret = -1;
    }

    if (ret == 0) {
        ret = wait_client_connection_ready(test_ctx, &simulated_time);
    }

    if (ret == 0 && test_ctx->cnx_client->nb_paths != 1) {
        DBG_PRINTF("Expected 1 path on the client, got %d", test_ctx->cnx_client->nb_paths);
        ret = -1;
    }

    /* Simulate the peer sending a PATH_ABANDON frame for path 0, the
     * client's only path. Build just the frame payload -- path ID and
     * reason -- since picoquic_decode_path_abandon_frame() expects the
     * frame type to already be consumed by the caller. */
    if (ret == 0) {
        uint8_t frame_bytes[16];
        uint8_t* bytes_max = frame_bytes + sizeof(frame_bytes);
        uint8_t* bytes_next = picoquic_frames_varint_encode(frame_bytes, bytes_max, 0);

        bytes_next = picoquic_frames_varint_encode(bytes_next, bytes_max, PICOQUIC_TRANSPORT_APPLICATION_ABANDON);

        if (bytes_next == NULL ||
            picoquic_decode_path_abandon_frame(frame_bytes, bytes_next, test_ctx->cnx_client, simulated_time) == NULL) {
            DBG_PRINTF("%s", "Could not build or decode the injected PATH_ABANDON frame.");
            ret = -1;
        }
    }

    if (ret == 0 && test_ctx->cnx_client->cnx_state < picoquic_state_disconnecting) {
        DBG_PRINTF("Client cnx_state is %d after losing its only path to a peer abandon; the connection should be closing.",
            test_ctx->cnx_client->cnx_state);
        ret = -1;
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }

    return ret;
}

/* Verify that picoquic_delete_abandoned_paths() cannot leave path[0] with a
 * NULL remote CID while the connection is still picoquic_state_ready -- doing
 * that could lead to a crash if the code reference a partially deleted version
 * of path[0]. 
 */
int multipath_demoted_path0_null_cnxid_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_tp_t server_parameters;
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    if (ret == 0) {
        test_ctx->c_to_s_link->queue_delay_max = 2 * test_ctx->c_to_s_link->microsec_latency;
        test_ctx->s_to_c_link->queue_delay_max = 2 * test_ctx->s_to_c_link->microsec_latency;
        /* Set the multipath option at both client and server */
        multipath_init_params(&server_parameters, 0);
        picoquic_set_default_tp(test_ctx->qserver, &server_parameters);
        test_ctx->cnx_client->local_parameters.initial_max_path_id = 3;
        (void)picoquic_start_client_cnx(test_ctx->cnx_client);
    }

    /* establish the connection */
    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 2 * test_ctx->s_to_c_link->microsec_latency, &simulated_time);
    }

    if (ret == 0 && (!test_ctx->cnx_client->is_multipath_enabled || !test_ctx->cnx_server->is_multipath_enabled)) {
        DBG_PRINTF("Multipath not fully negotiated (c=%d, s=%d)",
            test_ctx->cnx_client->is_multipath_enabled, test_ctx->cnx_server->is_multipath_enabled);
        ret = -1;
    }

    if (ret == 0) {
        ret = wait_client_connection_ready(test_ctx, &simulated_time);
    }

    /* Add a second path, and wait until both sides have validated it. */
    if (ret == 0) {
        ret = multipath_test_add_links(test_ctx, 0);
    }
    if (ret == 0) {
        ret = picoquic_probe_new_path(test_ctx->cnx_client, (struct sockaddr*)&test_ctx->server_addr,
            (struct sockaddr*)&test_ctx->client_addr_2, simulated_time);
    }
    if (ret == 0) {
        ret = wait_multipath_ready(test_ctx, &simulated_time);
    }

    if (ret == 0 && test_ctx->cnx_client->nb_paths != 2) {
        DBG_PRINTF("Expected 2 paths on the client, got %d", test_ctx->cnx_client->nb_paths);
        ret = -1;
    }

    /* Demote path 1, with a long retransmit timer so its demotion is far in
     * the future. This is normal, supported usage: two paths are available,
     * so the call succeeds, path 1's remote CID is released at the next prepare, and
     * path 1 itself stays in the path array until its demotion timer
     * expires. */
    if (ret == 0) {
        test_ctx->cnx_client->path[1]->retransmit_timer = 10000000;
        ret = picoquic_abandon_path(test_ctx->cnx_client, 1, 0, simulated_time);
        picoquic_demote_requested_paths(test_ctx->cnx_client, simulated_time);
        if (ret != 0) {
            DBG_PRINTF("Could not abandon path 1, ret=%d", ret);
        }
        else if (!test_ctx->cnx_client->path[1]->path_is_demoted ||
            test_ctx->cnx_client->path[1]->first_tuple->p_remote_cnxid != NULL) {
            DBG_PRINTF("%s", "Demoting path 1 did not release its remote CID as expected.");
            ret = -1;
        }
    }

    /* Path 0 is now the only path not yet marked for demotion. Simulate its
     * challenge having failed -- the state picoquic_prepare_tuple_challenge_frames()
     * (paths.c) reaches on its own after PICOQUIC_CHALLENGE_REPEAT_MAX
     * unanswered challenges -- with a short retransmit timer, then run the
     * same cleanup a live connection performs before sending. This exercises
     * picoquic_delete_abandoned_paths()'s own direct call into
     * picoquic_demote_path(), not the guarded picoquic_abandon_path() path.
     * Since path 1 already released its CID, picoquic_demote_path() has no
     * path left to swap into slot 0: it must close the connection rather
     * than mark path 0 demoted while leaving it in slot 0 with a valid CID. */
    if (ret == 0) {
        uint64_t next_wake_time = simulated_time;

        test_ctx->cnx_client->path[0]->retransmit_timer = 1000;
        test_ctx->cnx_client->path[0]->first_tuple->challenge_failed = 1;

        picoquic_delete_abandoned_paths(test_ctx->cnx_client, simulated_time, &next_wake_time);

        if (test_ctx->cnx_client->cnx_state < picoquic_state_disconnecting) {
            DBG_PRINTF("Client cnx_state is %d after path 0 could not be demoted; the connection should be closing.",
                test_ctx->cnx_client->cnx_state);
            ret = -1;
        }
        else if (test_ctx->cnx_client->nb_paths != 2 || test_ctx->cnx_client->path[0] == NULL) {
            DBG_PRINTF("Client left with %d paths, path[0] = %p.",
                test_ctx->cnx_client->nb_paths, (void*)test_ctx->cnx_client->path[0]);
            ret = -1;
        }
        else if (test_ctx->cnx_client->path[0]->path_is_demoted ||
            test_ctx->cnx_client->path[0]->first_tuple->p_remote_cnxid == NULL) {
            DBG_PRINTF("%s", "Path 0 should have been left alone -- not demoted, CID still valid -- "
                "when the connection closed instead.");
            ret = -1;
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }

    return ret;
}

typedef struct st_multipath_close_test_ctx_t {
    int close_received;
} multipath_close_test_ctx_t;

static int multipath_close_test_callback(picoquic_cnx_t* UNUSED(cnx),
    uint64_t UNUSED(stream_id), uint8_t* UNUSED(bytes), size_t UNUSED(length),
    picoquic_call_back_event_t fin_or_event, void* callback_ctx, void* UNUSED(v_stream_ctx))
{
    if (fin_or_event == picoquic_callback_close) {
        ((multipath_close_test_ctx_t*)callback_ctx)->close_received = 1;
    }
    return 0;
}

/* Verify that when the only path of a connection cannot be validated, the
 * connection is closed locally -- there is no peer to send a CONNECTION_CLOSE
 * to, so this mirrors the abrupt local close already used for idle timeout
 * (picoquic_check_idle_timer), not the protocol-level close used when the
 * peer itself asks to abandon the last path.
 *
 * The test also checks that the code path that discovers the failure --
 * preparing a packet -- runs to completion without crashing, that it
 * notifies the application via picoquic_callback_close, and that calling
 * it again afterwards, as the application's event loop naturally would,
 * remains safe.
 */
int multipath_last_path_validation_fails_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_tp_t server_parameters;
    multipath_close_test_ctx_t close_ctx = { 0 };
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    if (ret == 0) {
        test_ctx->c_to_s_link->queue_delay_max = 2 * test_ctx->c_to_s_link->microsec_latency;
        test_ctx->s_to_c_link->queue_delay_max = 2 * test_ctx->s_to_c_link->microsec_latency;
        /* Set the multipath option at both client and server */
        multipath_init_params(&server_parameters, 0);
        picoquic_set_default_tp(test_ctx->qserver, &server_parameters);
        test_ctx->cnx_client->local_parameters.initial_max_path_id = 3;
        (void)picoquic_start_client_cnx(test_ctx->cnx_client);
    }

    /* establish the connection, with a single path on each side */
    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 2 * test_ctx->s_to_c_link->microsec_latency, &simulated_time);
    }

    if (ret == 0 && (!test_ctx->cnx_client->is_multipath_enabled || !test_ctx->cnx_server->is_multipath_enabled)) {
        DBG_PRINTF("Multipath not fully negotiated (c=%d, s=%d)",
            test_ctx->cnx_client->is_multipath_enabled, test_ctx->cnx_server->is_multipath_enabled);
        ret = -1;
    }

    if (ret == 0) {
        ret = wait_client_connection_ready(test_ctx, &simulated_time);
    }

    if (ret == 0 && test_ctx->cnx_client->nb_paths != 1) {
        DBG_PRINTF("Expected 1 path on the client, got %d", test_ctx->cnx_client->nb_paths);
        ret = -1;
    }

    /* From this point on, watch for the close callback instead of running
     * the default test scenario. */
    if (ret == 0) {
        picoquic_set_callback(test_ctx->cnx_client, multipath_close_test_callback, &close_ctx);

        /* Simulate exhausted PATH_CHALLENGE retries on the client's only
         * path: this is the state picoquic_prepare_tuple_challenge_frames()
         * (paths.c) reaches on its own after PICOQUIC_CHALLENGE_REPEAT_MAX
         * unanswered challenges. */
        test_ctx->cnx_client->path[0]->first_tuple->challenge_failed = 1;
    }

    /* Preparing a packet is exactly the call chain of the reported crash
     * (picoquic_prepare_packet_ex -> ... -> picoquic_handle_send_paths ->
     * picoquic_select_next_path_tuple). It must run to completion, without
     * touching a path or tuple that no longer makes sense once the
     * connection is closed mid-call. */
    if (ret == 0) {
        size_t send_length = 0;
        size_t send_msg_size = 0;
        struct sockaddr_storage addr_to = { 0 };
        struct sockaddr_storage addr_from = { 0 };
        int if_index = 0;
        int prepare_ret = picoquic_prepare_packet_ex(test_ctx->cnx_client, simulated_time,
            test_ctx->send_buffer, test_ctx->send_buffer_size, &send_length,
            &addr_to, &addr_from, &if_index, &send_msg_size);

        if (prepare_ret != PICOQUIC_ERROR_DISCONNECTED) {
            DBG_PRINTF("First prepare_packet after last-path validation failure returned %d, expected PICOQUIC_ERROR_DISCONNECTED.",
                prepare_ret);
            ret = -1;
        }
    }

    if (ret == 0 && test_ctx->cnx_client->cnx_state != picoquic_state_disconnected) {
        DBG_PRINTF("Client cnx_state is %d after its only path failed validation; the connection should be disconnected.",
            test_ctx->cnx_client->cnx_state);
        ret = -1;
    }

    if (ret == 0 && !close_ctx.close_received) {
        DBG_PRINTF("%s", "The application was not notified with picoquic_callback_close.");
        ret = -1;
    }

    /* The application's event loop will keep calling into the connection
     * after it learns about the close, e.g. because other connections
     * still need service. That must also stay safe. */
    if (ret == 0) {
        size_t send_length = 0;
        size_t send_msg_size = 0;
        struct sockaddr_storage addr_to = { 0 };
        struct sockaddr_storage addr_from = { 0 };
        int if_index = 0;
        int prepare_ret = picoquic_prepare_packet_ex(test_ctx->cnx_client, simulated_time + 1000,
            test_ctx->send_buffer, test_ctx->send_buffer_size, &send_length,
            &addr_to, &addr_from, &if_index, &send_msg_size);

        if (prepare_ret != PICOQUIC_ERROR_DISCONNECTED || send_length != 0) {
            DBG_PRINTF("Second prepare_packet after disconnection returned %d, send_length %zu.",
                prepare_ret, send_length);
            ret = -1;
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }

    return ret;
}

/* Test that after breaking path 0 we can establish a new path on the
* same link when it comes back up.
 */
int multipath_back0_test(void)
{
    uint64_t max_completion_microsec = 3300000;

    return  multipath_test_one(max_completion_microsec, multipath_test_back0);
}

/* Test that breaking paths can come back up after some time
 */
int multipath_back1_test(void)
{
    /* TODO: investigate why 3.5 instead of 3.05 with prior implementation of multipath */
    uint64_t max_completion_microsec = 3500000;

    return  multipath_test_one(max_completion_microsec, multipath_test_back1);
}

/* Test that a typical wifi+lte scenario provides good performance */
int multipath_perf_test(void)
{
    uint64_t max_completion_microsec = 1650000;

    return  multipath_test_one(max_completion_microsec, multipath_test_perf);
}

#if defined(_WINDOWS) && !defined(_WINDOWS64)
int multipath_callback_test(void)
{
    /* we do not run this test on Win32 builds */
    return 0;
}
#else
int multipath_callback_test(void)
{
    uint64_t max_completion_microsec = 1000000;

    return multipath_test_one(max_completion_microsec, multipath_test_callback);
}
#endif

#if defined(_WINDOWS) && !defined(_WINDOWS64)
int multipath_quality_test(void)
{
    /* we do not run this test on Win32 builds */
    return 0;
}
#else
int multipath_quality_test(void)
{
    uint64_t max_completion_microsec = 1000000;

    return multipath_test_one(max_completion_microsec, multipath_test_quality);
}
#endif

int multipath_stream_af_test(void)
{
    uint64_t max_completion_microsec = 1500000;

    return multipath_test_one(max_completion_microsec, multipath_test_stream_af);
}

/* Stream 4 is pinned to the slow path 0, ACKs go on the fast path 1, then path 1 fails. */
int multipath_ack_break_test(void)
{
    uint64_t max_completion_microsec = 2700000;

    return multipath_test_one(max_completion_microsec, multipath_test_ack_break);
}

/* Same, but only the client to server direction of path 1 fails: only the ACKs are lost. */
int multipath_ack_break_c2s_test(void)
{
    uint64_t max_completion_microsec = 2600000;

    return multipath_test_one(max_completion_microsec, multipath_test_ack_break_c2s);
}

int multipath_datagram_test(void)
{
    /* TODO: investigate why 1.15 instead of 1.12 with prior implementation of multipath */
    uint64_t max_completion_microsec = 1150000;

    return multipath_test_one(max_completion_microsec, multipath_test_datagram);
}

int multipath_dg_af_test(void)
{
    uint64_t max_completion_microsec = 1100000;

    return multipath_test_one(max_completion_microsec, multipath_test_dg_af);
}

int multipath_backup_test(void)
{
    uint64_t max_completion_microsec = 2000000;

    return multipath_test_one(max_completion_microsec, multipath_test_backup);
}

int multipath_stream_af_repeat_test(void)
{
    uint64_t max_completion_microsec = 1500000;

    return multipath_test_one(max_completion_microsec, multipath_test_stream_af_repeat);
}

int multipath_stream_af_break_test(void)
{
    uint64_t max_completion_microsec = 2200000;

    return multipath_test_one(max_completion_microsec, multipath_test_stream_af_break);
}

int multipath_stream_af_backup_loss_test(void)
{
    uint64_t max_completion_microsec = 5500000;

    return multipath_test_one(max_completion_microsec, multipath_test_stream_af_backup_loss);
}

int multipath_stream_af_promote_test(void)
{
    uint64_t max_completion_microsec = 6200000;

    return multipath_test_one(max_completion_microsec, multipath_test_stream_af_promote);
}

int multipath_stream_af_backup_test(void)
{
    uint64_t max_completion_microsec = 3500000;

    return multipath_test_one(max_completion_microsec, multipath_test_stream_af_backup);
}

int multipath_standup_test(void)
{
    uint64_t max_completion_microsec = 7200000;

    return multipath_test_one(max_completion_microsec, multipath_test_standup);
}

int multipath_discovery_test(void)
{
    uint64_t max_completion_microsec = 2000000;

    return multipath_test_one(max_completion_microsec, multipath_test_discovery);
}

int multipath_keep_alive_test(void)
{
    uint64_t max_completion_microsec = 210000000;

    return multipath_test_one(max_completion_microsec, multipath_test_keep_alive);
}

/* Setting the initial max patht ID to 1 should allow two paths to be created */
int multipath_just_one_test(void)
{
    uint64_t max_completion_microsec = 1060000;

    return multipath_test_one(max_completion_microsec, multipath_test_just_one);
}

/* Breaking both links at the same time. Expect the connection to break,
 * without crashing. */
int multipath_break_both_test(void)
{
    uint64_t max_completion_microsec = 1060000;

    return multipath_test_one(max_completion_microsec, multipath_test_break_both);
}

/* Monopath tests:
 * Enable the multipath option, but use only a single path. The goal of the tests is to verify that
 * these "monopath" scenarios perform just as well as if multipath was not enabled.
 */

typedef enum {
    monopath_test_basic = 0,
    monopath_test_hole,
    monopath_test_rotation,
    monopath_keep_alive
} monopath_test_enum_t;

/* Basic connection with the multicast option enabled. */
int monopath_test_one(monopath_test_enum_t test_case)
{
    uint64_t max_completion_microsec = 2200000;
    uint64_t simulated_time = 0;
    const uint64_t latency = 10000;
    picoquic_tp_t client_parameters;
    picoquic_tp_t server_parameters;
    picoquic_connection_id_t initial_cid = { {0xba, 0xba, 1, 0, 0, 0, 0, 0}, 8 };
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    int ret = 0;

    initial_cid.id[7] = (uint8_t)test_case;

    multipath_init_params(&client_parameters, 0);
    multipath_init_params(&server_parameters, 0);

    ret = tls_api_one_scenario_init_ex(&test_ctx, &simulated_time, PICOQUIC_INTERNAL_TEST_VERSION_1, &client_parameters, &server_parameters, &initial_cid);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    /* Simulate satellite links: 250 mbps, 300ms delay in each direction */
    /* Set the congestion algorithm to specified value. Also, request a packet trace */
    if (ret == 0) {
        /* set the delay estimate, then launch the test */
        test_ctx->c_to_s_link->microsec_latency = latency;
        test_ctx->s_to_c_link->microsec_latency = latency;

        picoquic_set_qlog(test_ctx->qserver, ".");
        test_ctx->qserver->use_long_log = 1;
        /* set the binary log on the client side */
        picoquic_set_qlog(test_ctx->qclient, ".");
        test_ctx->qclient->use_long_log = 1;

        if (test_case == monopath_test_hole) {
            /* set the optimistic ack policy, to trigger hole insertion at the server */
            picoquic_set_optimistic_ack_policy(test_ctx->qserver, PICOQUIC_DEFAULT_HOLE_PERIOD);
            /* Reset the uniform random test */
            picoquic_public_random_seed_64(RANDOM_PUBLIC_TEST_SEED, 1);
        }

        if (test_case == monopath_test_rotation) {
            picoquic_set_default_crypto_epoch_length(test_ctx->qserver, 200);
        }

        if (ret == 0) {
            ret = tls_api_one_scenario_body_connect(test_ctx, &simulated_time, 0, 0);
            if (ret != 0)
            {
                DBG_PRINTF("Connect loop returns %d\n", ret);
            }
        }

        /* Prepare to send data */
        if (ret == 0) {
            ret = test_api_init_send_recv_scenario(test_ctx, test_scenario_multipath,
                sizeof(test_scenario_multipath));

            if (ret != 0)
            {
                DBG_PRINTF("Init send receive scenario returns %d\n", ret);
            }
        }

        if (ret == 0) {
            ret = tls_api_data_sending_loop(test_ctx, &test_ctx->loss_mask_default, &simulated_time, 0);

            if (ret != 0)
            {
                DBG_PRINTF("Data sending loop returns %d\n", ret);
            }
        }
    }

    if (ret == 0 && test_case == monopath_keep_alive) {
        max_completion_microsec = 202000000;
        ret = multipath_test_do_keep_alive(test_ctx, &simulated_time);
    }

    if (ret == 0) {
        ret = tls_api_one_scenario_body_verify(test_ctx, &simulated_time, max_completion_microsec);
    }

    if (ret == 0){
        if (test_case == monopath_test_hole) {
            if (test_ctx->cnx_server->nb_packet_holes_inserted == 0) {
                DBG_PRINTF("%s", "No holes inserted\n");
                ret = -1;
            }
        }
        else if (test_case == monopath_test_rotation) {
            if (test_ctx->cnx_server->nb_crypto_key_rotations == 0) {
                DBG_PRINTF("%s", "No key rotation observed.\n");
                ret = -1;
            }
        } 
    }

    /* Free the resource, which will close the log file.
     */

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

/* Basic connection with the multicast option enabled. */
int monopath_basic_test(void)
{
    return monopath_test_one(monopath_test_basic);
}

/* Testing the defense against opportunistic acks. */
int monopath_hole_test(void)
{
    return monopath_test_one(monopath_test_hole);
}

/* test that a single path connection can be kept alive */
int monopath_keep_alive_test(void)
{
    return monopath_test_one(monopath_keep_alive);
}

/* Testing key rotation in monopath context. */
int monopath_rotation_test(void)
{
    return monopath_test_one(monopath_test_rotation);
}


/* The zero RTT test uses the unipath code, with a special parameter.
 * Test both regular 0RTT set up, and case of losses.
 */

int monopath_0rtt_test(void)
{
    zero_rtt_test_t zrt = { 0 };
    zrt.do_multipath = 1;
    return zero_rtt_test_one(&zrt);
}

int monopath_0rtt_loss_test(void)
{
    int ret = 0;

    for (unsigned int i = 1; ret == 0 && i < 16; i++) {
        zero_rtt_test_t zrt = { 0 };
        zrt.early_loss = 1ull << i;
        zrt.do_multipath = 1;
        ret = zero_rtt_test_one(&zrt);
        if (ret != 0) {
            DBG_PRINTF("Monopath 0 RTT test fails when packet #%d is lost.\n", i);
        }
    }

    return ret;
}

/*
 * Test the multipath variant of AEAD encrypt and decrypt.
 */
int multipath_aead_test(void)
{
    int ret = 0;
    const uint8_t mp_aead_secret[32] = {
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        16, 17, 18, 19, 20, 21, 22, 23, 24, 35, 26, 27, 28, 29, 30, 31
    };
    /* Create AEAD contexts for encryption and decryption */
    void* aead_encrypt = picoquic_setup_test_aead_context(1, mp_aead_secret, PICOQUIC_LABEL_QUIC_V1_KEY_BASE);
    void* aead_decrypt = picoquic_setup_test_aead_context(0, mp_aead_secret, PICOQUIC_LABEL_QUIC_V1_KEY_BASE);

    if (aead_encrypt == NULL || aead_decrypt == NULL) {
        DBG_PRINTF("%s", "Could not create the AEAD contexts.\n");
        ret = -1;
    }
    else {
        /* For a series of path_id, verify that encryption and decryption works */
        const uint64_t path_id_test[] = { 0, 1, 2, 0x0123456789abcdefull };
        const size_t nb_paths = sizeof(path_id_test) / sizeof(uint64_t);
        uint64_t sequence = 12345;
        const char* aad_str = "This is a test";
        const size_t aad_len = strlen(aad_str);
        const uint8_t* aad = (const uint8_t*)aad_str;
        const char* test_input_str = "The quick brown fox jumps over the lazy dog";
        const size_t test_input_len = strlen(test_input_str);
        const uint8_t* test_input = (const uint8_t*)test_input_str;
        uint8_t encrypted[256];
        uint8_t decrypted[256];
        size_t encrypted_length;
        size_t decrypted_length;

        for (size_t i = 0; ret == 0 &&  i < nb_paths; i++) {
            encrypted_length = picoquic_aead_encrypt_mp(encrypted, test_input, test_input_len,
                path_id_test[i], sequence, aad, aad_len, aead_encrypt);
            for (size_t j = 0; ret == 0 && j < nb_paths; j++) {
                decrypted_length = picoquic_aead_decrypt_mp(decrypted, encrypted, encrypted_length,
                    path_id_test[j], sequence, aad, aad_len, aead_decrypt);
                if (i != j) {
                    if (decrypted_length <= encrypted_length) {
                        DBG_PRINTF("Unexpected success, path id encode 0x%" PRIx64 ", decode 0x%"PRIx64"\n",
                            path_id_test[i], path_id_test[j]);
                        ret = -1;
                    }
                }
                else if (decrypted_length > encrypted_length) {
                    DBG_PRINTF("Unexpected error, path id 0x%" PRIx64 "\n", path_id_test[i]);
                    ret = -1;
                }
                else if (decrypted_length != test_input_len) {
                    DBG_PRINTF("Length don't match, path id 0x%" PRIx64 ", in: %zu, out %zu\n",
                        path_id_test[i], test_input_len, decrypted_length);
                    ret = -1;
                }
                else if (memcmp(decrypted, test_input, test_input_len) != 0) {
                    DBG_PRINTF("Decoded doesn't match encoded, path id 0x%" PRIx64 "\n", path_id_test[i]);
                    ret = -1;
                }
            }
        }
    }

    if (aead_encrypt != NULL) {
        picoquic_aead_free(aead_encrypt);
    }
    if (aead_decrypt != NULL) {
        picoquic_aead_free(aead_decrypt);
    }

    return ret;
}

/* Test the log of multipath connections
 */

#define MULTIPATH_TRACE_QLOG  "0807060504030201.server.qlog"
#define MULTIPATH_QLOG "multipath_qlog_test.qlog"
#ifdef _WINDOWS
#define MULTIPATH_QLOG_REF "picoquictest\\multipath_qlog_ref.txt"
#else
#define MULTIPATH_QLOG_REF "picoquictest/multipath_qlog_ref.txt"
#endif

static test_api_stream_desc_t test_scenario_multipath_qlog[] = {
    { 4, 0, 257, 10000 },
    { 8, 4, 257, 10000 }
};

static const picoquic_connection_id_t qlog_multipath_initial_cid = { {8, 7, 6, 5, 4, 3, 2, 1}, 8 };

int multipath_trace_test_one(void)
{
    uint64_t simulated_time = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1, PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0);
    
    picoquic_connection_id_t cnxfn_data_client = { {1, 1, 1, 1, 1, 1, 1, 1}, 8 };
    picoquic_connection_id_t cnxfn_data_server = { {2, 2, 2, 2, 2, 2, 2, 2}, 8 };
    uint8_t reset_seed_client[PICOQUIC_RESET_SECRET_SIZE] = { 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25 };
    uint8_t reset_seed_server[PICOQUIC_RESET_SECRET_SIZE] = { 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35 };
    picoquic_tp_t server_parameters;
    picoquic_tp_t client_parameters;
    uint64_t loss_mask = 0;
    
    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    /* Set the logging policy on the server side, to store data in the
     * current working directory, and run a basic test scenario */
    if (ret == 0) {
        picoquic_set_qlog(test_ctx->qserver, ".");
        (void)picoquic_set_default_spinbit_policy(test_ctx->qserver, picoquic_spinbit_on);
        (void)picoquic_set_default_spinbit_policy(test_ctx->qclient, picoquic_spinbit_on);
        picoquic_set_default_lossbit_policy(test_ctx->qserver, picoquic_lossbit_send_receive);
        picoquic_set_default_lossbit_policy(test_ctx->qclient, picoquic_lossbit_send_receive);
        test_ctx->qserver->cnx_id_callback_ctx = (void*)&cnxfn_data_server;
        test_ctx->qserver->cnx_id_callback_fn = qlog_trace_cid_fn;
        test_ctx->qclient->cnx_id_callback_ctx = (void*)&cnxfn_data_client;
        test_ctx->qclient->cnx_id_callback_fn = qlog_trace_cid_fn;
        memcpy(test_ctx->qclient->reset_seed, reset_seed_client, PICOQUIC_RESET_SECRET_SIZE);
        memcpy(test_ctx->qserver->reset_seed, reset_seed_server, PICOQUIC_RESET_SECRET_SIZE);
        test_ctx->qserver->use_constant_challenges = 1;
        test_ctx->qclient->use_constant_challenges = 1;
        /* Fix the buffer sizes in the simulation */
        test_ctx->c_to_s_link->queue_delay_max = 2 * test_ctx->c_to_s_link->microsec_latency;
        test_ctx->s_to_c_link->queue_delay_max = 2 * test_ctx->s_to_c_link->microsec_latency;
        /* Set the multipath option at both client and server */
        multipath_init_params(&server_parameters, 1);
        picoquic_set_default_tp(test_ctx->qserver, &server_parameters);
        multipath_init_params(&client_parameters, 1);
        picoquic_set_default_tp(test_ctx->qclient, &server_parameters);
        test_ctx->qclient->use_predictable_random = 1;
        test_ctx->qserver->use_predictable_random = 1;

        /* Force ciphersuite to AES128, so Client Hello has a constant format */
        if (picoquic_set_cipher_suite(test_ctx->qclient, PICOQUIC_AES_128_GCM_SHA256) != 0) {
            DBG_PRINTF("Could not set ciphersuite to 0x%04x", PICOQUIC_AES_128_GCM_SHA256);
        }
        if (picoquic_set_key_exchange(test_ctx->qclient, PICOQUIC_GROUP_SECP256R1) != 0) {
            DBG_PRINTF("Could not set key exchange to %d", PICOQUIC_GROUP_SECP256R1);
        }
        /* Delete the old connection */
        picoquic_delete_cnx(test_ctx->cnx_client);
        /* Reset the uniform random test */
        picoquic_public_random_seed_64(RANDOM_PUBLIC_TEST_SEED, 1);
        /* re-create a client connection, this time picking up the required connection ID */
        test_ctx->cnx_client = picoquic_create_cnx(test_ctx->qclient, qlog_multipath_initial_cid, picoquic_null_connection_id,
            (struct sockaddr*) & test_ctx->server_addr, 0,
            PICOQUIC_INTERNAL_TEST_VERSION_1, PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, 1);
        if (test_ctx->cnx_client == NULL) {
            DBG_PRINTF("%s", "Could not create the new client connection");
            ret = -1;
        }
        else {
            /* Initialize the client connection */
            picoquic_start_client_cnx(test_ctx->cnx_client);
        }
    }

    /* establish the connection */
    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 2 * test_ctx->s_to_c_link->microsec_latency, &simulated_time);
    }

    /* wait until the client (and thus the server) is ready */
    if (ret == 0) {
        ret = wait_client_connection_ready(test_ctx, &simulated_time);
    }

    /* Prepare to send data */
    if (ret == 0) {
        ret = test_api_init_send_recv_scenario(test_ctx, test_scenario_multipath_qlog, sizeof(test_scenario_multipath_qlog));

        if (ret != 0)
        {
            DBG_PRINTF("Init send receive scenario returns %d\n", ret);
        }
    }

    /* Add the multipath links and initiate the migration */
    if (ret == 0) {
        ret = multipath_test_add_links(test_ctx, 0);
    }

    if (ret == 0) {
        ret = picoquic_probe_new_path(test_ctx->cnx_client, (struct sockaddr*) & test_ctx->server_addr,
            (struct sockaddr*) & test_ctx->client_addr_2, simulated_time);
    }

    /* Check that the two paths are established */
    if (ret == 0) {
        ret = wait_multipath_ready(test_ctx, &simulated_time);
    }

    /* Perform a final data sending loop, this time to completion  */
    if (ret == 0) {
        ret = tls_api_data_sending_loop(test_ctx, &loss_mask, &simulated_time, 0);

        if (ret != 0)
        {
            DBG_PRINTF("Data sending loop returns %d\n", ret);
        }
    }

    /* Abandon path 1 so we can check the log of abandon path */
    if (ret == 0) {
        ret = picoquic_abandon_path(test_ctx->cnx_server, 1, 0, simulated_time);
        if (ret != 0) {
            DBG_PRINTF("Could not abandon path %" PRIu64 ", ret=%d", 1, ret);
        }
        else {
            /* fake a packet loss just after demoting the path */
            picoquic_demote_requested_paths(test_ctx->cnx_server, simulated_time);
            picoquic_log_packet_lost(test_ctx->cnx_server,
                test_ctx->cnx_server->path[1], picoquic_packet_1rtt_protected,
                12345, "test", NULL,
                1234, simulated_time);

            /* wait about 250ms for the abandon to be noticed at both ends. */
            ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, 250000);
            if (ret != 0) {
                DBG_PRINTF("Issue after abandon path %" PRIu64 ", ret = %d", 1, ret);
            }
        }
    }

    /* Check that the transmission succeeded */
    if (ret == 0) {
        ret = tls_api_one_scenario_body_verify(test_ctx, &simulated_time, 2000000);
    }


    /* Add a gratuitous bad packet to test "packet dropped" log */
    if (ret == 0 && test_ctx->cnx_server != NULL) {
        uint8_t p[256];

        memset(p, 0, sizeof(p));
        memcpy(p + 1, test_ctx->cnx_server->path[0]->first_tuple->p_local_cnxid->cnx_id.id, test_ctx->cnx_server->path[0]->first_tuple->p_local_cnxid->cnx_id.id_len);
        p[0] |= 64;
        (void)picoquic_incoming_packet(test_ctx->qserver, p, sizeof(p), (struct sockaddr*) & test_ctx->cnx_server->path[0]->first_tuple->peer_addr,
            (struct sockaddr*) & test_ctx->cnx_server->path[0]->first_tuple->local_addr, 0, test_ctx->recv_ecn_server, simulated_time);
    }

    /* Delete the context, which will close the log file. */
    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }

    return ret;
}

int multipath_qlog_test(void)
{
    int ret = 0;

    (void)picoquic_file_delete(MULTIPATH_TRACE_QLOG, NULL);

    ret = multipath_trace_test_one();

    /* compare the log file to the expected value */
    if (ret == 0)
    {
        char qlog_trace_test_ref[512];

        ret = picoquic_get_input_path(qlog_trace_test_ref, sizeof(qlog_trace_test_ref),
            picoquic_solution_dir, MULTIPATH_QLOG_REF);

        if (ret != 0) {
            DBG_PRINTF("%s", "Cannot set the qlog trace test ref file name.\n");
        }
        else {
            ret = picoquic_test_compare_text_files(MULTIPATH_TRACE_QLOG, qlog_trace_test_ref);
        }
    }

    return ret;
}

int multipath_tunnel_test(void)
{
    uint64_t max_completion_microsec = 12000000;

    return multipath_test_one(max_completion_microsec, multipath_test_tunnel);
}

/* CID retire */
int multipath_cid_retire_test(void)
{
    int ret = 0;
    picoquic_cnx_t* cnx;
    picoquic_quic_t* quic;
    struct sockaddr_storage peer = { 0 };

    if (picoquic_test_set_minimal_cnx(&quic, &cnx) != 0) {
        return -1;
    }
    cnx->local_parameters.initial_max_path_id = 1;
    cnx->max_path_id_local = 2;
    cnx->max_path_id_remote = 2;
    cnx->is_multipath_enabled = 1;
    (void) picoquic_create_path(cnx, 0,
        NULL, (struct sockaddr*)&peer, 0, 1);
    if (ret == 0) {
        (void) picoquic_find_or_create_remote_cnxid_stash(cnx, 1, 1);
        (void) picoquic_remove_not_before_cid(cnx, 1, 1, 0);
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);
    return(ret);
}

/* Verify that the CID and CID stash is freed after abandoning a path, and will not
* be recreated by a NeW CID arriving after the abandon. */
#define MULTIPATH_ABANDON_STASH_ROUNDS 100

static int multipath_abandon_stash_frame(picoquic_cnx_t* cnx, int is_abandon, uint64_t path_id, uint64_t current_time)
{
    int ret = 0;
    uint8_t frame[64];
    uint8_t* bytes = frame;
    uint8_t* bytes_max = frame + sizeof(frame);
    const uint8_t* decoded = NULL;

    if (is_abandon) {
        if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, path_id)) == NULL ||
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, 0)) == NULL) {
            ret = -1;
        }
        else {
            decoded = picoquic_decode_path_abandon_frame(frame, bytes, cnx, current_time);
        }
    }
    else if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, picoquic_frame_type_path_new_connection_id)) == NULL ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, path_id)) == NULL ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, 0)) == NULL ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, 0)) == NULL ||
        bytes + 1 + 8 + PICOQUIC_RESET_SECRET_SIZE > bytes_max) {
        ret = -1;
    }
    else {
        *bytes++ = 8;
        memset(bytes, 0, 8 + PICOQUIC_RESET_SECRET_SIZE);
        picoformat_64(bytes, path_id + 1);
        picoformat_64(bytes + 8, path_id + 1);
        bytes += 8 + PICOQUIC_RESET_SECRET_SIZE;
        decoded = picoquic_decode_new_connection_id_frame(cnx, frame, bytes, current_time, 1);
    }
    if (ret == 0 && (decoded != bytes || cnx->local_error != 0)) {
        DBG_PRINTF("%s on path %" PRIu64 " failed, error 0x%" PRIx64, (is_abandon) ? "Abandon" : "New CID", path_id, cnx->local_error);
        ret = -1;
    }
    return ret;
}

static void multipath_abandon_stash_config(picoquic_cnx_t* cnx)
{
    cnx->is_multipath_enabled = 1;
    cnx->local_parameters.initial_max_path_id = 2;
    cnx->max_path_id_local = 2;
    cnx->max_path_id_remote = 1000;
    /* The peer must not use null length CIDs, or PATH_NEW_CONNECTION_ID is a protocol violation. */
    cnx->path[0]->first_tuple->p_remote_cnxid->cnx_id.id_len = 8;
}

/* Create the local CID lists for the next path IDs, as when preparing a packet. */
static void multipath_abandon_stash_refill(picoquic_cnx_t* cnx, uint64_t current_time)
{
    uint8_t buffer[PICOQUIC_MAX_PACKET_SIZE];
    uint64_t next_wake_time = UINT64_MAX;
    int more_data = 0;
    int is_pure_ack = 1;

    (void)picoquic_format_new_local_id_as_needed(cnx, buffer, buffer + sizeof(buffer), current_time,
        &next_wake_time, &more_data, &is_pure_ack);
}

static uint64_t multipath_abandon_stash_count(picoquic_cnx_t* cnx)
{
    uint64_t nb_stashes = 0;

    for (picoquic_remote_cnxid_stash_t* stash = cnx->first_remote_cnxid_stash; stash != NULL; stash = stash->next_stash) {
        nb_stashes++;
    }
    return nb_stashes;
}

int multipath_abandon_stash_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t nb_stashes = 0;
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = NULL;
    int ret = picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time);

    if (ret == 0) {
        multipath_abandon_stash_config(cnx);
    }

    /* Each round, the local CID lists are refilled and the newest unused path ID is abandoned. */
    for (int i = 0; ret == 0 && i < MULTIPATH_ABANDON_STASH_ROUNDS; i++) {
        simulated_time += 1000;
        multipath_abandon_stash_refill(cnx, simulated_time);
        ret = multipath_abandon_stash_frame(cnx, 1, cnx->next_path_id_in_lists - 1, simulated_time);
    }
    if (ret == 0 && cnx->max_path_id_local < MULTIPATH_ABANDON_STASH_ROUNDS) {
        DBG_PRINTF("Max path ID only grew to %" PRIu64, cnx->max_path_id_local);
        ret = -1;
    }
    for (uint64_t path_id = 1; ret == 0 && path_id <= cnx->max_path_id_local; path_id++) {
        ret = multipath_abandon_stash_frame(cnx, 0, path_id, simulated_time);
    }
    if (ret == 0 && (nb_stashes = multipath_abandon_stash_count(cnx)) > cnx->local_parameters.initial_max_path_id + 1) {
        DBG_PRINTF("%" PRIu64 " stashes for max path ID %" PRIu64, nb_stashes, cnx->max_path_id_local);
        ret = -1;
    }

    if (cnx != NULL) {
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/* A stash created before the abandon is deleted by it, and a later new CID does not recreate it. */
int multipath_abandon_stash_reverse_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t nb_stashes = 0;
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = NULL;
    int ret = picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time);

    if (ret == 0) {
        multipath_abandon_stash_config(cnx);
    }

    for (int i = 0; ret == 0 && i < MULTIPATH_ABANDON_STASH_ROUNDS; i++) {
        uint64_t path_id = 0;

        simulated_time += 1000;
        multipath_abandon_stash_refill(cnx, simulated_time);
        path_id = cnx->next_path_id_in_lists - 1;
        if ((ret = multipath_abandon_stash_frame(cnx, 0, path_id, simulated_time)) == 0 &&
            picoquic_find_or_create_remote_cnxid_stash(cnx, path_id, 0) == NULL) {
            DBG_PRINTF("No stash created for path %" PRIu64, path_id);
            ret = -1;
        }
        if (ret == 0 && (ret = multipath_abandon_stash_frame(cnx, 1, path_id, simulated_time)) == 0 &&
            picoquic_find_or_create_remote_cnxid_stash(cnx, path_id, 0) != NULL) {
            DBG_PRINTF("Stash of path %" PRIu64 " not deleted by the abandon", path_id);
            ret = -1;
        }
        if (ret == 0 && (ret = multipath_abandon_stash_frame(cnx, 0, path_id, simulated_time)) == 0 &&
            picoquic_find_or_create_remote_cnxid_stash(cnx, path_id, 0) != NULL) {
            DBG_PRINTF("Stash of path %" PRIu64 " recreated after the abandon", path_id);
            ret = -1;
        }
    }
    if (ret == 0 && (nb_stashes = multipath_abandon_stash_count(cnx)) > cnx->local_parameters.initial_max_path_id + 1) {
        DBG_PRINTF("%" PRIu64 " stashes for max path ID %" PRIu64, nb_stashes, cnx->max_path_id_local);
        ret = -1;
    }

    if (cnx != NULL) {
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

static void multipath_abandon_stash_addr(struct sockaddr_in* addr, uint16_t port)
{
    memset(addr, 0, sizeof(struct sockaddr_in));
    addr->sin_family = AF_INET;
    addr->sin_port = htons(port);
}

/* Deleting a path deletes the stash of its path ID, unless another path entry still uses that ID. */
int multipath_delete_path_stash_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t path_id = 1;
    int path_index = -1;
    int twin_index = -1;
    struct sockaddr_in addr_local;
    struct sockaddr_in addr_peer;
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = NULL;
    int ret = picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time);

    if (ret == 0) {
        multipath_abandon_stash_config(cnx);
    }

    multipath_abandon_stash_addr(&addr_local, 1234);
    multipath_abandon_stash_addr(&addr_peer, 4321);
    if (ret == 0) {
        multipath_abandon_stash_refill(cnx, simulated_time);
        if ((path_index = picoquic_create_path(cnx, simulated_time, (struct sockaddr*)&addr_local,
            (struct sockaddr*)&addr_peer, 0, path_id)) < 0 ||
            (twin_index = picoquic_create_path(cnx, simulated_time, (struct sockaddr*)&addr_local,
            (struct sockaddr*)&addr_peer, 0, path_id)) < 0) {
            DBG_PRINTF("Cannot create two paths with ID %" PRIu64, path_id);
            ret = -1;
        }
    }
    if (ret == 0 && (ret = multipath_abandon_stash_frame(cnx, 0, path_id, simulated_time)) == 0 &&
        picoquic_find_or_create_remote_cnxid_stash(cnx, path_id, 0) == NULL) {
        DBG_PRINTF("No stash created for path %" PRIu64, path_id);
        ret = -1;
    }
    if (ret == 0) {
        picoquic_dereference_stashed_cnxid(cnx, cnx->path[twin_index], 0);
        picoquic_delete_path(cnx, twin_index);
        if (picoquic_find_or_create_remote_cnxid_stash(cnx, path_id, 0) == NULL) {
            DBG_PRINTF("Stash of path %" PRIu64 " deleted while still in use", path_id);
            ret = -1;
        }
    }
    if (ret == 0) {
        picoquic_dereference_stashed_cnxid(cnx, cnx->path[path_index], 0);
        picoquic_delete_path(cnx, path_index);
        if (picoquic_find_or_create_remote_cnxid_stash(cnx, path_id, 0) != NULL) {
            DBG_PRINTF("Stash of path %" PRIu64 " not deleted with the path", path_id);
            ret = -1;
        }
    }

    if (cnx != NULL) {
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/* The ACK of MAX_PATH_ID, PATHS_BLOCKED and PATH_CID_BLOCKED must consume the whole frame.
 * If the value 25 is left, it is read as RETIRE_CONNECTION_ID, and the CID of path 0 is freed. */
#define MULTIPATH_FLOW_FRAMES_ACK_VALUE 25

int multipath_flow_frames_ack_test(void)
{
    int ret = 0;
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = NULL;
    picoquic_packet_t* packet = NULL;
    const uint64_t frame_types[3] = { picoquic_frame_type_max_path_id,
        picoquic_frame_type_paths_blocked, picoquic_frame_type_path_cid_blocked };

    if (picoquic_test_set_minimal_cnx(&quic, &cnx) != 0) {
        ret = -1;
    }
    else if ((packet = picoquic_create_packet(quic)) == NULL) {
        ret = -1;
    }
    else {
        multipath_abandon_stash_config(cnx);
        packet->ptype = picoquic_packet_1rtt_protected;
        packet->pc = picoquic_packet_context_application;
        packet->offset = 0;
        packet->length = 32;
    }

    for (int i = 0; ret == 0 && i < 3; i++) {
        uint8_t* bytes = packet->bytes;
        uint8_t* bytes_max = packet->bytes + packet->length;
        picoquic_remote_cnxid_stash_t* stash = NULL;

        cnx->path[0]->sending_path_cid_blocked_frame = 1;
        /* The frame, then padding. PATH_CID_BLOCKED has the path ID before the value. */
        if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, frame_types[i])) == NULL ||
            (frame_types[i] == picoquic_frame_type_path_cid_blocked &&
                (bytes = picoquic_frames_varint_encode(bytes, bytes_max, 0)) == NULL) ||
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, MULTIPATH_FLOW_FRAMES_ACK_VALUE)) == NULL) {
            ret = -1;
        }
        else {
            memset(bytes, 0, bytes_max - bytes);
            picoquic_process_ack_of_frames(cnx, packet, 0);
            stash = picoquic_find_or_create_remote_cnxid_stash(cnx, 0, 0);

            if (stash == NULL || stash->cnxid_stash_first == NULL ||
                stash->cnxid_stash_first != cnx->path[0]->first_tuple->p_remote_cnxid) {
                DBG_PRINTF("ACK of frame 0x%" PRIx64 " removed the CID used by path 0", frame_types[i]);
                /* The CID was freed. Do not read it when deleting the connection */
                cnx->path[0]->first_tuple->p_remote_cnxid = NULL;
                ret = -1;
            }
            else if (frame_types[i] == picoquic_frame_type_max_path_id &&
                cnx->max_path_id_acknowledged != MULTIPATH_FLOW_FRAMES_ACK_VALUE) {
                DBG_PRINTF("Max path ID acknowledged: %" PRIu64, cnx->max_path_id_acknowledged);
                ret = -1;
            }
            else if (frame_types[i] == picoquic_frame_type_paths_blocked &&
                cnx->paths_blocked_acknowledged != MULTIPATH_FLOW_FRAMES_ACK_VALUE) {
                DBG_PRINTF("Paths blocked acknowledged: %" PRIu64, cnx->paths_blocked_acknowledged);
                ret = -1;
            }
            else if (frame_types[i] == picoquic_frame_type_path_cid_blocked &&
                cnx->path[0]->sending_path_cid_blocked_frame) {
                DBG_PRINTF("%s", "Path CID blocked frame not marked as acknowledged");
                ret = -1;
            }
        }
    }

    if (packet != NULL) {
        picoquic_recycle_packet(quic, packet);
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);
    return ret;
}

/* A lost MAX_PATH_ID frame with the last value sent is repeated until the peer acknowledges it. */
int multipath_max_path_id_repeat_test(void)
{
    int ret = 0;
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = NULL;
    uint8_t frame[16];
    int more_data = 0;
    int no_need_to_repeat = 0;
    int do_not_detect_spurious = 0;
    int is_preemptive_needed = 0;
    uint8_t* bytes_next = picoquic_format_max_path_id_frame(frame, frame + sizeof(frame), 3, &more_data);

    if (picoquic_test_set_minimal_cnx(&quic, &cnx) != 0) {
        ret = -1;
    }
    /* The frame with the value 3 is lost, first before the ACK of that value, then after it. */
    for (int acked = 0; ret == 0 && acked < 2; acked++) {
        cnx->max_path_id_local = 3;
        cnx->max_path_id_acknowledged = 2 + acked;
        if (picoquic_check_frame_needs_repeat(cnx, frame, bytes_next - frame, picoquic_packet_1rtt_protected,
            &no_need_to_repeat, &do_not_detect_spurious, &is_preemptive_needed) != 0 ||
            no_need_to_repeat != acked) {
            DBG_PRINTF("MAX_PATH_ID 3, acked %" PRIu64 ": no need to repeat is %d",
                cnx->max_path_id_acknowledged, no_need_to_repeat);
            ret = -1;
        }
    }

    if (cnx != NULL) {
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/* A lost PATH_ABANDON is repeated until it is acked, even if the peer abandoned the path too (issue #2206). */
int multipath_abandon_repeat_test(void)
{
    int ret = 0;
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = NULL;
    picoquic_packet_t* packet = NULL;
    int more_data = 0;
    int no_need_to_repeat = 0;
    int do_not_detect_spurious = 0;
    int is_preemptive_needed = 0;

    if (picoquic_test_set_minimal_cnx(&quic, &cnx) != 0 || (packet = picoquic_create_packet(quic)) == NULL) {
        ret = -1;
    }
    else {
        uint8_t* bytes_next = picoquic_format_path_abandon_frame(packet->bytes, packet->bytes + sizeof(packet->bytes),
            &more_data, cnx->path[0]->unique_path_id, 0);

        multipath_abandon_stash_config(cnx);
        packet->ptype = picoquic_packet_1rtt_protected;
        packet->pc = picoquic_packet_context_application;
        packet->offset = 0;
        packet->length = bytes_next - packet->bytes;
    }
    /* Round 0: no news from the peer, round 1: the peer abandoned the path, round 2: the frame was acked. */
    for (int round = 0; ret == 0 && round < 3; round++) {
        cnx->path[0]->path_abandon_received = (round == 1);
        if (round == 2) {
            picoquic_process_ack_of_frames(cnx, packet, 0);
        }
        if (picoquic_check_frame_needs_repeat(cnx, packet->bytes, packet->length, picoquic_packet_1rtt_protected,
            &no_need_to_repeat, &do_not_detect_spurious, &is_preemptive_needed) != 0 ||
            no_need_to_repeat != (round == 2)) {
            DBG_PRINTF("PATH_ABANDON, round %d: no need to repeat is %d", round, no_need_to_repeat);
            ret = -1;
        }
    }

    if (packet != NULL) {
        picoquic_recycle_packet(quic, packet);
    }
    if (cnx != NULL) {
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/* A path is deleted before the timer of its last packet expires: the frames in that packet are repeated on another path (issue #2511). */
int multipath_abandon_pending_test(void)
{
    uint64_t simulated_time = 1000000;
    uint64_t next_wake_time = UINT64_MAX;
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = NULL;
    picoquic_packet_t* packet = NULL;
    picoquic_stream_head_t* stream = NULL;
    const uint8_t stream_frame[] = { picoquic_frame_type_stream_range_min | 3, 0, 2, 'h', 'i' };
    uint8_t buffer[PICOQUIC_MAX_PACKET_SIZE];
    int ret = picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time);

    if (ret == 0) {
        multipath_abandon_stash_config(cnx);
        cnx->cnx_state = picoquic_state_ready;
        cnx->maxdata_local = 0x1000;
        if (picoquic_create_path(cnx, simulated_time, NULL, NULL, 0, 1) != 1 ||
            picoquic_add_to_stream(cnx, 0, NULL, 0, 0) != 0 ||
            (stream = picoquic_find_stream(cnx, 0)) == NULL || (packet = picoquic_create_packet(quic)) == NULL) {
            ret = -1;
        }
    }

    if (ret == 0) {
        /* Send a stream frame with FIN and a MAX_DATA frame on path 1, after several timeouts */
        uint8_t* bytes = packet->bytes;

        stream->sent_offset = 2;
        stream->fin_sent = 1;
        memcpy(bytes, stream_frame, sizeof(stream_frame));
        bytes += sizeof(stream_frame);
        *bytes++ = picoquic_frame_type_max_data;
        bytes = picoquic_frames_varint_encode(bytes, packet->bytes + sizeof(packet->bytes), cnx->maxdata_local);
        packet->ptype = picoquic_packet_1rtt_protected;
        packet->pc = picoquic_packet_context_application;
        packet->send_time = simulated_time;
        packet->send_path = cnx->path[1];
        packet->length = bytes - packet->bytes;
        picoquic_set_path_nb_retransmit(cnx->path[1], 4);
        picoquic_queue_for_retransmit(cnx, cnx->path[1], packet, packet->length, simulated_time);
        picoquic_demote_path(cnx, 1, simulated_time, 0);

        if (simulated_time + picoquic_current_retransmit_timer(cnx, cnx->path[1]) <= cnx->path[1]->demotion_time) {
            DBG_PRINTF("%s", "The retransmit timer expires before the path is deleted");
            ret = -1;
        }
    }

    if (ret == 0) {
        simulated_time = cnx->path[1]->demotion_time;
        picoquic_delete_abandoned_paths(cnx, simulated_time, &next_wake_time);
        if (cnx->nb_paths != 1) {
            DBG_PRINTF("Expected 1 path after deletion, got %d", cnx->nb_paths);
            ret = -1;
        }
        else if (!packet->is_queued_for_data_repeat || packet->send_path != NULL) {
            DBG_PRINTF("%s", "The packet is not queued for repeat, or still points to the deleted path");
            ret = -1;
        }
    }

    if (ret == 0) {
        int more_data = 0;
        int is_pure_ack = 1;
        int stream_tried_and_failed = 0;
        int stream_data_found = 0;
        int max_data_found = 0;
        const uint8_t* next_frame = buffer;
        uint8_t* bytes = picoquic_copy_stream_frames_for_retransmit(cnx, cnx->path[0], buffer, buffer + sizeof(buffer),
            UINT64_MAX, &more_data, &is_pure_ack, &stream_tried_and_failed);

        while (bytes != NULL && next_frame != NULL && next_frame < bytes) {
            uint64_t stream_id = 0;
            uint64_t offset = 0;
            size_t data_length = 0;
            size_t consumed = 0;
            int fin = 0;
            int pure_ack = 0;

            if (PICOQUIC_IN_RANGE(*next_frame, picoquic_frame_type_stream_range_min, picoquic_frame_type_stream_range_max) &&
                picoquic_parse_stream_header(next_frame, bytes - next_frame, &stream_id, &offset, &data_length, &fin, &consumed) == 0) {
                stream_data_found |= (stream_id == 0 && offset == 0 && data_length == 2 && fin &&
                    memcmp(next_frame + consumed, "hi", 2) == 0);
            }
            next_frame = (picoquic_skip_frame(next_frame, bytes - next_frame, &consumed, &pure_ack) == 0) ? next_frame + consumed : NULL;
        }
        if (!stream_data_found) {
            DBG_PRINTF("%s", "The stream data or the FIN is not repeated");
            ret = -1;
        }
        for (picoquic_misc_frame_header_t* misc = cnx->first_misc_frame; misc != NULL; misc = misc->next_misc_frame) {
            max_data_found |= (((uint8_t*)misc)[sizeof(picoquic_misc_frame_header_t)] == picoquic_frame_type_max_data);
        }
        if (!max_data_found) {
            DBG_PRINTF("%s", "The MAX_DATA frame is not repeated");
            ret = -1;
        }
    }

    if (cnx != NULL) {
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/* A lost OBSERVED_ADDRESS is not copied, as the copy could be sent on another path (issue #2206). */
int multipath_observed_address_repeat_test(void)
{
    int ret = 0;
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = NULL;
    uint8_t frame[32];
    uint8_t addr[16] = { 10, 0, 0, 1 };
    const uint64_t frame_types[2] = { picoquic_frame_type_observed_address_v4, picoquic_frame_type_observed_address_v6 };

    if (picoquic_test_set_minimal_cnx(&quic, &cnx) != 0) {
        ret = -1;
    }
    else {
        multipath_abandon_stash_config(cnx);
        cnx->is_address_discovery_provider = 1;
    }

    for (int i = 0; ret == 0 && i < 2; i++) {
        int more_data = 0;
        int no_need_to_repeat = 0;
        int do_not_detect_spurious = 0;
        int is_preemptive_needed = 0;
        uint8_t* bytes_next = picoquic_format_observed_address_frame(frame, frame + sizeof(frame), frame_types[i],
            1, addr, 4433, &more_data);

        if (picoquic_check_frame_needs_repeat(cnx, frame, bytes_next - frame, picoquic_packet_1rtt_protected,
            &no_need_to_repeat, &do_not_detect_spurious, &is_preemptive_needed) != 0 ||
            !no_need_to_repeat) {
            DBG_PRINTF("OBSERVED_ADDRESS 0x%" PRIx64 ": no need to repeat is %d", frame_types[i], no_need_to_repeat);
            ret = -1;
        }
    }

    if (cnx != NULL) {
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/* A new path never gets an ID already used by another path, even when no other ID is allowed. */
int multipath_unique_path_id_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t unique_path_id = 0;
    struct sockaddr_in addr_local;
    struct sockaddr_in addr_peer;
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = NULL;
    int ret = picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time);

    if (ret == 0) {
        multipath_abandon_stash_config(cnx);
    }

    multipath_abandon_stash_addr(&addr_local, 1234);
    multipath_abandon_stash_addr(&addr_peer, 4321);
    if (ret == 0) {
        /* Path IDs are only usable once their local CID list holds CIDs. */
        cnx->remote_parameters.active_connection_id_limit = 2;
        multipath_abandon_stash_refill(cnx, simulated_time);
        /* Path ID 1 is taken, for example by a path the peer started, and the peer allows no higher ID. */
        if (picoquic_create_path(cnx, simulated_time, (struct sockaddr*)&addr_local, (struct sockaddr*)&addr_peer, 0, 1) < 0) {
            DBG_PRINTF("%s", "Cannot create the path with ID 1");
            ret = -1;
        }
        cnx->unique_path_id_next = 1;
        cnx->max_path_id_remote = 1;
    }
    if (ret == 0 && (unique_path_id = picoquic_find_avalaible_unique_path_id(cnx, UINT64_MAX)) != UINT64_MAX) {
        DBG_PRINTF("Path ID %" PRIu64 " returned, but all allowed IDs are in use", unique_path_id);
        ret = -1;
    }
    if (ret == 0) {
        /* Once the peer allows ID 2, it is the next one. */
        cnx->max_path_id_remote = 2;
        if ((unique_path_id = picoquic_find_avalaible_unique_path_id(cnx, UINT64_MAX)) != 2 ||
            cnx->unique_path_id_next != 3) {
            DBG_PRINTF("Path ID %" PRIu64 ", next %" PRIu64 ", expected 2 and 3", unique_path_id, cnx->unique_path_id_next);
            ret = -1;
        }
    }

    if (cnx != NULL) {
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/* The PATH_ACK ack delay is the time since the largest packet was received on that path. */
int multipath_ack_delay_test(void)
{
    int ret = 0;
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = NULL;
    uint8_t bytes[256];
    uint8_t* bytes_next = NULL;
    int more_data = 0;
    uint64_t num_block = 0;
    uint64_t path_id = UINT64_MAX;
    uint64_t largest = 0;
    uint64_t ack_delay = 0;
    size_t consumed = 0;
    const uint64_t largest_time = 20000;
    const uint64_t expected_delay = 5000;

    if (picoquic_test_set_minimal_cnx(&quic, &cnx) != 0) {
        ret = -1;
    }
    else {
        cnx->is_multipath_enabled = 1;
        for (uint64_t pn = 0; ret == 0 && pn < 4; pn++) {
            ret = picoquic_record_pn_received(cnx, picoquic_packet_context_application, NULL, pn,
                (pn < 3) ? 10000 : largest_time);
        }
        if (ret == 0) {
            bytes_next = picoquic_format_ack_frame(cnx, bytes, bytes + sizeof(bytes), &more_data,
                largest_time + expected_delay, picoquic_packet_context_application, 0);
            if (bytes_next == NULL || bytes_next == bytes || bytes[0] != picoquic_frame_type_path_ack) {
                DBG_PRINTF("%s", "No PATH_ACK frame formatted");
                ret = -1;
            }
            else if (picoquic_parse_ack_header(bytes, bytes_next - bytes, &num_block, &path_id, &largest,
                &ack_delay, &consumed, cnx->local_parameters.ack_delay_exponent) != 0) {
                DBG_PRINTF("%s", "Cannot parse PATH_ACK frame");
                ret = -1;
            }
            else if (path_id != 0 || largest != 3 || ack_delay != expected_delay) {
                DBG_PRINTF("PATH_ACK path %" PRIu64 ", largest %" PRIu64 ", ack delay %" PRIu64 ", expected 0, 3, %" PRIu64,
                    path_id, largest, ack_delay, expected_delay);
                ret = -1;
            }
        }
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/* A path is stalled if the peer is active but our oldest unacknowledged packet is older than 2 RTT plus ack delay.
 * When pure ACKs are ignored, only an old ack-eliciting packet makes the path stalled. */
int multipath_ack_path_stalled_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 1000000;
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = NULL;
    picoquic_packet_t* oldest = (picoquic_packet_t*)calloc(1, sizeof(picoquic_packet_t));

    if (oldest == NULL || picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        uint64_t delay;
        struct {
            uint64_t sent_ago;
            uint64_t received_ago;
            int has_pending;
            int is_ack_eliciting;
            int ignore_pure_ack;
            uint64_t requested_delay; /* Largest delay in the ACK_FREQUENCY frames sent */
            int expected;
        } cases[] = { { 0, 0, 0, 0, 0, 0, 0 }, { 60000, 5000, 1, 0, 0, 0, 0 }, { 70000, 5000, 1, 0, 0, 0, 1 }, { 70000, 30000, 1, 0, 0, 0, 0 },
            { 70000, 5000, 1, 0, 1, 0, 0 }, { 70000, 5000, 1, 1, 1, 0, 1 }, { 70000, 5000, 1, 0, 0, 35000, 0 }, { 80000, 5000, 1, 0, 0, 35000, 1 },
            { 70000, 5000, 1, 0, 0, 10000, 1 } };

        cnx->is_multipath_enabled = 1;
        path_x->smoothed_rtt = 20000;
        cnx->remote_parameters.max_ack_delay = 25000;
        for (size_t i = 0; ret == 0 && i < sizeof(cases) / sizeof(cases[0]); i++) {
            int stalled;
            cnx->ack_frequency_delay_max = cases[i].requested_delay;
            delay = 2 * path_x->smoothed_rtt + picoquic_peer_max_ack_delay(cnx);
            oldest->send_time = simulated_time - cases[i].sent_ago;
            oldest->is_evaluated = 1;
            oldest->is_ack_eliciting = cases[i].is_ack_eliciting;
            path_x->pkt_ctx.pending_first = (cases[i].has_pending) ? oldest : NULL;
            cnx->latest_receive_time = simulated_time - cases[i].received_ago;
            stalled = picoquic_is_ack_path_stalled(cnx, path_x, simulated_time, cases[i].ignore_pure_ack);
            if (stalled != cases[i].expected) {
                DBG_PRINTF("Case %zu: stalled %d, expected %d (threshold %" PRIu64 ")", i, stalled, cases[i].expected, delay);
                ret = -1;
            }
        }
        path_x->pkt_ctx.pending_first = NULL;
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    if (oldest != NULL) {
        free(oldest);
    }
    return ret;
}

static int multipath_nominal_ack_path_index(picoquic_cnx_t* cnx, uint64_t current_time, picoquic_path_t** next_path)
{
    int nominal = -1;
    uint64_t next_wake_time = UINT64_MAX;
    picoquic_tuple_t* next_tuple = NULL;

    picoquic_select_next_path_tuple(cnx, current_time, &next_wake_time, next_path, &next_tuple);
    for (int i = 0; i < cnx->nb_paths; i++) {
        if (cnx->path[i]->is_nominal_ack_path) {
            nominal = i;
        }
    }
    return nominal;
}

/* The nominal ack path is sticky: it only changes if it stalls, or if a healthy path has a clearly lower RTT.
 * If the only available path stalls with an ack-eliciting packet, ACKs go on a healthy backup path, which stays backup. */
int multipath_nominal_ack_path_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 1000000;
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = NULL;
    struct sockaddr_storage peer = { 0 };
    picoquic_packet_t* oldest = (picoquic_packet_t*)calloc(1, sizeof(picoquic_packet_t));

    if (oldest == NULL || picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* next_path = NULL;
        int nominal;

        cnx->is_multipath_enabled = 1;
        cnx->cnx_state = picoquic_state_ready;
        cnx->remote_parameters.max_ack_delay = 25000;
        cnx->latest_receive_time = simulated_time;
        if (picoquic_create_path(cnx, simulated_time, NULL, (struct sockaddr*)&peer, 0, 1) < 0 || cnx->nb_paths != 2) {
            DBG_PRINTF("%s", "Cannot create the second path");
            ret = -1;
        }
        for (int i = 0; ret == 0 && i < 2; i++) {
            cnx->path[i]->first_tuple->challenge_verified = 1;
            cnx->path[i]->first_tuple->challenge_required = 0;
            cnx->path[i]->smoothed_rtt = 20000;
            cnx->path[i]->rtt_min = 20000;
        }
        if (ret == 0) {
            /* Lowest rtt_min wins at first */
            cnx->path[1]->rtt_min = 21000;
            if ((nominal = multipath_nominal_ack_path_index(cnx, simulated_time, &next_path)) != 0) {
                DBG_PRINTF("Initial nominal path %d, expected 0", nominal);
                ret = -1;
            }
        }
        if (ret == 0) {
            /* A slightly lower RTT does not move the nominal path */
            cnx->path[1]->rtt_min = 19000;
            if ((nominal = multipath_nominal_ack_path_index(cnx, simulated_time, &next_path)) != 0) {
                DBG_PRINTF("Nominal path %d after small RTT change, expected 0", nominal);
                ret = -1;
            }
        }
        if (ret == 0) {
            /* A clearly lower RTT does */
            cnx->path[1]->rtt_min = 15000;
            if ((nominal = multipath_nominal_ack_path_index(cnx, simulated_time, &next_path)) != 1) {
                DBG_PRINTF("Nominal path %d after large RTT change, expected 1", nominal);
                ret = -1;
            }
        }
        if (ret == 0) {
            /* A stalled path is abandoned */
            oldest->send_time = simulated_time - 100000;
            oldest->is_evaluated = 1;
            oldest->is_ack_eliciting = 1;
            cnx->path[1]->pkt_ctx.pending_first = oldest;
            nominal = multipath_nominal_ack_path_index(cnx, simulated_time, &next_path);
            cnx->path[1]->pkt_ctx.pending_first = NULL;
            if (nominal != 0) {
                DBG_PRINTF("Nominal path %d after stall of path 1, expected 0", nominal);
                ret = -1;
            }
        }
        if (ret == 0) {
            /* Only path 0 is available, and only an old pure ACK is pending: ACKs stay on path 0 */
            cnx->path[1]->path_is_backup = 1;
            oldest->is_evaluated = 1;
            oldest->is_ack_eliciting = 0;
            cnx->path[0]->pkt_ctx.pending_first = oldest;
            picoquic_set_ack_needed(cnx, simulated_time, picoquic_packet_context_application, cnx->path[0], 1);
            nominal = multipath_nominal_ack_path_index(cnx, simulated_time, &next_path);
            cnx->path[0]->pkt_ctx.pending_first = NULL;
            if (nominal != 0 || next_path != cnx->path[0]) {
                DBG_PRINTF("Pure ACK pending on path 0: nominal %d, selected path %d, expected 0, 0", nominal,
                    (next_path == cnx->path[1]) ? 1 : 0);
                ret = -1;
            }
        }
        if (ret == 0) {
            /* Only path 0 is available and it stalls: the ACK goes on backup path 1, which remains backup */
            oldest->is_ack_eliciting = 1;
            cnx->path[0]->pkt_ctx.pending_first = oldest;
            picoquic_set_ack_needed(cnx, simulated_time, picoquic_packet_context_application, cnx->path[0], 1);
            nominal = multipath_nominal_ack_path_index(cnx, simulated_time, &next_path);
            cnx->path[0]->pkt_ctx.pending_first = NULL;
            if (nominal != 1 || next_path != cnx->path[1] || !cnx->path[1]->path_is_backup) {
                DBG_PRINTF("Stalled path 0: nominal %d, selected path %d, backup %d, expected 1, 1, 1", nominal,
                    (next_path == cnx->path[1]) ? 1 : 0, cnx->path[1]->path_is_backup);
                ret = -1;
            }
        }
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    if (oldest != NULL) {
        free(oldest);
    }
    return ret;
}

/* Set up a connection with two or three verified paths. Path 2 uses the same addresses and links as path 1. */
static int multipath_stream_af_init(picoquic_test_tls_api_ctx_t** p_test_ctx, int nb_paths, uint8_t test_id, uint64_t* simulated_time)
{
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_connection_id_t initial_cid = { {0x1b, 0x11, 0xaf, 4, 5, 6, 7, 8}, 8 };
    picoquic_tp_t server_parameters;
    int ret;

    initial_cid.id[3] = test_id;
    ret = tls_api_init_ctx_ex2(p_test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, simulated_time, NULL, NULL, 0, 1, 0, &initial_cid,
        8, 0, 0, 0);

    if (ret == 0 && (test_ctx = *p_test_ctx) == NULL) {
        ret = -1;
    }

    if (ret == 0) {
        multipath_init_params(&server_parameters, 0);
        server_parameters.max_datagram_frame_size = PICOQUIC_MAX_PACKET_SIZE;
        picoquic_set_default_tp(test_ctx->qserver, &server_parameters);
        test_ctx->cnx_client->local_parameters.initial_max_path_id = 3;
        test_ctx->cnx_client->local_parameters.max_datagram_frame_size = PICOQUIC_MAX_PACKET_SIZE;
        picoquic_start_client_cnx(test_ctx->cnx_client);
        ret = tls_api_connection_loop(test_ctx, &test_ctx->loss_mask_default, 2 * test_ctx->s_to_c_link->microsec_latency, simulated_time);
    }

    if (ret == 0) {
        ret = wait_client_connection_ready(test_ctx, simulated_time);
    }

    if (ret == 0) {
        ret = multipath_test_add_links(test_ctx, 0);
    }

    for (int i = 1; ret == 0 && i < nb_paths; i++) {
        ret = picoquic_probe_new_path(test_ctx->cnx_client, (struct sockaddr*)&test_ctx->server_addr,
            (struct sockaddr*)&test_ctx->client_addr_2, *simulated_time);
        if (ret == 0 && i == 1) {
            ret = wait_multipath_ready(test_ctx, simulated_time);
        }
    }

    if (ret == 0) {
        /* Let the path setup complete */
        ret = tls_api_wait_for_timeout(test_ctx, simulated_time, 1000000);
    }

    for (int i = 0; ret == 0 && i < 2; i++) {
        picoquic_cnx_t* cnx = (i == 0) ? test_ctx->cnx_client : test_ctx->cnx_server;

        if (cnx->nb_paths != nb_paths || !cnx->path[nb_paths - 1]->first_tuple->challenge_verified) {
            DBG_PRINTF("Expected %d paths, got %d, last one verified: %d", nb_paths, cnx->nb_paths,
                cnx->path[cnx->nb_paths - 1]->first_tuple->challenge_verified);
            ret = -1;
        }
    }

    return ret;
}

/* A large stream is pinned to path 0, and a small stream to path 1. The small stream must not wait for path 0.
 * Path 1 is a backup path, or there is an idle third path. */
static int multipath_stream_af_ready_one(int is_server_sending, int is_backup)
{
    uint64_t simulated_time = 0;
    uint64_t time_out;
    uint64_t large_stream_id = (is_server_sending) ? 1 : 0;
    uint64_t small_stream_id = large_stream_id + 4;
    size_t large_size = 400000;
    size_t small_size = 60000;
    uint8_t* data = (uint8_t*)calloc(1, large_size);
    int was_active = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    int ret = multipath_stream_af_init(&test_ctx, (is_backup) ? 2 : 3, (uint8_t)(2 * is_server_sending + is_backup), &simulated_time);

    if (data == NULL) {
        ret = -1;
    }

    if (ret == 0) {
        picoquic_cnx_t* cnx = (is_server_sending) ? test_ctx->cnx_server : test_ctx->cnx_client;
        picoquic_cnx_t* cnx_receive = (is_server_sending) ? test_ctx->cnx_client : test_ctx->cnx_server;
        picoquic_stream_head_t* stream = NULL;

        cnx->path[1]->path_is_backup = is_backup;
        if (picoquic_add_to_stream(cnx, large_stream_id, data, large_size, 1) != 0 ||
            picoquic_set_stream_path_affinity(cnx, large_stream_id, 0) != 0 ||
            picoquic_add_to_stream(cnx, small_stream_id, data, small_size, 1) != 0 ||
            picoquic_set_stream_path_affinity(cnx, small_stream_id, 1) != 0) {
            DBG_PRINTF("%s", "Cannot queue the streams");
            ret = -1;
        }
        time_out = simulated_time + 100000;
        while (ret == 0 && simulated_time < time_out &&
            ((stream = picoquic_find_stream(cnx_receive, small_stream_id)) == NULL || stream->consumed_offset < small_size)) {
            ret = tls_api_one_sim_round(test_ctx, &simulated_time, time_out, &was_active);
        }
        if (ret == 0 && (stream == NULL || stream->consumed_offset < small_size)) {
            DBG_PRINTF("Server sending: %d, backup: %d, received only %" PRIu64 " bytes of the small stream",
                is_server_sending, is_backup, (stream == NULL) ? 0 : stream->consumed_offset);
            ret = -1;
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    if (data != NULL) {
        free(data);
    }

    return ret;
}

int multipath_stream_af_ready_test(void)
{
    int ret = 0;

    for (int i = 0; ret == 0 && i < 4; i++) {
        ret = multipath_stream_af_ready_one(i / 2, i % 2);
    }

    return ret;
}

/* The paths that have something to send must take turns. By default, each path has a pinned stream. */
typedef struct st_multipath_turns_case_t {
    int nb_paths;
    int is_backup; /* Paths 1 and 2 are backup paths */
    int is_datagram; /* Paths 1 and 2 have datagrams marked ready, instead of streams */
    int is_cwin_blocked; /* Congestion control blocks path 0 */
    int is_flow_blocked; /* Flow control blocks all streams */
    int is_path_0_empty; /* Path 0 has datagrams marked ready, but the application does not provide any */
    int is_queued; /* Datagrams are queued for any path: a backup path must not send them */
} multipath_turns_case_t;

static const multipath_turns_case_t multipath_turns_cases[] = {
    { 2, 0, 0, 0, 0, 0, 0 },
    { 3, 0, 0, 0, 0, 0, 0 },
    { 3, 1, 0, 1, 0, 0, 0 },
    { 2, 1, 1, 0, 0, 0, 0 },
    { 2, 1, 1, 1, 0, 0, 0 },
    { 2, 1, 1, 0, 1, 0, 0 },
    { 2, 0, 0, 0, 0, 1, 0 },
    { 2, 1, 0, 0, 0, 0, 1 }
};

static int multipath_turns_datagram_send(picoquic_cnx_t* UNUSED(cnx), uint64_t unique_path_id, uint8_t* bytes,
    size_t length, void* UNUSED(datagram_ctx))
{
    size_t provided = (unique_path_id == 0) ? 0 : length;
    uint8_t* buffer = picoquic_provide_datagram_buffer_ex(bytes, provided, picoquic_datagram_active_this_path_only);

    if (buffer != NULL) {
        memset(buffer, 0, provided);
    }
    return 0;
}

static int multipath_turns_one(int is_server_sending, int case_id)
{
    const multipath_turns_case_t* spec = &multipath_turns_cases[case_id];
    const int nb_calls = 42;
    uint64_t simulated_time = 0;
    size_t stream_size = 100000;
    uint8_t* data = (uint8_t*)calloc(1, stream_size);
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    int ret = multipath_stream_af_init(&test_ctx, spec->nb_paths, (uint8_t)(0x10 + 0x10 * is_server_sending + case_id), &simulated_time);

    if (data == NULL) {
        ret = -1;
    }

    if (ret == 0) {
        picoquic_cnx_t* cnx = (is_server_sending) ? test_ctx->cnx_server : test_ctx->cnx_client;
        int is_path_0_silent = spec->is_cwin_blocked || spec->is_flow_blocked || spec->is_path_0_empty;
        int expected = nb_calls / (spec->nb_paths - is_path_0_silent);
        int nb_sent[3] = { 0, 0, 0 };

        test_ctx->datagram_send_fn = multipath_turns_datagram_send;
        picoquic_enable_path_callbacks(cnx, 1);

        for (int i = 0; ret == 0 && i < spec->nb_paths; i++) {
            picoquic_path_t* path_x = cnx->path[i];

            path_x->cwin = (i == 0 && spec->is_cwin_blocked) ? 0 : 1000000;
            picoquic_update_pacing_rate(path_x, 1.25e9, 0x10000);
            path_x->path_is_backup = (i > 0 && spec->is_backup);
            if ((i == 0) ? spec->is_path_0_empty : spec->is_datagram) {
                ret = picoquic_mark_datagram_ready_path(cnx, path_x->unique_path_id, 1);
            }
            else {
                uint64_t stream_id = 4 * (uint64_t)i + is_server_sending;
                if ((ret = picoquic_add_to_stream(cnx, stream_id, data, stream_size, 1)) == 0) {
                    ret = picoquic_set_stream_path_affinity(cnx, stream_id, path_x->unique_path_id);
                }
            }
        }
        if (spec->is_flow_blocked) {
            cnx->maxdata_remote = cnx->data_sent;
        }

        for (int i = 0; ret == 0 && i < nb_calls; i++) {
            uint8_t buffer[PICOQUIC_MAX_PACKET_SIZE];
            uint8_t datagram[100] = { 0 };
            uint64_t bytes_sent[3] = { 0, 0, 0 };
            picoquic_misc_frame_header_t* first_datagram;
            size_t length = 0;
            struct sockaddr_storage addr_to;
            struct sockaddr_storage addr_from;
            int if_index = 0;

            for (int j = 0; j < spec->nb_paths; j++) {
                bytes_sent[j] = cnx->path[j]->bytes_sent;
            }
            if (spec->is_queued) {
                ret = picoquic_queue_datagram_frame(cnx, sizeof(datagram), datagram);
            }
            first_datagram = cnx->first_datagram;
            simulated_time += 100;
            if (ret == 0) {
                ret = picoquic_prepare_packet_ex(cnx, simulated_time, buffer, sizeof(buffer), &length, &addr_to, &addr_from, &if_index, NULL);
            }
            for (int j = 0; j < spec->nb_paths; j++) {
                int is_sent = (cnx->path[j]->bytes_sent > bytes_sent[j]);
                nb_sent[j] += is_sent;
                if (is_sent && cnx->path[j]->path_is_backup && cnx->first_datagram != first_datagram) {
                    DBG_PRINTF("Queued datagram sent on backup path %d", j);
                    ret = -1;
                }
            }
        }

        for (int i = 0; ret == 0 && i < spec->nb_paths; i++) {
            int expected_i = (i == 0 && is_path_0_silent) ? 0 : expected;
            if (nb_sent[i] < expected_i - 1 || nb_sent[i] > expected_i + 1) {
                DBG_PRINTF("Server sending: %d, case %d: packets per path: %d, %d, %d, expected %d on path %d", is_server_sending, case_id,
                    nb_sent[0], nb_sent[1], nb_sent[2], expected_i, i);
                ret = -1;
            }
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    if (data != NULL) {
        free(data);
    }

    return ret;
}

int multipath_turns_test(void)
{
    int ret = 0;
    int nb_cases = (int)(sizeof(multipath_turns_cases) / sizeof(multipath_turns_case_t));

    for (int i = 0; ret == 0 && i < 2 * nb_cases; i++) {
        ret = multipath_turns_one(i / nb_cases, i % nb_cases);
    }

    return ret;
}

/* The smoothed RTT must keep updating when the first sample came before any packet on the path was acknowledged,
 * as happens for the handshake on path 0 or the challenge on a new path. */
int multipath_srtt_update_test(void)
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
        uint64_t initial_srtt;

        cnx->is_multipath_enabled = 1;
        cnx->cnx_state = picoquic_state_ready;
        /* First sample from the challenge, before any acknowledgement on the path */
        path_x->pkt_ctx.highest_acknowledged = UINT64_MAX;
        picoquic_update_path_rtt(cnx, path_x, -1, simulated_time - 600000, simulated_time, 0, 0);
        initial_srtt = path_x->smoothed_rtt;
        /* Then acknowledged samples of 300 ms, spaced by more than RTT/4 */
        for (uint64_t pn = 1; pn <= 4; pn++) {
            simulated_time += 200000;
            path_x->pkt_ctx.highest_acknowledged = pn;
            picoquic_update_path_rtt(cnx, path_x, picoquic_epoch_1rtt, simulated_time - 300000, simulated_time, 0, 0);
        }
        if (initial_srtt != 600000 || path_x->smoothed_rtt >= initial_srtt) {
            DBG_PRINTF("Smoothed RTT %" PRIu64 " after samples of 300 ms, initial %" PRIu64,
                path_x->smoothed_rtt, initial_srtt);
            ret = -1;
        }
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/* CID rotation after idle periods, with two paths. After each idle period, the client
 * rotates its CIDs, and the server renews its own CID for each path, retiring the old one.
 * Path 0 becomes much slower just after the idle period, as a radio waking up would, so the
 * server's RTT estimate is stale: it declares path 0 packets lost too early and repeats
 * their frames on path 1. The retirement can then reach the client before packets sent
 * with the old CID on path 0. The client must not answer them with stateless resets. */
#define MULTIPATH_IDLE_ROTATION_CYCLES 6

static int multipath_idle_rotation_wait_stream(picoquic_test_tls_api_ctx_t* test_ctx, uint64_t* simulated_time, size_t stream_index)
{
    int ret = 0;
    int was_active = 0;
    int nb_trials = 0;
    uint64_t time_out = *simulated_time + 10000000;

    while (ret == 0 && test_ctx->test_stream[stream_index].r_received == 0 &&
        test_ctx->cnx_client->cnx_state == picoquic_state_ready && test_ctx->cnx_server->cnx_state == picoquic_state_ready) {
        if (++nb_trials > 100000 || *simulated_time > time_out) {
            DBG_PRINTF("Stream %zu not completed at time %" PRIu64, stream_index, *simulated_time);
            ret = -1;
        }
        else {
            ret = tls_api_one_sim_round(test_ctx, simulated_time, time_out, &was_active);
        }
    }
    return ret;
}

#define MULTIPATH_IDLE_ROTATION_LATENCY 10000

static void multipath_idle_rotation_set_latency_0(picoquic_test_tls_api_ctx_t* test_ctx, uint64_t latency)
{
    test_ctx->c_to_s_link->microsec_latency = latency;
    test_ctx->s_to_c_link->microsec_latency = latency;
}

static int multipath_idle_rotation_test_one(uint8_t test_id, uint64_t wake_latency_0, size_t q_len, size_t r_len)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_connection_id_t initial_cid = { {0x1b, 0x11, 0x1d, 0x1e, test_id, 6, 7, 8}, 8 };
    picoquic_tp_t server_parameters;
    test_api_stream_desc_t test_scenario_multipath_idle_rotation[MULTIPATH_IDLE_ROTATION_CYCLES];
    int ret = tls_api_init_ctx_ex2(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid,
        8, 0, 0, 0);

    /* One stream per cycle; streams after the first are only started by the test, after an idle period. */
    for (size_t i = 0; i < MULTIPATH_IDLE_ROTATION_CYCLES; i++) {
        test_scenario_multipath_idle_rotation[i].stream_id = 4 * (i + 1);
        test_scenario_multipath_idle_rotation[i].previous_stream_id = (i == 0) ? 0 : 10000 + i;
        test_scenario_multipath_idle_rotation[i].q_len = q_len;
        test_scenario_multipath_idle_rotation[i].r_len = r_len;
    }

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }
    if (ret == 0) {
        /* Path 1 (created later) keeps the default 10 ms latency. */
        multipath_idle_rotation_set_latency_0(test_ctx, MULTIPATH_IDLE_ROTATION_LATENCY);
        picoquic_set_qlog(test_ctx->qserver, ".");
        picoquic_set_qlog(test_ctx->qclient, ".");
        multipath_init_params(&server_parameters, 0);
        picoquic_set_default_tp(test_ctx->qserver, &server_parameters);
        test_ctx->cnx_client->local_parameters.initial_max_path_id = 3;
        picoquic_start_client_cnx(test_ctx->cnx_client);
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 2 * test_ctx->s_to_c_link->microsec_latency, &simulated_time);
    }
    if (ret == 0 && (!test_ctx->cnx_client->is_multipath_enabled || !test_ctx->cnx_server->is_multipath_enabled)) {
        DBG_PRINTF("%s", "Multipath not negotiated");
        ret = -1;
    }
    if (ret == 0) {
        ret = wait_client_connection_ready(test_ctx, &simulated_time);
    }
    if (ret == 0) {
        ret = test_api_init_send_recv_scenario(test_ctx, test_scenario_multipath_idle_rotation, sizeof(test_scenario_multipath_idle_rotation));
    }
    if (ret == 0 && (ret = multipath_test_add_links(test_ctx, 0)) == 0) {
        ret = picoquic_probe_new_path(test_ctx->cnx_client, (struct sockaddr*)&test_ctx->server_addr,
            (struct sockaddr*)&test_ctx->client_addr_2, simulated_time);
    }
    if (ret == 0) {
        ret = wait_multipath_ready(test_ctx, &simulated_time);
    }

    /* Each cycle: complete the exchange, stay idle long enough to trigger the CID rotation, start the next one. */
    for (size_t i = 0; ret == 0 && i < MULTIPATH_IDLE_ROTATION_CYCLES; i++) {
        if (i > 0) {
            /* Path 0 is slow just after the idle period. */
            multipath_idle_rotation_set_latency_0(test_ctx, wake_latency_0);
            ret = test_api_queue_initial_queries(test_ctx, 10000 + i);
        }
        if (ret == 0) {
            ret = multipath_idle_rotation_wait_stream(test_ctx, &simulated_time, i);
        }
        multipath_idle_rotation_set_latency_0(test_ctx, MULTIPATH_IDLE_ROTATION_LATENCY);
        if (ret == 0 && i + 1 < MULTIPATH_IDLE_ROTATION_CYCLES) {
            ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, 11000000);
        }
        if (ret == 0 && (test_ctx->reset_received || test_ctx->cnx_server->cnx_state != picoquic_state_ready ||
            test_ctx->cnx_client->cnx_state != picoquic_state_ready)) {
            DBG_PRINTF("Cycle %zu: reset received %d, client state %d, server state %d", i, test_ctx->reset_received,
                test_ctx->cnx_client->cnx_state, test_ctx->cnx_server->cnx_state);
            ret = -1;
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

int multipath_idle_rotation_test(void)
{
    /* Path 0 goes from 10 ms to 160 ms after each idle period: server sends the data, then client sends the data. */
    int ret = multipath_idle_rotation_test_one(0, 160000, 257, 100000);

    if (ret == 0) {
        ret = multipath_idle_rotation_test_one(1, 160000, 100000, 257);
    }
    return ret;
}

/* Run the path cleanup, and check whether the path is demoted. */
static int multipath_idle_path_check(picoquic_cnx_t* cnx, picoquic_path_t* path_x, uint64_t current_time, int expect_demoted)
{
    int ret = 0;
    uint64_t next_wake_time = UINT64_MAX;

    picoquic_delete_abandoned_paths(cnx, current_time, &next_wake_time);
    if (path_x->path_is_demoted != (unsigned int)expect_demoted) {
        DBG_PRINTF("Time %" PRIu64 ", last sent %" PRIu64 ", last received %" PRIu64 ", demoted %d, expected %d",
            current_time, path_x->latest_sent_time, path_x->last_packet_received_at,
            path_x->path_is_demoted, expect_demoted);
        ret = -1;
    }

    return ret;
}

/* The idle test of the path cleanup abandons a path only if nothing was sent
 * and nothing was received on it for the idle timeout. */
int multipath_idle_path_test(void)
{
    uint64_t simulated_time = 0;
    int path_index = -1;
    int incoming_index = -1;
    struct sockaddr_in addr_local;
    struct sockaddr_in addr_peer;
    picoquic_packet_header ph;
    picoquic_tuple_t* tuple = NULL;
    picoquic_local_cnxid_t* l_cid = NULL;
    picoquic_path_t* path_x = NULL;
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = NULL;
    int ret = picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time);

    if (ret == 0) {
        multipath_abandon_stash_config(cnx);
    }

    multipath_abandon_stash_addr(&addr_local, 1234);
    multipath_abandon_stash_addr(&addr_peer, 4321);
    if (ret == 0) {
        multipath_abandon_stash_refill(cnx, simulated_time);
        if ((ret = multipath_abandon_stash_frame(cnx, 0, 1, simulated_time)) == 0 &&
            ((path_index = picoquic_create_path(cnx, simulated_time, (struct sockaddr*)&addr_local,
            (struct sockaddr*)&addr_peer, 0, 1)) < 0 ||
            (l_cid = picoquic_create_local_cnxid(cnx, 1, NULL, simulated_time)) == NULL)) {
            DBG_PRINTF("%s", "Cannot create the path with ID 1");
            ret = -1;
        }
    }
    if (ret == 0) {
        path_x = cnx->path[path_index];
        path_x->first_tuple->challenge_verified = 1;
        cnx->idle_timeout = 30000000;
        /* A packet was sent on the path, and none was received. */
        simulated_time += 2 * cnx->idle_timeout;
        path_x->latest_sent_time = simulated_time;
        ret = multipath_idle_path_check(cnx, path_x, simulated_time, 0);
    }
    if (ret == 0) {
        /* A packet arrives on the path, and none was sent for the idle timeout. */
        simulated_time += 2 * cnx->idle_timeout;
        memset(&ph, 0, sizeof(ph));
        ph.l_cid = l_cid;
        ph.dest_cnx_id = l_cid->cnx_id;
        if (picoquic_find_incoming_path(cnx, &ph, (struct sockaddr*)&addr_peer, (struct sockaddr*)&addr_local,
            0, simulated_time, &incoming_index, &tuple) != 0 || incoming_index != path_index) {
            DBG_PRINTF("Incoming packet on path index %d, expected %d", incoming_index, path_index);
            ret = -1;
        }
        else {
            ret = multipath_idle_path_check(cnx, path_x, simulated_time, 0);
        }
    }
    if (ret == 0) {
        /* Nothing was sent or received for the idle timeout. */
        simulated_time += 2 * cnx->idle_timeout;
        ret = multipath_idle_path_check(cnx, path_x, simulated_time, 1);
    }

    if (cnx != NULL) {
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/*
 * TODO: Unit test of path selection.
 * The input to path selections include the state of the path,
 * the status set by the peer, the presence of losses, etc.
 * Each test set up a connection context and two path contexts,
 * with stated values for the key variables, then verify that
 * the path selection is as expected.
 * 
 * Key values include:
 * cnx->path[i]->status_set_by_peer
 * cnx->path[i]->path_is_demoted
 * cnx->path[i]->first_tuple->challenge_failed (leads to demotion)
 * cnx->path[i]->first_tuple->response_required (set challenge path)
 * cnx->path[i]->first_tuple->challenge_verified (and next challenge time)
 * cnx->path[i]->challenge_repeat_count
 * cnx->path[i]->nb_retransmit
 * cnx->path[i]->rtt_min
 * picoquic_is_sending_authorized_by_pacing
 * affinity path for the next stream, or is_datagram_ready per path/cnx
 * cnx->path[i]->bytes_in_transit < cnx->path[i]->cwin, cnx->quic->cwin_max
 * then the selection:
 * 1) challenge path;
 * 2) if is_ack_needed, min rtt path for ACK
 * 3) affinity_path, if cwin_ok
 * 4) data path, if cwin ok
 * 5) data path with pacing OK
 * 6) path 0, after setting the timers.
 * 
 * TODO: break that into parts that can be verified!
 */
