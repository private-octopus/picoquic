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
#include "picoquic_lb.h"


/* This file includes a series of tests covering edge cases, typically
 * derived from observing failures in the interop runner. The failures
 * correspond to specific sequences in which specific packets were dropped,
 * leading to a failure state from which the connection did not
 * recover. Many of these failures involve 0-RTT connections.
 */

static char const* edge_case_ticket_file = "edge_case_ticket_file.bin";
static char const* edge_case_token_file = "edge_case_token_file.bin";

static test_api_stream_desc_t test_scenario_edge_case[] = {
    { 4, 0, 128, 1000 }
};

void edge_case_reset_scenario(picoquic_test_tls_api_ctx_t* test_ctx)
{

    for (size_t i = 0; i < test_ctx->nb_test_streams; i++) {
        test_ctx->test_stream[i].q_received = 0;
        test_ctx->test_stream[i].q_sent = 0;
        test_ctx->test_stream[i].r_received = 0;
        test_ctx->test_stream[i].r_sent = 0;
        test_ctx->test_stream[i].q_recv_nb = 0;
        test_ctx->test_stream[i].r_recv_nb = 0;
    }
    test_ctx->sum_data_received_at_server = 0;
    test_ctx->sum_data_received_at_client = 0;
    test_ctx->test_finished = 0;
    test_ctx->streams_finished = 0;
}

int edge_case_prepare(picoquic_test_tls_api_ctx_t** p_test_ctx, uint8_t edge_case_id, int zero_rtt, uint64_t* simulated_time, uint64_t loss_mask, int nb_init_rounds)
{
    picoquic_connection_id_t initial_cid = { { 0xed, 0x9e, 0xca, 0x5e, 0, 0, 0, 0}, 8 };
    uint64_t latency = 17000;
    int ret = 0;
    FILE* F;

    initial_cid.id[4] = edge_case_id;
    initial_cid.id[5] = zero_rtt;

    /* Make sure that the ticket and token files are empty */
    F = picoquic_file_open(edge_case_ticket_file, "wb");
    if (F != NULL) {
        picoquic_file_close(F);
    }
    F = picoquic_file_open(edge_case_token_file, "wb");
    if (F != NULL) {
        picoquic_file_close(F);
    }
    /* Create the test context */
    if (ret == 0) {
        ret = tls_api_init_ctx_ex(p_test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
            PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, simulated_time, edge_case_ticket_file, edge_case_token_file, 0, 1, 0, &initial_cid);
    }
    /* Set the binlog */
    if (ret == 0) {
        picoquic_set_qlog((*p_test_ctx)->qclient, ".");
        picoquic_set_qlog((*p_test_ctx)->qserver, ".");
    }
    /* Set the link latency */
    if (ret == 0) {
        (*p_test_ctx)->c_to_s_link->microsec_latency = latency;
        (*p_test_ctx)->s_to_c_link->microsec_latency = latency;
    }
    /* Set PMTUD policy & ACK Frequency policy */
    if (ret == 0){
        if (edge_case_id == 0xcf) {
            (*p_test_ctx)->cnx_client->local_parameters.min_ack_delay = 0;
            picoquic_cnx_set_pmtud_policy((*p_test_ctx)->cnx_client, picoquic_pmtud_blocked);
        }
        else if (edge_case_id == 0xa1) {
            (*p_test_ctx)->cnx_client->local_parameters.min_ack_delay = 0;
            (*p_test_ctx)->qserver->test_large_server_flight = 1;
            picoquic_cnx_set_pmtud_policy((*p_test_ctx)->cnx_client, picoquic_pmtud_blocked);
        }
        else if (edge_case_id == 0xf1) {
            (*p_test_ctx)->cnx_client->local_parameters.min_ack_delay = 0;
            picoquic_cnx_set_pmtud_policy((*p_test_ctx)->cnx_client, picoquic_pmtud_blocked);
        }
        else if (edge_case_id == 0x5c) {
            (*p_test_ctx)->cnx_client->local_parameters.min_ack_delay = 0;
            picoquic_cnx_set_pmtud_policy((*p_test_ctx)->cnx_client, picoquic_pmtud_blocked);
        }
        else {
            picoquic_cnx_set_pmtud_policy((*p_test_ctx)->cnx_client, picoquic_pmtud_delayed);
            picoquic_set_default_pmtud_policy((*p_test_ctx)->qclient, picoquic_pmtud_delayed);
        }
    }

    /* Prepare to send data */
    if (ret == 0) {
        ret = test_api_init_send_recv_scenario(*p_test_ctx, test_scenario_edge_case, sizeof(test_scenario_edge_case));

        if (ret != 0)
        {
            DBG_PRINTF("Init send receive scenario returns %d\n", ret);
        }
    }

    /* If zero RTT is required, run a single connection */
    if (ret == 0) {
        if (!zero_rtt) {
            int ret = picoquic_start_client_cnx((*p_test_ctx)->cnx_client);

            if (ret != 0)
            {
                DBG_PRINTF("%s", "Could not initialize connection for the client\n");
            }
        }
        else {
            uint32_t ticket_version = 0;
            int ret = tls_api_one_scenario_body_connect(*p_test_ctx, simulated_time, 0, 0);

            /* Finish sending data */
            if (ret == 0) {
                uint64_t zero_loss = 0;
                ret = tls_api_data_sending_loop(*p_test_ctx, &zero_loss, simulated_time, 0);

                if (ret != 0)
                {
                    DBG_PRINTF("Data sending loop returns %d\n", ret);
                }
            }

            if (ret == 0) {
                /* wait for the session ticket to arrive */
                ret = session_resume_wait_for_ticket(*p_test_ctx, simulated_time);
            }

            if (ret == 0) {
                ret = tls_api_one_scenario_body_verify(*p_test_ctx, simulated_time, 1000000);
            }

            if (ret == 0 && (*p_test_ctx)->qclient->p_first_ticket == NULL) {
                DBG_PRINTF("No session ticket after first connection, t=%" PRIu64, *simulated_time);
            }
            else {
                ticket_version = (*p_test_ctx)->qclient->p_first_ticket->version;
            }

            if (ret == 0) {
                /* delete the client connection and create a new one. */
                picoquic_delete_cnx((*p_test_ctx)->cnx_client);
                (*p_test_ctx)->cnx_client = NULL;
                (*p_test_ctx)->cnx_server = NULL;
                edge_case_reset_scenario(*p_test_ctx);
                initial_cid.id[5] = 0;

                (*p_test_ctx)->cnx_client = picoquic_create_cnx((*p_test_ctx)->qclient, initial_cid,
                    picoquic_null_connection_id,
                    (struct sockaddr*)&(*p_test_ctx)->server_addr, *simulated_time,
                    ticket_version, PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, 1);

                if ((*p_test_ctx)->cnx_client == NULL) {
                    ret = -1;

                    if (ret != 0)
                    {
                        DBG_PRINTF("Create second connection returns %d\n", ret);
                    }
                }
            }
            if (ret == 0) {
                /* Start the client connection */
                ret = picoquic_start_client_cnx((*p_test_ctx)->cnx_client);

                if (ret != 0)
                {
                    DBG_PRINTF("Start second connection returns %d\n", ret);
                }
                else {
                    ret = test_api_queue_initial_queries((*p_test_ctx), 0);

                    if (ret != 0)
                    {
                        DBG_PRINTF("Restart scenario returns %d\n", ret);
                    }
                }
            }
        }
    }


    /* Execute the expected number of rounds */
    if (ret == 0) {
        int nb_trials = 0;
        int nb_inactive = 0;
        uint64_t loss_target = loss_mask >> nb_init_rounds;
        loss_target |= loss_mask << (64 - nb_init_rounds);

        (*p_test_ctx)->c_to_s_link->loss_mask = &loss_mask;
        (*p_test_ctx)->s_to_c_link->loss_mask = &loss_mask;

        /* Set preemtive repeat on server */
        if (edge_case_id != 0xf1 && edge_case_id != 0x5c) {
            picoquic_set_preemptive_repeat_policy((*p_test_ctx)->qserver, 1);
        }

        while (ret == 0 && nb_trials < 4*nb_init_rounds && nb_inactive < 256 && loss_mask != loss_target) {
            int was_active = 0;

            nb_trials++;

            ret = tls_api_one_sim_round(*p_test_ctx, simulated_time, 0, &was_active);

            if (ret < 0)
            {
                break;
            }

            if (was_active) {
                nb_inactive = 0;
            }
            else {
                nb_inactive++;
            }

            if ((*p_test_ctx)->test_finished) {
                break;
            }
        }
        if (loss_mask != loss_target) {
            DBG_PRINTF("Stop after %d trials, %d inactive, loss_mask = %" PRIu64,
                nb_trials, nb_inactive, loss_mask);
        }
    }

    return ret;
}

int edge_case_complete(picoquic_test_tls_api_ctx_t* test_ctx, uint64_t* simulated_time, uint64_t duration_max)
{
    int ret = 0;
    uint64_t loss_mask = 0;

    ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, simulated_time);
    if (ret != 0)
    {
        DBG_PRINTF("Connect loop returns %d\n", ret);
    }

    /* Finish sending data */
    test_ctx->immediate_exit = 1;

    if (ret == 0) {
        ret = tls_api_data_sending_loop(test_ctx, &loss_mask, simulated_time, 0);

        if (ret != 0)
        {
            DBG_PRINTF("Data sending loop returns %d\n", ret);
        }
    }

    if (ret == 0) {
        ret = tls_api_one_scenario_body_verify(test_ctx, simulated_time, duration_max);
    }

    return ret;
}

/* Edge case zero: verify that the common code
 * works.
 */
int ec00_zero_test(void)
{
    uint64_t simulated_time = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    int ret = edge_case_prepare(&test_ctx, 0, 1, &simulated_time, 0, 4);

    if (ret == 0) {
        ret = edge_case_complete(test_ctx, &simulated_time, 100000);
    }

    if (ret == 0) {
        if (test_ctx->cnx_client->nb_zero_rtt_acked == 0) {
            DBG_PRINTF("Nb 0RTT acked = %d", test_ctx->cnx_client->nb_zero_rtt_acked);
            ret = -1;
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

/* Reproduce and fix a specific error:
 * - 0RTT packet was lost
 * - Client second flight arrives at peer, but handshake ACK is lost
 * - Handshake Done is lost
 * Client appears stuck repeating second flight, intead of trying to
 * make progress and send data.
 * 
 * This is unlocked by enabling retransmission of data in "client almost ready"
 * state. 
 */

int ec2f_second_flight_nack_test(void)
{
    uint64_t simulated_time = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    uint64_t initial_losses = 0x1c1;
    uint8_t test_case_id = 0x2f;
    int ret = edge_case_prepare(&test_ctx, test_case_id, 1, &simulated_time, initial_losses, 9);

    if (ret == 0) {
        if (test_ctx->cnx_client->cnx_state >= picoquic_state_ready ||
            test_ctx->cnx_server->cnx_state != picoquic_state_ready) {
            DBG_PRINTF("Unexpected state, client: %d, server: %d",
                test_ctx->cnx_client->cnx_state, test_ctx->cnx_server->cnx_state);
            ret = -1;
        }
    }

    if (ret == 0) {
        ret = edge_case_complete(test_ctx, &simulated_time, 360000);
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

/* Try reproduce a corrupt file transmission occuring
 * during a lossy handshake. At some point, the server
 * sent random content instead of repeating the original packet
 * content. Attempts to just reproduce the sequence in
 * the interop runner failed, so instead we add a specialized
 * fuzzer. Running that fuzzer in ASAN/UBSAN builds might
 * detect the corruption some day.
 */

void eccf_corrupted_file_fuzz(int nb_trials, uint64_t seed, FILE* F)
{
    uint64_t random_context = (seed == 0)?0x1234567887654321ull:seed;

    for (int i = 0; i < nb_trials; i++) {
        uint64_t simulated_time = 0;
        picoquic_test_tls_api_ctx_t* test_ctx = NULL;
        uint64_t initial_losses = random_context & 0xFFFFFFFF86ull;
        uint8_t test_case_id = 0xcf;
        int ret = 0;

        (void)picoquic_test_random(&random_context);

        ret = edge_case_prepare(&test_ctx, test_case_id, 0, &simulated_time, initial_losses, 40);

        if (ret == 0) {
            ret = edge_case_complete(test_ctx, &simulated_time, 15000000);
        }

        if (ret != 0 && F != NULL) {
            fprintf(F, "0x%" PRIx64 ", %" PRIu64 ", %d, %" PRIu64 "\n",
                initial_losses, initial_losses, ret, simulated_time);
        }

        if (test_ctx != NULL) {
            tls_api_delete_ctx(test_ctx);
            test_ctx = NULL;
        }
    }
}

int eccf_corrupted_file_fuzz_test(void)
{
    int ret = 0;
    FILE* F = picoquic_file_open("ECCF_Fuzz_report.csv", "w");
    if (F == NULL) {
        ret = -1;
    }
    else {
        (void)fprintf(F, "Seed_hex, Seed, Ret, Elapsed\n");
        eccf_corrupted_file_fuzz(50, 0, F);
        picoquic_file_close(F);
    }
    return ret;
}

/* Amplification test using large 
 * server hello with losses.
 */
int eca1_amplification_loss_test(void)
{
    uint64_t simulated_time = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    uint64_t initial_losses = 0x0FF4;
    uint8_t test_case_id = 0xa1;
    int ret = edge_case_prepare(&test_ctx, test_case_id, 0, &simulated_time, initial_losses, 16);

    if (ret == 0) {
        ret = edge_case_complete(test_ctx, &simulated_time, 15000000);
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

/* Loss of final closing packet, verify that overall time
 * is acceptable.
 */

int ecf1_final_loss_test(void)
{
    uint64_t simulated_time = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    uint64_t final_losses = 0xb10;
    uint8_t test_case_id = 0xf1;
    int ret = edge_case_prepare(&test_ctx, test_case_id, 0, &simulated_time, 0, 20);
    uint64_t zero_loss_mask = 0;

    /* Finish the connection */
    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &zero_loss_mask, 0, &simulated_time);
        if (ret != 0)
        {
            DBG_PRINTF("Connect loop returns %d\n", ret);
        }
    }
    /* Finish sending data */
    test_ctx->immediate_exit = 1;

    if (ret == 0) {
        ret = tls_api_data_sending_loop(test_ctx, &zero_loss_mask, &simulated_time, 0);

        if (ret != 0)
        {
            DBG_PRINTF("Data sending loop returns %d\n", ret);
        }
    }
    /* Simulate losses during closing */
    if (ret == 0) {
        ret = tls_api_close_with_losses(test_ctx, &simulated_time, final_losses);
    }

    if (ret == 0 && simulated_time > 10000000) {
        DBG_PRINTF("Took %" PRIu64 "us to complete, too long", simulated_time);
        ret = -1;
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}


/* Simulate double close. The application sould not do that, but if it
* does, there should not be a crash.
 */

int ecdc_double_close_test(void)
{
    uint64_t simulated_time = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    uint8_t test_case_id = 0xdc;
    int ret = edge_case_prepare(&test_ctx, test_case_id, 0, &simulated_time, 0, 20);
    uint64_t zero_loss_mask = 0;
    int was_active = 0;

    /* Finish the connection */
    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &zero_loss_mask, 0, &simulated_time);
        if (ret != 0)
        {
            DBG_PRINTF("Connect loop returns %d\n", ret);
        }
    }
    /* Finish sending data */
    test_ctx->immediate_exit = 1;

    if (ret == 0) {
        ret = tls_api_data_sending_loop(test_ctx, &zero_loss_mask, &simulated_time, 0);

        if (ret != 0)
        {
            DBG_PRINTF("Data sending loop returns %d\n", ret);
        }
    }
    /* Do first closing */
    if (ret == 0) {
        if (picoquic_close_ex(test_ctx->cnx_server, 0, "First close") != 0) {
            DBG_PRINTF("First close returns %d\n", ret);
            ret = -1;
        }
        for (int i = 0; ret == 0 && i < 128; i++) {
            ret = tls_api_one_sim_round(test_ctx, &simulated_time, 0, &was_active);
            if (ret == 0 && test_ctx->cnx_client->cnx_state > picoquic_state_ready &&
                test_ctx->cnx_client->is_wake_ready == 0) {
                break;
            }
        }
    }
    /* Close again and run a few iterations */
    if (ret == 0 && test_ctx->cnx_server != NULL) {
        if (picoquic_close_ex(test_ctx->cnx_client, 0, "Double close") == 0) {
            DBG_PRINTF("Double close returns %d\n", ret);
            ret = -1;
        }
        for (int i = 0; i < 128; i++) {
            ret = tls_api_one_sim_round(test_ctx, &simulated_time, 0, &was_active);
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

/* Some traces show the CID packet from the server being dropped,
 * then repeated a couple time, with one success but a drop
 * of the clien't ack, and the server then sending a bogus repeat.
 */

int ec5c_silly_cid_test(void)
{
    uint64_t simulated_time = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    uint64_t initial_losses = 0x01e084;
    uint8_t test_case_id = 0x5c;
    int ret = edge_case_prepare(&test_ctx, test_case_id, 0, &simulated_time, initial_losses, 48);

    if (ret == 0) {
        if (test_ctx->cnx_server == NULL) {
            DBG_PRINTF("Unexpected state, client: %d, server: NULL",
                test_ctx->cnx_client->cnx_state);

        } else if (test_ctx->cnx_client->cnx_state != picoquic_state_ready ||
            test_ctx->cnx_server->cnx_state != picoquic_state_ready) {
            DBG_PRINTF("Unexpected state, client: %d, server: %d",
                test_ctx->cnx_client->cnx_state, test_ctx->cnx_server->cnx_state);
            ret = -1;
        }
    }

    if (ret == 0) {
        ret = edge_case_complete(test_ctx, &simulated_time, 3000000);
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

/* Some traces show that if a connection close from the client is dropped and
 * then the client goes away, the server can produce a vast number of
 * preemptive repeats before giving up. Repro, then verify.
 */

int ec9a_preemptive_amok_test(void)
{
    uint64_t simulated_time = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    uint64_t initial_losses = 0x800;
    uint8_t test_case_id = 0x9a;
    uint64_t cnx_server_idle_timeout = 0;
    uint64_t cnx_server_nb_preemptive_repeat = 0;
    int ret = edge_case_prepare(&test_ctx, test_case_id, 0, &simulated_time, initial_losses, 12);

    if (ret == 0) {
        if (test_ctx->cnx_server == NULL) {
            DBG_PRINTF("Unexpected state, client: %d, server: NULL",
                test_ctx->cnx_client->cnx_state);
            ret = -1;
        }
        else if ( test_ctx->cnx_server->cnx_state != picoquic_state_ready ||
            !test_ctx->test_finished || 
            test_ctx->cnx_server->pkt_ctx[picoquic_packet_context_application].pending_first == NULL){
            DBG_PRINTF("Unexpected state, server: %d, test finished: %d, queue for repeat %s",
                test_ctx->cnx_server->cnx_state, test_ctx->test_finished, 
                (test_ctx->cnx_server->pkt_ctx[picoquic_packet_context_application].pending_first == NULL)?"empty":"full");
            ret = -1;
        }
    }
    /* Do a loop involving only the server */
    if (ret == 0) {
        uint8_t buffer[PICOQUIC_MAX_PACKET_SIZE];
        size_t send_length;
        size_t send_msg_size;
        struct sockaddr_storage addr_to;
        struct sockaddr_storage addr_from;
        int if_index;
        picoquic_connection_id_t log_id;
        picoquic_cnx_t * last_cnx;
        int loop_count = 0;
        int send_count = 0;
        const int send_count_max = 50;
        uint64_t repeat_begin = simulated_time;
        uint64_t repeat_duration = 0;

        cnx_server_idle_timeout = test_ctx->cnx_server->idle_timeout;
        cnx_server_nb_preemptive_repeat = test_ctx->cnx_server->nb_preemptive_repeat;

        picoquic_reinsert_by_wake_time(test_ctx->qserver, test_ctx->cnx_server, simulated_time);

        while (test_ctx->qserver->current_number_connections > 0 && test_ctx->cnx_server->cnx_state == picoquic_state_ready && loop_count < 10000 && ret == 0) {
            loop_count++;
            cnx_server_nb_preemptive_repeat = test_ctx->cnx_server->nb_preemptive_repeat;
            simulated_time = picoquic_get_next_wake_time(test_ctx->qserver, simulated_time);
            ret = picoquic_prepare_next_packet_ex(test_ctx->qserver, simulated_time, buffer,
                sizeof(buffer), &send_length, &addr_to, &addr_from, &if_index, &log_id,
                &last_cnx, &send_msg_size);
            if (ret != 0) {
                DBG_PRINTF("Prepare next returns an error: %d (0x%x)", ret, ret);
            }
            else if (send_length > 0) {
                send_count++;
            }
        }

        if (ret == 0) {
            repeat_duration = simulated_time - repeat_begin;
            if (send_count > send_count_max) {
                DBG_PRINTF("Repeated %d packets, more that the %d expected",
                    send_count, send_count_max);
                ret = -1;
            }
            else if (repeat_duration > cnx_server_idle_timeout) {
                DBG_PRINTF("End at t=%" PRIu64 ", later than %" PRIu64,
                    simulated_time, cnx_server_idle_timeout);
                ret = -1;
            }
            else if (cnx_server_nb_preemptive_repeat == 0) {
                DBG_PRINTF("%s", "No preemptive repeat");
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

/* packet too big test */
int ec2b_packet_too_big_test(void)
{
    /* Create a minimum context */
    int ret = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    uint64_t simulated_time = 0;
    uint64_t zero_loss_mask = 0;
    picoquic_connection_id_t initial_cid = { { 0x2b, 0x19, 0, 0, 0, 0, 0, 0}, 8 };
    uint8_t big_packet[2048];
    picoquic_cnx_t* previous_cnx;

    /* Create a client. */
    ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid);
    if (ret != 0) {
        DBG_PRINTF("Cannot initialize context, ret = 0x%x", ret);
    }

    /* Finish the connection */
    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &zero_loss_mask, 0, &simulated_time);
        if (ret != 0)
        {
            DBG_PRINTF("Connect loop returns %d\n", ret);
        }
    }
    /* send a series of packets too big with different characteristics:
     * - malformed packet that is treated as an error.
     * - valid 1rtt encrypted packet with stream frame at offset > 0,
     *   too large to be used as a chunk.
     * - 1RTT packet with "unknown" DCID, trigger a stateless reset.
     */
    for (int big_packet_type = 0; big_packet_type < 4; big_packet_type++) {
        if (big_packet_type <= 1) {
            memset(big_packet, 0xff, sizeof(big_packet));
            big_packet[1] = 0x0;
            big_packet[2] = 0x0;
            big_packet[3] = 0x0;
            big_packet[4] = 0x01;
            big_packet[5] = 0x08;
            big_packet[14] = 0x08;
            if (big_packet_type == 1) {
                big_packet[4] = 0x0f;
            }
        }
        else if (big_packet_type == 2) {
            memset(big_packet, 0x0f, sizeof(big_packet));
        }
        else if (big_packet_type == 3) {
            memset(big_packet, 0xff, sizeof(big_packet));
        }
        previous_cnx = NULL;
        /* send the big packet to the selected interface */
        (void)picoquic_incoming_packet_ex(test_ctx->qserver, big_packet, sizeof(big_packet),
            (struct sockaddr*)&test_ctx->cnx_client->path[0]->first_tuple->local_addr,
            (struct sockaddr*)&test_ctx->cnx_client->path[0]->first_tuple->peer_addr,
            0, 0, &previous_cnx, simulated_time);
    }
    /* tear down everything, as the deed is now done. */

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

/* testing the negotiation of the idle timeout.
*/
int idle_timeout_test_one(uint8_t test_id, uint64_t client_timeout, uint64_t server_timeout, uint64_t expected_timeout)
{
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_connection_id_t initial_cid = { { 0x41, 0x9e, 0x00, 0x94, 0, 0, 0, 0}, 8 };
    uint64_t half_time = (expected_timeout == UINT64_MAX) ? 20000000 : (expected_timeout / 2);
    uint64_t full_time = (expected_timeout == UINT64_MAX) ? 600000000 : (half_time + 100000);
    int ret = 0;

    initial_cid.id[4] = test_id;

    /* Create the test context */
    if (ret == 0) {
        ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
            PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid);
    }
    /* Set the binlog */
    if (ret == 0) {
        picoquic_set_qlog(test_ctx->qclient, ".");
        picoquic_set_qlog(test_ctx->qserver, ".");
        /* Set the timeout */
        picoquic_set_default_idle_timeout(test_ctx->qclient, client_timeout);
        picoquic_set_default_idle_timeout(test_ctx->qserver, server_timeout);
        /* Directly set the timeout in the client parameters,
           because the connection context is already created */
        test_ctx->cnx_client->local_parameters.max_idle_timeout = client_timeout;
    }

    /* Do the connection */
    if (ret == 0) {
        test_ctx->cnx_client->max_early_data_size = 0;

        if ((ret = picoquic_start_client_cnx(test_ctx->cnx_client)) == 0) {
            ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
        }
    }

    /* Verify the timer negotiation */
    if (ret == 0) {
        if (test_ctx->cnx_client->local_parameters.max_idle_timeout != client_timeout) {
            DBG_PRINTF("Idle timeout test %d. Client parameter set to %" PRIu64 " instead of %" PRIu64 "\n",
                test_id, test_ctx->cnx_client->local_parameters.max_idle_timeout, client_timeout);
            ret = -1;
        }
        if (test_ctx->cnx_server->local_parameters.max_idle_timeout != server_timeout) {
            DBG_PRINTF("Idle timeout test %d. Server parameter set to %" PRIu64 " instead of %" PRIu64 "\n",
                test_id, test_ctx->cnx_server->local_parameters.max_idle_timeout, server_timeout);
            ret = -1;
        }
        if (test_ctx->cnx_client->idle_timeout != expected_timeout) {
            DBG_PRINTF("Idle timeout test %d. Client negotiated %" PRIu64 " instead of %" PRIu64 "\n",
                test_id, test_ctx->cnx_client->idle_timeout, expected_timeout);
            ret = -1;
        }
        if (test_ctx->cnx_server->idle_timeout != expected_timeout) {
            DBG_PRINTF("Idle timeout test %d. Server negotiated %" PRIu64 " instead of %" PRIu64 "\n",
                test_id, test_ctx->cnx_server->idle_timeout, expected_timeout);
            ret = -1;
        }
    }

    if (ret == 0) {
        /* Wait for half time. Expectation: connections are still up */
        ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, half_time);
        if (ret != 0 || !((TEST_CLIENT_READY && TEST_SERVER_READY))) {
            DBG_PRINTF("Idle timeout test %d. Broke early, time = %" PRIu64 "\n", test_id, simulated_time);
            ret = -1;
        }
    }

    if (ret == 0) {
        /* Wait for full time. Expectation: connections are down, unless timeout == 0 */
        ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, full_time);

        if (ret == 0){
            if (TEST_CLIENT_READY && TEST_SERVER_READY) {
                if (expected_timeout != UINT64_MAX) {
                    DBG_PRINTF("Idle timeout test %d. Waited too long, time = %" PRIu64 "\n", test_id, simulated_time);
                    ret = -1;
                }
            }
            else {
                if (expected_timeout == UINT64_MAX) {
                    DBG_PRINTF("Idle timeout test %d. Broke early, time = %" PRIu64 "\n", test_id, simulated_time);
                    ret = -1;
                }
            }
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

int idle_timeout_test(void)
{
    int ret = 0;

    if ((ret = idle_timeout_test_one(1, 30000, 30000, 30000000)) == 0 &&
        (ret = idle_timeout_test_one(2, 60000, 20000, 20000000)) == 0 &&
        (ret = idle_timeout_test_one(3, 20000, 60000, 20000000)) == 0 &&
        (ret = idle_timeout_test_one(4, 5000, 300000, 5000000)) == 0 &&
        (ret = idle_timeout_test_one(5, 300000, 5000, 5000000)) == 0 &&
        (ret = idle_timeout_test_one(6, 0, 5000, 5000000)) == 0 &&
        (ret = idle_timeout_test_one(7, 0, 60000, 60000000)) == 0 &&
        (ret = idle_timeout_test_one(8, 5000, 0, 5000000)) == 0 &&
        (ret = idle_timeout_test_one(9, 60000, 0, 60000000)) == 0 &&
        (ret = idle_timeout_test_one(10, 0, 0, UINT64_MAX)) == 0) {
        DBG_PRINTF("%s", "All idle timeout tests pass.\n");
    }
    return ret;
}

/* Testing that connection attempt against a non responding server
 * finishes after the timeout value.
 */

int idle_server_test_one(uint8_t test_id, uint64_t client_timeout, uint64_t handshake_timeout, uint64_t expected_timeout)
{
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    uint64_t simulated_time = 0;
    uint64_t target_timeout;
    picoquic_connection_id_t initial_cid = { { 0x41, 0x9e, 0xc0, 0x99, 0, 0, 0, 0}, 8 };
    uint8_t send_buffer[PICOQUIC_MAX_PACKET_SIZE];
    int ret = 0;

    initial_cid.id[4] = test_id;

    /* derive target timeout form spec */
    target_timeout = handshake_timeout;
    if (handshake_timeout == 0) {
        target_timeout = client_timeout * 1000;
        if (client_timeout == 0) {
            target_timeout = PICOQUIC_MICROSEC_HANDSHAKE_MAX;
        }
    }

    /* Create the test context */
    if (ret == 0) {
        ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
            PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid);
    }

    /* Set the binlog */
    if (ret == 0) {
        picoquic_set_qlog(test_ctx->qclient, ".");
        /* Set the timeout */
        picoquic_set_default_idle_timeout(test_ctx->qclient, client_timeout);
        if (handshake_timeout > 0) {
            picoquic_set_default_handshake_timeout(test_ctx->qclient, handshake_timeout);
        }
        /* Directly set the timeout in the client parameters,
        because the connection context is already created */
        test_ctx->cnx_client->local_parameters.max_idle_timeout = client_timeout;
        /* Start the client */
        ret = picoquic_start_client_cnx(test_ctx->cnx_client);
    }

    /* Run a simulation loop -- the server never responds. */
    if (ret == 0) {
        int nb_trials = 0;
        while (ret == 0 && simulated_time < expected_timeout) {
            size_t send_length = 0;
            struct sockaddr_storage addr_to;
            struct sockaddr_storage addr_from;
            int if_index;

            ret = picoquic_prepare_packet_ex(test_ctx->cnx_client, simulated_time,
                send_buffer, sizeof(send_buffer), &send_length,
                &addr_to, &addr_from, &if_index, NULL);
            if (ret != 0) {
                break;
            }
            else if (test_ctx->cnx_client->cnx_state == picoquic_state_disconnected) {
                break;
            }
            else if (simulated_time > test_ctx->cnx_client->next_wake_time) {
                DBG_PRINTF("Idle server test %d. Bug, simulation is walking back in time.", test_id);
                ret = -1;
            }
            else if (nb_trials >= 512) {
                DBG_PRINTF("Idle server test %d. Bug, simulation exceeds %d steps.", test_id, nb_trials);
                ret = -1;
            }
            else {
                nb_trials++;
                simulated_time = test_ctx->cnx_client->next_wake_time;
            }
        }
    }

    if ((ret == 0 && test_ctx->cnx_client->cnx_state == picoquic_state_disconnected) ||
        ret == PICOQUIC_ERROR_DISCONNECTED) {
        if (simulated_time < target_timeout) {
            DBG_PRINTF("Idle server test %d. Client gave up too soon, time = %" PRIu64 "\n", test_id, simulated_time);
            ret = -1;
        }
        else {
            ret = 0;
        }
    }
    else if (ret == 0) {
        DBG_PRINTF("Idle server test %d. Client did not disconnect, time = %" PRIu64 "\n", test_id, simulated_time);
        ret = -1;
    }
    else {
        DBG_PRINTF("Idle server test %d. ret=0x%x, time = %" PRIu64 "\n", ret, test_id, simulated_time);
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

int idle_server_test(void)
{
    int ret = 0;

    if ((ret = idle_server_test_one(1, 30000, 0, 30100000)) == 0 &&
        (ret = idle_server_test_one(2, 60000, 0, 60100000)) == 0 &&
        (ret = idle_server_test_one(3, 5000, 0, 5100000)) == 0 &&
        (ret = idle_server_test_one(4, 0, 0, 30100000)) == 0 &&
        (ret = idle_server_test_one(5, 0, 10000, 10100000)) == 0 &&
        (ret = idle_server_test_one(6, 20000, 60000, 60100000)) == 0 &&
        (ret = idle_server_test_one(7, 60000, 5000, 5100000)) == 0){
        DBG_PRINTF("%s", "All idle timeout tests pass.\n");
    }
    return ret;
}

/*
* Testing issues caused by frame events after a stream is reset.
* 
* We are concerned with possible errors when copies of "old"
* frames cause processing of a stream after the stream has been
* closed. This includes:
* 
* - reset stream frames,
* - stop sending frames,
* - max stream data frames.
* 
* We are concerned with three events:
* 
* - processing the ACK of a packet that contained the frame, because
*   the ACK may be received after the reset after the stream context
*   was deleted,
* - receiving extra copies of the frames after the stream is deleted.
*   These extra copies shall be ignored with no side effect.
* - processing of frames in packets detected as lost after the
*   stream was deleted. The stack whether the packets needs to
*   be repeated.
* 
* The combination of "ack/extra/need" with three frame types produces
* 9 possible tests. However, there is no acking processing for
* stop sending frames, so we do not implement a test for
* "reset_ack_stop_sending".
 */

typedef enum {
    reset_ack_max_stream = 0,
    reset_ack_reset,
    reset_ack_stop_sending,
    reset_extra_max_stream,
    reset_extra_reset,
    reset_extra_stop_sending,
    reset_need_max_stream,
    reset_need_reset,
    reset_need_stop_sending
} reset_test_enum;

static test_api_stream_desc_t test_scenario_edge_reset[] = {
    { 4, 0, 1000000, 1000000 }
};

int picoquic_process_ack_of_reset_stream_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, size_t bytes_size, size_t* consumed);
int picoquic_process_ack_of_max_stream_data_frame(picoquic_cnx_t* cnx, const uint8_t* bytes,
    size_t bytes_size, size_t* consumed);

int reset_repeat_test_receive_frame(int test_id, picoquic_cnx_t * cnx, const uint8_t * frame, size_t frame_size,
    uint64_t simulated_time, uint64_t stream_id, int do_not_create)
{
    picoquic_stream_data_node_t dn;
    int ret = picoquic_decode_frames(cnx, cnx->path[0], frame, frame_size,
        &dn, picoquic_epoch_1rtt,
        (struct sockaddr*)&cnx->path[0]->first_tuple->peer_addr,
        (struct sockaddr*)&cnx->path[0]->first_tuple->local_addr,
        123, 0, NULL, simulated_time);

    if (ret != 0 || cnx->cnx_state > picoquic_state_ready) {
        DBG_PRINTF("Test %d. Error after stop sending, ret = 0x%x.", test_id, ret);
        ret = -1;
    }
    else if (ret == 0 && stream_id != UINT64_MAX && do_not_create && picoquic_find_stream(cnx, stream_id) != NULL) {
        DBG_PRINTF("Test %d. Stream %" PRIu64 " was created.", test_id, stream_id);
        ret = -1;
    }
    return ret;
}

int reset_repeat_test_need_repeat(int test_id, picoquic_cnx_t* cnx, const uint8_t* frame, size_t frame_size)
{
    int no_need_to_repeat = 0;
    int do_not_detect_spurious = 0;
    int is_preemptive_needed = 0;

    int ret = picoquic_check_frame_needs_repeat(cnx, frame, frame_size, picoquic_packet_1rtt_protected,
        &no_need_to_repeat, &do_not_detect_spurious, &is_preemptive_needed);

    if (ret != 0 || cnx->cnx_state > picoquic_state_ready || !no_need_to_repeat) {
        DBG_PRINTF("Test %d. Error after ack of frame 0x%x, ret = 0x%x.", test_id, frame[0], ret);
        ret = -1;
    }
    return ret;
}

int reset_loop_check_stream_opened(picoquic_test_tls_api_ctx_t* test_ctx, uint64_t data_stream_id)
{
    int is_opened = 0;
    if (test_ctx->cnx_client != NULL && test_ctx->cnx_server != NULL) {
        picoquic_stream_head_t* c_stream = picoquic_find_stream(test_ctx->cnx_client, data_stream_id);
        if (c_stream != NULL && c_stream->sent_offset > 10000) {
            picoquic_stream_head_t* s_stream = picoquic_find_stream(test_ctx->cnx_server, data_stream_id);
            if (s_stream != NULL) {
                is_opened = 1;
            }
        }
    }
    return is_opened;
}

int reset_loop_wait_stream_opened(picoquic_test_tls_api_ctx_t* test_ctx,
    uint64_t* simulated_time, uint64_t data_stream_id, uint64_t loop1_time)
{
    int ret = 0;
    int nb_inactive = 0;
    uint64_t time_out = *simulated_time + loop1_time;
    int was_active = 0;
    int is_opened = 0;

    while (ret == 0 && *simulated_time < time_out &&
        TEST_CLIENT_READY &&
        TEST_SERVER_READY &&
        nb_inactive < 64) {

        if (reset_loop_check_stream_opened(test_ctx, data_stream_id)) {
            is_opened = 1;
            break;
        }

        was_active = 0;

        ret = tls_api_one_sim_round(test_ctx, simulated_time, 0, &was_active);

        if (was_active) {
            nb_inactive = 0;
        }
        else {
            nb_inactive++;
        }
    }
    if (!is_opened) {
        ret = -1;
    }
    return ret;
}

int reset_repeat_test_one(uint8_t test_id)
{
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t data_stream_id = 4;
    uint64_t loop1_time = 50000;
    uint64_t loop2_time = 1000000;
    picoquic_connection_id_t initial_cid = { { 0x8e, 0x5e, 0x48, 0xe9, 0, 0, 0, 0}, 8 };
    int ret = 0;
    uint8_t stop_sending_frame[3] = {
        (uint8_t)picoquic_frame_type_stop_sending,
        (uint8_t)data_stream_id,
        0x17 };
    uint8_t max_stream_data_frame[3] = {
        (uint8_t)picoquic_frame_type_max_stream_data,
        (uint8_t)data_stream_id,
        63 };
    uint8_t reset_frame[4] = {
        (uint8_t)picoquic_frame_type_reset_stream,
        (uint8_t)data_stream_id,
        1,
        1 };

    initial_cid.id[4] = test_id;

    /* Create the test context */
    if (ret == 0) {
        ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
            PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid);
    }

    /* Set the binlog */
    if (ret == 0) {
        picoquic_set_qlog(test_ctx->qclient, ".");
        ret = picoquic_start_client_cnx(test_ctx->cnx_client);
    }

    /* set the connection */
    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }

    /* Prepare to send data */
    if (ret == 0) {
        ret = test_api_init_send_recv_scenario(test_ctx, test_scenario_edge_reset, sizeof(test_scenario_edge_reset));

        if (ret != 0)
        {
            DBG_PRINTF("Init send receive scenario returns %d\n", ret);
        }
    }

    /* Run for a short time, so the stream is created and the transfer started */
    if (ret == 0) {
        ret = reset_loop_wait_stream_opened(test_ctx, &simulated_time, data_stream_id, loop1_time);
        if (ret != 0) {
            DBG_PRINTF("Test #%d. Loop wait stream failed!", test_id);
            ret = -1;
        }
    }

    /* Verify that the stream #4 is present, and the
     * transmission has not stopped.
     */
    if (ret == 0 && (!(TEST_CLIENT_READY) || !(TEST_SERVER_READY))) {
        DBG_PRINTF("%s", "Server or client not ready!");
        ret = -1;
    }
    if (ret == 0) {
        picoquic_stream_head_t* stream = picoquic_find_stream(test_ctx->cnx_client, data_stream_id);
        if (stream == NULL || stream->fin_sent) {
            DBG_PRINTF("Waited too long, stream is %s\n", (stream == NULL) ? "deleted" : "finished");
            ret = -1;
        }
    }
    /* Reset the stream, then run the connection for a short time.
     */
    if (ret == 0) {
        ret = picoquic_reset_stream(test_ctx->cnx_client, data_stream_id, 0);
    }
    if (ret == 0) {
        ret = picoquic_reset_stream(test_ctx->cnx_server, data_stream_id, 0);
    }
    if (ret == 0) {
        int was_active = 0;
        int nb_inactive = 0;
        int client_stream_gone = 0;
        uint64_t time_out = simulated_time + loop2_time;
        while (ret == 0 && simulated_time < time_out &&
            TEST_CLIENT_READY &&
            TEST_SERVER_READY &&
            nb_inactive < 64) {
            was_active = 0;

            ret = tls_api_one_sim_round(test_ctx, &simulated_time, time_out, &was_active);

            if (was_active) {
                nb_inactive = 0;
            }
            else {
                nb_inactive++;
            }
            if (picoquic_find_stream(test_ctx->cnx_client, data_stream_id) == NULL) {
                client_stream_gone = 1;
                break;
            }
        }
        if (!client_stream_gone) {
            DBG_PRINTF("%s", "Did not wait long enough, stream is still there.");
            ret = -1;
        }
    }
    /* Perform the specified test.
     */
    switch (test_id) {
    case reset_ack_max_stream: {
        size_t consumed = 0;
        ret = picoquic_process_ack_of_max_stream_data_frame(test_ctx->cnx_client, reset_frame, sizeof(reset_frame), &consumed);

        if (ret != 0 || test_ctx->cnx_client->cnx_state > picoquic_state_ready) {
            DBG_PRINTF("Test %d. Error after ack of max stream, ret = 0x%x.", test_id, ret);
            ret = -1;
        }
        break;
    }
    case reset_ack_reset:/* spurious ack of reset frame. */ {
        size_t consumed = 0;
        ret = picoquic_process_ack_of_reset_stream_frame(test_ctx->cnx_client, reset_frame, sizeof(reset_frame), &consumed);

        if (ret != 0 || test_ctx->cnx_client->cnx_state > picoquic_state_ready) {
            DBG_PRINTF("Test %d. Error after ack of reset, ret = 0x%x.", test_id, ret);
            ret = -1;
        }
        break;
    }
    case reset_ack_stop_sending:
        /* TODO: there is no code yet for processing acks of stop sending frame. */
        ret = -1;
        break;
    case reset_extra_max_stream:
        /* arrival of stream related frame on a non existing stream.
        * this is a bit more subtle than the ACK test.
        * - if this is a remotely created stream:
        *     - if it is bidir, this could be an out of order request to
        *       not send response, or it could be an old stream that was
        *       already deleted.
        *     - if it is monodir, it does not make sense.
        * - if it is locally created:
        *     - if it is closed, just ignore it.
        *     - if it is not created yet, this is a protocol error.
        */
        ret = reset_repeat_test_receive_frame(test_id, test_ctx->cnx_client, max_stream_data_frame, sizeof(max_stream_data_frame),
            simulated_time, data_stream_id, 1);
        break;
    case reset_extra_reset:
        /* arrival of extra reset frame.
        * see, arrival of stop sending.
        */
        ret = reset_repeat_test_receive_frame(test_id, test_ctx->cnx_client, reset_frame, sizeof(reset_frame),
            simulated_time, data_stream_id, 1);
        break;
    case reset_extra_stop_sending:
        ret = reset_repeat_test_receive_frame(test_id, test_ctx->cnx_client, stop_sending_frame, sizeof(stop_sending_frame),
            simulated_time, data_stream_id, 1);
        break;
    case reset_need_max_stream:
        /* Check whether a frame needs to be repeated.
        * this should never cause an error! If the stream is not
        * there any more, this means the original reset was
        * successful, there is no need to resend it.
        */
        ret = reset_repeat_test_need_repeat(test_id, test_ctx->cnx_client, max_stream_data_frame, sizeof(max_stream_data_frame));
        break;
    case reset_need_reset:
        ret = reset_repeat_test_need_repeat(test_id, test_ctx->cnx_client, reset_frame, sizeof(reset_frame));
        break;
    case reset_need_stop_sending:
        ret = reset_repeat_test_need_repeat(test_id, test_ctx->cnx_client, stop_sending_frame, sizeof(stop_sending_frame));
        break;
    default:
        DBG_PRINTF("What test is that: %d?", test_id);
        ret = -1;
        break;
    }

    /* Clean up */
    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

int reset_ack_max_test(void)
{
    return reset_repeat_test_one(reset_ack_max_stream);
}

int reset_ack_reset_test(void)
{
    return reset_repeat_test_one(reset_ack_reset);
}

int reset_extra_max_test(void)
{
    return reset_repeat_test_one(reset_extra_max_stream);
}

int reset_extra_reset_test(void)
{
    return reset_repeat_test_one(reset_extra_reset);
}

int reset_extra_stop_test(void)
{
    return reset_repeat_test_one(reset_extra_stop_sending);
}

int reset_need_max_test(void)
{
    return reset_repeat_test_one(reset_need_max_stream);
}

int reset_need_reset_test(void)
{
    return reset_repeat_test_one(reset_need_reset);
}

int reset_need_stop_test(void)
{
    return reset_repeat_test_one(reset_need_stop_sending);
}

/* Queue 5 bytes and the FIN on the stream, mark them as sent, and acknowledge the first nb_acked units.
 * The FIN counts as one extra unit, so nb_acked = 6 acknowledges everything. */
static int reset_at_end_prepare(picoquic_cnx_t* cnx, uint64_t stream_id, uint64_t nb_acked)
{
    int ret = picoquic_add_to_stream(cnx, stream_id, (uint8_t*)"Hello", 5, 1);
    picoquic_stream_head_t* stream = (ret == 0) ? picoquic_find_stream(cnx, stream_id) : NULL;

    if (stream == NULL) {
        ret = -1;
    }
    else {
        /* As on a real sending stream, only sent_offset marks the end; fin_offset is for received data. */
        stream->sent_offset = 5;
        stream->fin_sent = 1;
        if (nb_acked > 0) {
            ret = picoquic_update_sack_list(&stream->sack_list, 0, nb_acked - 1, 0);
        }
    }
    return ret;
}

/* Reset stream at end of stream: a reset is allowed after the FIN is sent, unless
 * all the stream bytes and the FIN were acknowledged by the peer. */
int reset_at_end_test(void)
{
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    int ret = 0;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0 || quic == NULL || cnx == NULL) {
        ret = -1;
    }
    else {
        /* Ensure client mode for local bidirectional stream IDs */
        cnx->client_mode = 1;
        cnx->is_reset_stream_at_enabled = 1;

        /* FIN queued but not yet sent. */
        if (ret == 0) {
            ret = picoquic_add_to_stream(cnx, 4, (uint8_t*)"Hello", 5, 1);
        }
        if (ret == 0) {
            ret = picoquic_reset_stream(cnx, 4, 0);
        }
        /* FIN sent but not acknowledged: the reset drops the data still in transit. */
        if (ret == 0 && (ret = reset_at_end_prepare(cnx, 8, 0)) == 0 &&
            (ret = picoquic_reset_stream(cnx, 8, 0)) != 0) {
            DBG_PRINTF("Reset after FIN sent returns 0x%x", ret);
        }
        /* FIN sent and only the first bytes acknowledged: the reset is queued. */
        if (ret == 0 && (ret = reset_at_end_prepare(cnx, 28, 2)) == 0 &&
            ((ret = picoquic_reset_stream(cnx, 28, 0)) != 0 || !picoquic_find_stream(cnx, 28)->reset_requested)) {
            DBG_PRINTF("Reset after FIN partially acknowledged returns 0x%x or does not queue a reset", ret);
            ret = -1;
        }
        /* FIN sent and everything acknowledged: nothing left to reset, success without queuing a reset. */
        if (ret == 0 && (ret = reset_at_end_prepare(cnx, 12, 6)) == 0 &&
            ((ret = picoquic_reset_stream(cnx, 12, 0)) != 0 || picoquic_find_stream(cnx, 12)->reset_requested)) {
            DBG_PRINTF("Reset after FIN acknowledged returns 0x%x or queues a reset", ret);
            ret = -1;
        }
        /* Reset stream at, with a reliable size equal to or below the last offset. */
        if (ret == 0 && (ret = reset_at_end_prepare(cnx, 16, 0)) == 0 &&
            (ret = picoquic_reset_stream_at(cnx, 16, 0, 5)) != 0) {
            DBG_PRINTF("Reset stream at last offset after FIN sent returns 0x%x", ret);
        }
        if (ret == 0 && (ret = reset_at_end_prepare(cnx, 20, 0)) == 0 &&
            (ret = picoquic_reset_stream_at(cnx, 20, 0, 3)) != 0) {
            DBG_PRINTF("Reset stream at offset 3 after FIN sent returns 0x%x", ret);
        }
        /* A reliable size beyond the last offset is rejected. */
        if (ret == 0 && (ret = reset_at_end_prepare(cnx, 24, 0)) == 0 &&
            picoquic_reset_stream_at(cnx, 24, 0, 6) != PICOQUIC_ERROR_OFFSET_TOO_BIG) {
            DBG_PRINTF("%s", "Reset stream at beyond the last offset is not rejected");
            ret = -1;
        }
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);
    return ret;
}


/* Reset stream that was already closed. */
picoquic_stream_head_t* picoquic_find_or_create_stream(picoquic_cnx_t* cnx, uint64_t stream_id, int is_remote);
const uint8_t* picoquic_apply_reset_stream_frame(picoquic_cnx_t* cnx, const uint8_t* bytes,
    uint64_t error_code_64, uint64_t stream_id, uint64_t final_offset, uint64_t reliable_size);

int reset_deleted_test(void)
{
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    int ret = 0;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0 || quic == NULL || cnx == NULL) {
        ret = -1;
    }
    else {
        picoquic_stream_head_t* stream = NULL;
        /* Ensure client mode for local unidirectional stream IDs */
        cnx->client_mode = 1;
        cnx->cnx_state = picoquic_state_ready;

        /* simulate sending a unidir stream with FIN mark */
        simulated_time = 1000;
        ret = picoquic_add_to_stream(cnx, 2, NULL, 0, 1);
        if (ret != 0 || ((stream = picoquic_find_stream(cnx, 2)) == NULL)) {
            DBG_PRINTF("Add to stream returns %d", ret);
        }
        else if ((ret = picoquic_reset_stream(cnx, 2, 0)) != 0) {
            /* Immediate reset should succeed */
            DBG_PRINTF("First reset stream returns %d", ret);
        }
        else {
            /* simulate receiving the acknowledgement */
            stream->fin_sent = 1;
            stream->reset_sent = 1; 
            stream->reset_acked = 1;
            cnx->latest_receive_time = simulated_time;
            picoquic_update_max_stream_ID_local(cnx, stream);
            picoquic_delete_stream(cnx, stream);
            /* check that the stream has been deleted */
            if (picoquic_find_stream(cnx, 2) != NULL) {
                DBG_PRINTF("Stream %d was not deleted.\n", 2);
                ret = -1;
            }
            else {
                int reset_ret = picoquic_reset_stream(cnx, 2, 0);
                if (reset_ret != PICOQUIC_ERROR_STREAM_ALREADY_CLOSED) {
                    DBG_PRINTF("Second reset returns %x.\n", reset_ret);
                    ret = -1;
                }
            }
        }
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);
    return ret;
}

/*
* Initial PTO test:
* Test the scenario in which:
* - the client sends an initial message
* - the server sends an ACK
* - no further packets from the server, either because they are lost
*   or because the server is hitting the amplification limit.
* Verify that the client sends a message after a PTO commensurate
* with the RTT.
*/

int initial_pto_prepare(picoquic_test_tls_api_ctx_t* test_ctx, uint64_t* p_simulated_time,
    size_t *length)
{
    int ret = 0;
    uint8_t buf[PICOQUIC_MAX_PACKET_SIZE];
    struct sockaddr_storage addr_to;
    struct sockaddr_storage addr_from;

    ret = picoquic_prepare_packet(test_ctx->cnx_client, *p_simulated_time,
        buf, PICOQUIC_MAX_PACKET_SIZE, length,
        &addr_to, &addr_from, NULL);

    if (ret == 0) {
        /* Submit initial packet to server context, so we get the
         * crypto context created */
        ret = picoquic_incoming_packet_ex(test_ctx->qserver, buf, *length, 
            (struct sockaddr*)&addr_from, (struct sockaddr*)&addr_to, 0, 0,
            &test_ctx->cnx_server, *p_simulated_time);
        if (ret == 0 && test_ctx->cnx_server == NULL) {
            ret = -1;
        }
    }
    return ret;
}

int initial_pto_wait(picoquic_test_tls_api_ctx_t* test_ctx, uint64_t* p_simulated_time,
    uint64_t max_wait, size_t* length_sent)
{
    int ret = 0;
    size_t length = 0;
    *length_sent = 0;
    while (ret == 0 && *p_simulated_time < max_wait) {
        uint64_t client_departure = test_ctx->cnx_client->next_wake_time;

        if (client_departure >= max_wait) {
            *p_simulated_time = max_wait;
            break;
        }
        else {
            if (*p_simulated_time < client_departure) {
                *p_simulated_time = client_departure;
            }
            ret = initial_pto_prepare(test_ctx, p_simulated_time, &length);
            if (length > 0 || test_ctx->cnx_client->cnx_state >= picoquic_state_handshake_failure) {
                *length_sent = length;
                break;
            }
        }
    }
    return ret;
}

int initial_pto_ack(picoquic_test_tls_api_ctx_t* test_ctx, uint64_t* p_simulated_time)
{
    int ret = 0;
    uint8_t buf[PICOQUIC_INITIAL_MTU_IPV6];
    uint8_t send_buffer[PICOQUIC_MAX_PACKET_SIZE];
    picoquic_packet_type_enum packet_type = picoquic_packet_initial;
    picoquic_packet_context_enum pc = picoquic_packet_context_initial;
    size_t checksum_overhead = 16;
    uint8_t * bytes_max = buf + PICOQUIC_INITIAL_MTU_IPV6 - checksum_overhead;
    uint8_t* bytes_next = buf;
    size_t length = 0;
    size_t header_length = 0;
    int more_data = 0;
    size_t send_length = 0;
    /* Format the header */
    header_length = picoquic_predict_packet_header_length(test_ctx->cnx_server, packet_type,
        &test_ctx->cnx_server->pkt_ctx[pc]);
    bytes_next += header_length;
    /* add ack, function of client sequence number */
    bytes_next = picoquic_format_ack_frame(test_ctx->cnx_server, bytes_next, bytes_max, &more_data,
        *p_simulated_time, pc, 0);
    /* add padding to minimum length */
    length = picoquic_pad_to_target_length(buf, bytes_next - buf,
        PICOQUIC_INITIAL_MTU_IPV6 - checksum_overhead);

    /* Finalize */
    send_length = picoquic_protect_packet(test_ctx->cnx_server, packet_type, buf, 0,
        length, header_length,
        send_buffer, PICOQUIC_MAX_PACKET_SIZE, 
        test_ctx->cnx_server->crypto_context[picoquic_epoch_initial].aead_encrypt,
        test_ctx->cnx_server->crypto_context[picoquic_epoch_initial].pn_enc,
        test_ctx->cnx_server->path[0], NULL, *p_simulated_time);
    /* Submit to client. */
    if (send_length == 0) {
        ret = -1;
    }
    else {
        picoquic_cnx_t* last_cnx = NULL;
        ret = picoquic_incoming_packet_ex(test_ctx->qclient, send_buffer, send_length,
            (struct sockaddr*)&test_ctx->server_addr, (struct sockaddr*)&test_ctx->client_addr, 0, 0,
            &last_cnx, *p_simulated_time);
    }
    return ret;
}

int initial_pto_test(void)
{
    int ret = 0;
    picoquic_test_tls_api_ctx_t *test_ctx = NULL;
    size_t length = 0;
    uint64_t simulated_time = 0;
    uint64_t simulated_rtt = 20000;
    uint64_t simulated_pto = 4*simulated_rtt;
    picoquic_connection_id_t initial_cid = { { 0x94, 0x01, 0x41, 0, 0, 0, 0, 0}, 8 };

    /* Create a client. */
    ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
            PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid);
    if (ret != 0) {
        DBG_PRINTF("Cannot initialize context, ret = 0x%x", ret);
    }
    else {
        /* Set the binlog */
        picoquic_set_qlog(test_ctx->qclient, ".");
        /* start the client connection */
        ret = picoquic_start_client_cnx(test_ctx->cnx_client);
    }
    /* Send the initial packet */
    if (ret == 0) {
        ret = initial_pto_prepare(test_ctx, &simulated_time, &length);
        if (ret == 0 && length < 1200) {
            length = -1;
        }
    }
    /* get the initial message, wait until next client time >= time of ACK */
    if (ret == 0 && simulated_time < 20000) {
        ret = initial_pto_wait(test_ctx, &simulated_time, simulated_rtt, &length);
    }
    /* format an ACK packet, apply initial protection, submit ACK to client */
    if (ret == 0) {
        ret = initial_pto_ack(test_ctx, &simulated_time);
    }
    /* Wait until next client time >= expected response, or
     * client is ready to send and does send. */
    if (ret == 0 && simulated_time < simulated_pto) {
        ret = initial_pto_wait(test_ctx, &simulated_time, simulated_pto, &length);
        if (ret == 0 && length < 1200) {
            /* Did not send the PTO */
            ret = -1;
        }
    }
    /* Clean up */
    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

/* Skip through packets, document types and next pointer */
const uint8_t* v1_header_skip(const uint8_t* bytes, const uint8_t* bytes_max, picoquic_packet_type_enum* ptype)
{
    uint8_t first_byte = *bytes++;

    *ptype = picoquic_packet_error;

    if ((first_byte & 0x80) == 0) {
        bytes = bytes_max;
        *ptype = picoquic_packet_1rtt_protected;
    }
    else {
        uint8_t lcid;
        if (bytes + 5 > bytes_max) {
            bytes = NULL;
        }
        else {
            bytes += 4; /* skip version */
            lcid = *bytes++;
            bytes = picoquic_frames_fixed_skip(bytes, bytes_max, lcid);

            if (bytes == NULL || bytes + 1 >= bytes_max) {
                bytes = NULL;
            }
            else {
                lcid = *bytes++;
                bytes = picoquic_frames_fixed_skip(bytes, bytes_max, lcid);
            }
        }
        if (bytes != NULL) {
            /* The next part is not version invariant. We assume v1 */
            int p_type_number = ((first_byte) >> 4) & 3;
            /* int number_length = ((first_byte) & 3) + 1; */
            uint64_t length = 0;
            uint64_t token_length = 0;

            if (p_type_number == 0) {
                *ptype = picoquic_packet_initial;
                if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &token_length)) != NULL &&
                    (bytes = picoquic_frames_fixed_skip(bytes, bytes_max, token_length)) != NULL &&
                    (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &length)) != NULL /* &&
                    (bytes = picoquic_frames_fixed_skip(bytes, bytes_max, number_length)) != NULL */) {
                    bytes = picoquic_frames_fixed_skip(bytes, bytes_max, length);
                }
            }
            else if (p_type_number == 2) {
                *ptype = picoquic_packet_handshake;
                if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &length)) != NULL /* &&
                    (bytes = picoquic_frames_fixed_skip(bytes, bytes_max, number_length)) != NULL */) {
                    bytes = picoquic_frames_fixed_skip(bytes, bytes_max, length);
                }
            }
            else {
                /* unexpected in our scenario */
                bytes = NULL;
            }
        }
    }
    return bytes;
}


/* test that when the initial packet is repeated, a handshake is included */
int pto_server_prepare(picoquic_test_tls_api_ctx_t* test_ctx, uint64_t simulated_time, int * has_packet, int* has_initial, int* has_handshake)
{
    int ret = 0;
    uint8_t buf[PICOQUIC_MAX_PACKET_SIZE];
    struct sockaddr_storage addr_to;
    struct sockaddr_storage addr_from;
    size_t length;

    ret = picoquic_prepare_packet(test_ctx->cnx_server, simulated_time,
        buf, PICOQUIC_MAX_PACKET_SIZE, &length,
        &addr_to, &addr_from, NULL);
    if (ret == 0 && length > 0) {
        *has_packet = 1;
        const uint8_t* bytes = buf;
        const uint8_t* bytes_max = buf + length;

        while (bytes < bytes_max) {
            picoquic_packet_type_enum ptype;
            if ((bytes = v1_header_skip(bytes, bytes_max, &ptype)) == NULL) {
                break;
            }
            else {
                if (ptype == picoquic_packet_initial) {
                    *has_initial = 1;
                }
                else if (ptype == picoquic_packet_handshake) {
                    *has_handshake = 1;
                }
            }
        }
    }
    return ret;
}

int initial_pto_srv_test(void)
{
    int ret = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    size_t length = 0;
    int has_packet;
    int has_initial;
    int has_handshake;
    uint64_t simulated_time = 0;
    picoquic_connection_id_t initial_cid = { { 0x94, 0x01, 0x85, 0, 0, 0, 0, 0}, 8 };

    /* Create a client. */
    ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid);
    if (ret != 0) {
        DBG_PRINTF("Cannot initialize context, ret = 0x%x", ret);
    }
    else {
        /* Set the binlog */
        picoquic_set_qlog(test_ctx->qserver, ".");
        /* start the client connection */
        ret = picoquic_start_client_cnx(test_ctx->cnx_client);
    }
    /* Send the initial packet */
    if (ret == 0) {
        ret = initial_pto_prepare(test_ctx, &simulated_time, &length);
        if (ret == 0 && length < 1200) {
            length = -1;
        }
    }
    if (ret == 0) {
        /* pretend that the address is validated, so the server sends ACKS, etc. */
        test_ctx->cnx_server->initial_validated = 1;
        /* Set the time to server next wake. */
        simulated_time = picoquic_get_next_wake_time(test_ctx->qserver, simulated_time);
        has_initial = 0;
        has_handshake = 0;
        /* Get the first flight. */
        do {
            has_packet = 0;
            ret = pto_server_prepare(test_ctx, simulated_time, &has_packet, &has_initial, &has_handshake);
        } while (ret == 0 && has_packet);
    }

    /* verify that the packet has Initial and Handshake */
    if (ret == 0) {
        /* Set the time to server next wake. */
        has_initial = 0;
        has_handshake = 0;
        simulated_time = picoquic_get_next_wake_time(test_ctx->qserver, simulated_time);
        /* Get the PTO. */
        do {
            has_packet = 0;
            ret = pto_server_prepare(test_ctx, simulated_time, &has_packet, &has_initial, &has_handshake);
        } while (ret == 0 && has_packet);

        if (ret == 0 && !(has_initial && has_handshake)) {
            /* Bug. The server out to repeat both the initial packet and some handshake packet */
            ret = -1;
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

/* An Initial packet that carries the connection ID chosen by the server only
 * validates the client's address if that ID has at least 64 bits of entropy
 * (RFC 9000, section 8.1). Otherwise, the amplification limit must remain until
 * the first Handshake packet arrives, and the connection must still complete.
 */
static int initial_cid_entropy_test_one(uint8_t cid_length, int use_lb, int expect_validated)
{
    int ret = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    size_t length = 0;
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_connection_id_t initial_cid = { { 0x94, 0x01, 0xe2, 0, 0, 0, 0, 0}, 8 };

    initial_cid.id[3] = cid_length;
    initial_cid.id[4] = (uint8_t)use_lb;

    ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid);

    if (ret == 0) {
        if (use_lb) {
            picoquic_load_balancer_config_t lb_config = { 0 };
            lb_config.method = picoquic_load_balancer_cid_clear;
            lb_config.server_id_length = 2;
            lb_config.connection_id_length = cid_length;
            lb_config.server_id64 = 0x0102;
            ret = picoquic_lb_compat_cid_config(test_ctx->qserver, &lb_config);
        }
        else {
            ret = picoquic_set_default_connection_id_length(test_ctx->qserver, cid_length);
        }
    }

    if (ret == 0) {
        ret = picoquic_start_client_cnx(test_ctx->cnx_client);
    }
    /* Send the first Initial packet, to create the server connection */
    if (ret == 0) {
        ret = initial_pto_prepare(test_ctx, &simulated_time, &length);
    }
    if (ret == 0 && test_ctx->cnx_server->initial_validated) {
        DBG_PRINTF("%s", "Address validated by the first packet");
        ret = -1;
    }
    /* Repeat it, with the connection ID chosen by the server */
    if (ret == 0) {
        test_ctx->cnx_client->path[0]->first_tuple->p_remote_cnxid->cnx_id =
            test_ctx->cnx_server->path[0]->first_tuple->p_local_cnxid->cnx_id;
        ret = initial_pto_wait(test_ctx, &simulated_time, simulated_time + 5000000, &length);
    }
    if (ret == 0 && (length == 0 || (int)test_ctx->cnx_server->initial_validated != expect_validated)) {
        DBG_PRINTF("CID length %d, lb %d: sent %zu bytes, validated = %d, expected %d", cid_length, use_lb,
            length, (int)test_ctx->cnx_server->initial_validated, expect_validated);
        ret = -1;
    }
    /* In all cases, the handshake completes and validates the address */
    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }
    if (ret == 0 && (!TEST_CLIENT_READY || !TEST_SERVER_READY || !test_ctx->cnx_server->initial_validated)) {
        ret = -1;
    }

    if (test_ctx != NULL) {
        if (use_lb) {
            picoquic_lb_compat_cid_config_free(test_ctx->qserver);
        }
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

int initial_cid_entropy_test(void)
{
    int ret = initial_cid_entropy_test_one(8, 0, 1);

    if (ret == 0) {
        ret = initial_cid_entropy_test_one(7, 0, 0);
    }
    if (ret == 0) {
        ret = initial_cid_entropy_test_one(8, 1, 0);
    }
    return ret;
}

/* Test of out of order crypto packets.
* We test that by injecting a crypto handshake frame with an
* offset of 64K in the crypto context. There will be three tests,
* for initial, handshake and 1 rtt contexts.
 */


int crypto_hs_offset_test_one(picoquic_packet_context_enum pc)
{
    int ret = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    //size_t length = 0;
    uint64_t simulated_time = 0;
    picoquic_connection_id_t initial_cid = { { 0xC0, 0xFF, 0x5E, 0x40, 0, 0, 0, 0}, 8 };
    uint8_t bad_crypto_hs[] = { picoquic_frame_type_crypto_hs, 0x80, 0x01, 0, 0, 4, 1, 2, 3, 4 };

    initial_cid.id[4] = (uint8_t)pc;

    /* Create a client. */
    ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid);
    if (ret != 0) {
        DBG_PRINTF("Cannot initialize context, ret = 0x%x", ret);
    }
    else {
        /* Set the binlog */
        picoquic_set_qlog(test_ctx->qserver, ".");
        /* start the client connection */
        ret = picoquic_start_client_cnx(test_ctx->cnx_client);
    }

    if (ret == 0) {
        /* Inject the  made up packet */
        ret = picoquic_queue_misc_frame(test_ctx->cnx_client, bad_crypto_hs, sizeof(bad_crypto_hs), 1, pc);
    }


    /* Try to establish the connection */
    if (ret == 0) {
        if (wait_client_connection_timeout(test_ctx, &simulated_time, 300000000) == 0) {
            if (test_ctx->cnx_server != NULL) {
                if (test_ctx->cnx_server->cnx_state != picoquic_state_handshake_failure &&
                    test_ctx->cnx_server->cnx_state < picoquic_state_disconnecting) {
                    /* Should wait for ready state */
                    DBG_PRINTF("Unexpected success, pc=%d\n", pc);
                    ret = -1;
                }
            }
        }
    }

    if (ret == 0 && !(
        test_ctx->cnx_client->remote_error == PICOQUIC_TRANSPORT_CRYPTO_BUFFER_EXCEEDED ||
        test_ctx->cnx_client->local_error == PICOQUIC_ERROR_IDLE_TIMEOUT)) {
        DBG_PRINTF("For pc=%d, expected error 0x%x, got 0x%x, local 0x%x\n", pc,
            PICOQUIC_TRANSPORT_CRYPTO_BUFFER_EXCEEDED,
            test_ctx->cnx_client->remote_error, test_ctx->cnx_client->local_error);
        ret = -1;
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

int crypto_hs_offset_test(void)
{
    picoquic_packet_context_enum pc[] = { picoquic_packet_context_initial,
        picoquic_packet_context_handshake, picoquic_packet_context_application };
    size_t nb_pc = sizeof(pc) / sizeof(picoquic_packet_context_enum);
    int ret = 0;

    for (size_t i = 0; i < nb_pc && ret == 0; i++) {
        ret = crypto_hs_offset_test_one(pc[i]);
    }

    return ret;
}

/*
* Test what happens if there is data sent after reset,
* and possibly other shenanigans.
* 
 */

typedef struct st_reset_loop_callback_t {
    uint64_t data_sent[4];
    uint64_t data_received[4];
    int fin_received[4];
    int reset_received[4];
} reset_loop_callback_t;


int reset_loop_prepare_to_send(reset_loop_callback_t * cb, int stream_rank, void* context, size_t space)
{
    int ret = 0;
    uint8_t* buffer;

    if (stream_rank >= 4) {
        ret = -1;
    }
    else {
        int is_fin = (cb->data_sent[stream_rank] + space > 1000000);
        buffer = (uint8_t*)picoquic_provide_stream_data_buffer(context, space, is_fin, !is_fin);

        if (buffer == NULL) {
            ret = -1;
        }
        else {
            memset(buffer, (uint8_t)('a' + stream_rank), space);
            cb->data_sent[stream_rank] += space;
        }
    }
    return ret;
}

int reset_loop_callback(picoquic_cnx_t* cnx,
    uint64_t stream_id, uint8_t* bytes, size_t length,
    picoquic_call_back_event_t fin_or_event, void* callback_ctx, void* UNUSED(v_stream_ctx))
{

    int ret = 0;
    int stream_rank = (int)((stream_id / 2) - 2) + cnx->client_mode;
    reset_loop_callback_t* cb = (reset_loop_callback_t*)callback_ctx;

    if (ret == 0) {
        switch (fin_or_event) {
        case picoquic_callback_stream_data:
        case picoquic_callback_stream_fin:
            cb->data_received[stream_rank] += length;
            if (fin_or_event == picoquic_callback_stream_fin) {
                cb->fin_received[stream_rank] += 1;
            }
            if (!cnx->client_mode && cb->data_sent[stream_rank] == 0) {
                picoquic_mark_active_stream(cnx, stream_id, 1, cb);
            }
            break;
        case picoquic_callback_prepare_to_send:
            ret = reset_loop_prepare_to_send(cb, stream_rank, bytes, length);
            break;
        case picoquic_callback_datagram:
            /* Receive data in a datagram */
            break;
        case picoquic_callback_prepare_datagram:
            ret = -1;
            break;
        case picoquic_callback_stream_reset: /* Client reset stream #x */
            cb->reset_received[stream_rank] += 1;
            break;
        case picoquic_callback_stop_sending: /* Client asks server to reset stream #x */
            ret = picoquic_reset_stream(cnx, stream_id, 0);
            break;
        case picoquic_callback_stateless_reset: /* Received an error message */
        case picoquic_callback_close: /* Received connection close */
        case picoquic_callback_application_close: /* Received application close */
            /* Remove the connection from the context, and then delete it */
            picoquic_set_callback(cnx, NULL, NULL);
            break;
        case picoquic_callback_version_negotiation:
            /* The server should never receive a version negotiation response */
            break;
        case picoquic_callback_almost_ready:
        case picoquic_callback_ready:
            break;
        case picoquic_callback_datagram_acked:
            /* Ack for packet carrying datagram-object received from peer */
        case picoquic_callback_datagram_lost:
            /* Packet carrying datagram-object probably lost */
        case picoquic_callback_datagram_spurious:
            /* Packet carrying datagram-object was not really lost */
            break;
        case picoquic_callback_pacing_changed:
            /* Notification of rate change from congestion controller */
            break;
        default:
            /* unexpected */
            break;
        }
    }

    if (ret != 0) {
        DBG_PRINTF("Reset loop callback returns %d, event %d", ret, fin_or_event);
    }

    return ret;
}

int reset_loop_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t timeout;
    uint64_t test_stream = 8;
    reset_loop_callback_t cb = { 0 };
    picoquic_stream_head_t* stream = NULL;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 0, 0);

    if (ret == 0) {
        uint8_t bogus_data[4] = { 0 };
        picoquic_set_default_callback(test_ctx->qserver, reset_loop_callback, &cb);
        picoquic_set_callback(test_ctx->cnx_client, reset_loop_callback, &cb);
        picoquic_start_client_cnx(test_ctx->cnx_client);
        picoquic_add_to_stream(test_ctx->cnx_client, 4, bogus_data, 4, 0);
        picoquic_add_to_stream(test_ctx->cnx_client, 8, bogus_data, 4, 0);
    }

    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }

    /* Prepare to send data */
    if (ret == 0) {
        picoquic_mark_active_stream(test_ctx->cnx_client, 4, 1, &cb);
        picoquic_mark_active_stream(test_ctx->cnx_client, 8, 1, &cb);
        /* set priorities */
        if (ret == 0) {
            ret = picoquic_set_stream_priority(test_ctx->cnx_client, 4, 8);
        }
        if (ret == 0) {
            ret = picoquic_set_stream_priority(test_ctx->cnx_client, 8, 8);
        }
    }

    /* Perform a few rounds of sending loop, but not enough to send all the data */
    if (ret == 0) {
        timeout = simulated_time + 100000;
        ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, timeout);
    }

    /* trigger a reset of tst stream */
    if (ret == 0) {
        ret = picoquic_reset_stream(test_ctx->cnx_server, test_stream, 0);
    }

    /* set priorities */
    if (ret == 0) {
        ret = picoquic_set_stream_priority(test_ctx->cnx_client, 4, 9);
    }
    if (ret == 0) {
        ret = picoquic_set_stream_priority(test_ctx->cnx_client, 8, 7);
    }
    if (ret == 0) {
        ret = picoquic_set_stream_priority(test_ctx->cnx_server, 4, 9);
    }
    if (ret == 0) {
        ret = picoquic_set_stream_priority(test_ctx->cnx_server, 8, 7);
    }

    /* make sure that reset is sent */
    if (ret == 0) {
        timeout = simulated_time + 100000;
        for (int i = 0; ret == 0 && i < 16; i++) {
            int was_active = 0;
            ret = tls_api_one_sim_round(test_ctx, &simulated_time, timeout, &was_active);
            if (ret == 0) {
                stream = picoquic_find_stream(test_ctx->cnx_server, test_stream);
                if (stream == NULL) {
                    ret = -1;
                    break;
                }
                else if (stream->reset_sent) {
                    break;
                }
            }
        }
    }
    if (ret == 0 && (stream == NULL || !stream->reset_sent)) {
        DBG_PRINTF("Could not reset stream %" PRIu64, test_stream);
        ret = -1;
    }

    if (ret == 0) {
        /* add data to the stream to elicit some bad behavior */
        uint8_t bogus_data[4] = { 1, 2, 3, 4 }; 
        if (picoquic_add_to_stream(test_ctx->cnx_server, test_stream, bogus_data, 4, 1) == 0) {
            DBG_PRINTF("Adding on stream %" PRIu64 " after reset should be forbidden", test_stream);
            ret = -1;
        }
    }

    if (ret == 0) {
        /* add data to the stream to elicit some bad behavior */
        uint8_t bogus_context[4] = { 0, 0, 0, 0 };
        if (picoquic_mark_active_stream(test_ctx->cnx_server, test_stream, 1, bogus_context) == 0) {
            DBG_PRINTF("Marking stream %" PRIu64 " active after reset should be forbidden", test_stream);
            ret = -1;
        }
    }

    /* Do a loop to check the behavior */
    if (ret == 0) {
        timeout = simulated_time + 2000000;
        ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, timeout);
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

/*
* Add a series of tests for the "reset_stream_at" function.
* Basic: verify that if one stream is created but not sent yet, we can
* reset it and verify that the "reliable_size" bytes have been
* delivered.
*/

static test_api_stream_desc_t test_scenario_reset_at[] = {
    { 4, 0, 257, 1000000 }
};

typedef enum {
    rsat_basic,
    rsat_limit,
    rsat_loss
} reset_stream_at_test_enum;

int reset_stream_at_test_one(reset_stream_at_test_enum rsat_spec)
{
    /* set a test context, establish the connection, 
     * ensure that reset_at is supported.
     */
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t timeout = 0;
    uint64_t reliable_size = 0;
    uint64_t sent_limit = 0;

    picoquic_connection_id_t icid = { { 0x8e, 0x5e, 0x57, 0xa7, 0, 0, 0, 0}, 8 };
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    int ret;
    
    icid.id[4] = (uint8_t)rsat_spec;

    ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0, &icid);

    if (ret == 0) {
        /* set parameters */
        test_ctx->qserver->default_tp.is_reset_stream_at_enabled = 1;
        test_ctx->cnx_client->local_parameters.is_reset_stream_at_enabled = 1;
        /* request logs */
        test_ctx->qserver->use_long_log = 1;
        picoquic_set_qlog(test_ctx->qserver, ".");
        test_ctx->qclient->use_long_log = 1;
        picoquic_set_qlog(test_ctx->qclient, ".");
        /* start connection */
        ret = picoquic_start_client_cnx(test_ctx->cnx_client);
    }
    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }

    if (ret == 0) {
        if (!test_ctx->cnx_client->is_reset_stream_at_enabled ||
            !test_ctx->cnx_server->is_reset_stream_at_enabled) {
            DBG_PRINTF("Fail no negotiate reset_at, client: %d, server: %d",
                test_ctx->cnx_client->is_reset_stream_at_enabled,
                test_ctx->cnx_server->is_reset_stream_at_enabled);
            ret = -1;
        }
    }

    if (ret == 0 && rsat_spec == rsat_loss) {
        loss_mask = 0xf0a05007030c9042ull;
    }

    /* Prepare to send data */
    ret = test_api_init_send_recv_scenario(test_ctx, test_scenario_reset_at, sizeof(test_scenario_reset_at));

    /* Run a few runs of simulation to make sure that some amount of data is sent */
    if (ret == 0) {
        timeout = 30000;
        ret = tls_api_wait_for_timeout(test_ctx, &simulated_time, timeout);
    }

    if (ret == 0) {
        uint64_t received = test_ctx->test_stream[0].r_recv_nb;
        picoquic_stream_head_t* stream = NULL;
        if ((stream = picoquic_find_stream(test_ctx->cnx_server, 4)) == NULL) {
            ret = -1;
        }
        else {
            sent_limit = stream->sent_offset;
        }

        switch (rsat_spec) {
        case rsat_limit:
            /* receive everything that was already sent, but no more */
            reliable_size = sent_limit;
            break;
        case rsat_loss:
            /* ask for more data than was received, to test loss recovery vs reset */
            reliable_size = received + 5000;
            break;
        case rsat_basic:
            default:
            /* Very basic scenario: reset at something almost already received */
            reliable_size = received + 1;
            break;
        }

        if (reliable_size > sent_limit) {
            reliable_size = sent_limit;
        }

        if (reliable_size > 0) {
            ret = picoquic_reset_stream_at(test_ctx->cnx_server, 4, 0, reliable_size);
        }
    }

    if (ret == 0) {
        ret = tls_api_data_sending_loop(test_ctx, &loss_mask, &simulated_time, 1000);
    }

    if (ret == 0 && !test_ctx->test_finished) {
        DBG_PRINTF("Failed no complete test at time %llu, received %llu",
            (unsigned long long)simulated_time,
            (unsigned long long)test_ctx->test_stream[0].r_recv_nb);
        ret = -1;
    }

    if (ret == 0) {
        if (test_ctx->test_stream[0].r_recv_nb < reliable_size) {
            DBG_PRINTF("Fail no receive %llu, got %llu",
                (unsigned long long)reliable_size,
                (unsigned long long)test_ctx->test_stream[0].r_recv_nb);
            ret = -1;
        }
    }
    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

int reset_stream_at_basic_test(void)
{
    return reset_stream_at_test_one(rsat_basic);
}

int reset_stream_at_limit_test(void)
{
    return reset_stream_at_test_one(rsat_limit);
}

int reset_stream_at_loss_test(void)
{
    return reset_stream_at_test_one(rsat_loss);
}

/* Unit test for picoquic_error_name() */

typedef struct {
    uint64_t code;
    const char* expected;
} error_name_case_t;

int error_name_test(void)
{
    int ret = 0;
    int failures = 0;

    // Table of error codes and expected names
    static const error_name_case_t cases[] = {
        // Protocol errors (all switch cases)
        { PICOQUIC_TRANSPORT_NO_ERROR, "no_error" },
        { PICOQUIC_TRANSPORT_INTERNAL_ERROR, "internal_error" },
        { PICOQUIC_TRANSPORT_SERVER_BUSY, "connection_refused" },
        { PICOQUIC_TRANSPORT_FLOW_CONTROL_ERROR, "flow_control_error" },
        { PICOQUIC_TRANSPORT_STREAM_LIMIT_ERROR, "stream_limit_error" },
        { PICOQUIC_TRANSPORT_STREAM_STATE_ERROR, "stream_state_error" },
        { PICOQUIC_TRANSPORT_FINAL_OFFSET_ERROR, "final_size_error" },
        { PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR, "frame_encoding_error" },
        { PICOQUIC_TRANSPORT_PARAMETER_ERROR, "transport_parameter_error" },
        { PICOQUIC_TRANSPORT_CONNECTION_ID_LIMIT_ERROR, "connection_id_limit_error" },
        { PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION, "protocol_violation" },
        { PICOQUIC_TRANSPORT_INVALID_TOKEN, "invalid_token" },
        { PICOQUIC_TRANSPORT_APPLICATION_ERROR, "application_error" },
        { PICOQUIC_TRANSPORT_CRYPTO_BUFFER_EXCEEDED, "crypto_buffer_exceeded" },
        { PICOQUIC_TRANSPORT_KEY_UPDATE_ERROR, "key_update_error" },
        { PICOQUIC_TRANSPORT_AEAD_LIMIT_REACHED, "aead_limit_reached" },
        { PICOQUIC_TRANSPORT_NO_VIABLE_PATH, "no_viable_path" },
        { PICOQUIC_TLS_ALERT_WRONG_ALPN, "wrong alpn" },
        { PICOQUIC_TLS_HANDSHAKE_FAILED, "tls handshake failed" },
        { PICOQUIC_TRANSPORT_VERSION_NEGOTIATION_ERROR, "version_negotiation_error" },
        { PICOQUIC_TRANSPORT_APPLICATION_ABANDON, "application_abandon" },
        { PICOQUIC_TRANSPORT_RESOURCE_LIMIT_REACHED, "resource_limit_reached" },
        { PICOQUIC_TRANSPORT_UNSTABLE_INTERFACE, "unstable_interface" },
        { PICOQUIC_TRANSPORT_NO_CID_AVAILABLE, "no_cid_available" },

        // Picoquic local error codes (all switch cases)
        { PICOQUIC_ERROR_DUPLICATE, "duplicate" },
        { PICOQUIC_ERROR_AEAD_CHECK, "payload_decrypt_error" },
        { PICOQUIC_ERROR_UNEXPECTED_PACKET, "unexpected packet" },
        { PICOQUIC_ERROR_MEMORY, "memory" },
        { PICOQUIC_ERROR_CNXID_CHECK, "connection ID check" },
        { PICOQUIC_ERROR_INITIAL_TOO_SHORT, "" },
        { PICOQUIC_ERROR_VERSION_NEGOTIATION_SPOOFED, "version negotation spoofed" },
        { PICOQUIC_ERROR_MALFORMED_TRANSPORT_EXTENSION, "malformed transport extension" },
        { PICOQUIC_ERROR_EXTENSION_BUFFER_TOO_SMALL, "extension buffer too small" },
        { PICOQUIC_ERROR_ILLEGAL_TRANSPORT_EXTENSION, "illegal transport extension" },
        { PICOQUIC_ERROR_CANNOT_RESET_STREAM_ZERO, "cannot reset the crypto stream" },
        { PICOQUIC_ERROR_INVALID_STREAM_ID, "invalid stream id" },
        { PICOQUIC_ERROR_STREAM_ALREADY_CLOSED, "stream already closed" },
        { PICOQUIC_ERROR_FRAME_BUFFER_TOO_SMALL, "frame buffer too small" },
        { PICOQUIC_ERROR_INVALID_FRAME, "invalid frame" },
        { PICOQUIC_ERROR_CANNOT_CONTROL_STREAM_ZERO, "cannot control the crypto stream" },
        { PICOQUIC_ERROR_RETRY, "retry" },
        { PICOQUIC_ERROR_DISCONNECTED, "disconnected" },
        { PICOQUIC_ERROR_DETECTED, "error detected" },
        { PICOQUIC_ERROR_INVALID_TICKET, "invalid ticket" },
        { PICOQUIC_ERROR_INVALID_FILE, "invalid file" },
        { PICOQUIC_ERROR_SEND_BUFFER_TOO_SMALL, "send buffer too small" },
        { PICOQUIC_ERROR_UNEXPECTED_STATE, "unexpected state" },
        { PICOQUIC_ERROR_UNEXPECTED_ERROR, "unexpected error" },
        { PICOQUIC_ERROR_TLS_SERVER_CON_WITHOUT_CERT, "server configuration without cert" },
        { PICOQUIC_ERROR_NO_SUCH_FILE, "no such file" },
        { PICOQUIC_ERROR_STATELESS_RESET, "stateless reset" },
        { PICOQUIC_ERROR_CONNECTION_DELETED, "connection deleted" },
        { PICOQUIC_ERROR_CNXID_SEGMENT, "connection ID segment error" },
        { PICOQUIC_ERROR_CNXID_NOT_AVAILABLE, "connection ID not available" },
        { PICOQUIC_ERROR_MIGRATION_DISABLED, "migration disabled" },
        { PICOQUIC_ERROR_CANNOT_COMPUTE_KEY, "cannot compute key" },
        { PICOQUIC_ERROR_CANNOT_SET_ACTIVE_STREAM, "cannot set active stream" },
        { PICOQUIC_ERROR_CANNOT_CHANGE_ACTIVE_CONTEXT, "cannot change active context" },
        { PICOQUIC_ERROR_INVALID_TOKEN, "invalid token" },
        { PICOQUIC_ERROR_INITIAL_CID_TOO_SHORT, "initial CID too short" },
        { PICOQUIC_ERROR_KEY_ROTATION_NOT_READY, "key rotation not ready" },
        { PICOQUIC_ERROR_AEAD_NOT_READY, "aead not ready" },
        { PICOQUIC_ERROR_NO_ALPN_PROVIDED, "no ALPN provided" },
        { PICOQUIC_ERROR_NO_CALLBACK_PROVIDED, "no callback provided" },
        { PICOQUIC_STREAM_RECEIVE_COMPLETE, "stream receive complete" },
        { PICOQUIC_ERROR_PACKET_HEADER_PARSING, "packet header parsing" },
        { PICOQUIC_ERROR_QUIC_BIT_MISSING, "QUIC bit missing" },
        { PICOQUIC_NO_ERROR_TERMINATE_PACKET_LOOP, "terminate packet loop (not an error)" },
        { PICOQUIC_NO_ERROR_SIMULATE_NAT, "simulate NAT (not an error)" },
        { PICOQUIC_NO_ERROR_SIMULATE_MIGRATION, "simulate migration (not an error)" },
        { PICOQUIC_ERROR_VERSION_NOT_SUPPORTED, "version not supported" },
        { PICOQUIC_ERROR_IDLE_TIMEOUT, "idle timeout" },
        { PICOQUIC_ERROR_REPEAT_TIMEOUT, "repeat timeout" },
        { PICOQUIC_ERROR_HANDSHAKE_TIMEOUT, "handshake timeout" },
        { PICOQUIC_ERROR_SOCKET_ERROR, "socket" },
        { PICOQUIC_ERROR_VERSION_NEGOTIATION, "version negotiation" },
        { PICOQUIC_ERROR_PACKET_TOO_LONG, "packet too long" },
        { PICOQUIC_ERROR_PACKET_WRONG_VERSION, "wrong version" },
        { PICOQUIC_ERROR_PORT_BLOCKED, "port blocked" },
        { PICOQUIC_ERROR_DATAGRAM_TOO_LONG, "datagram too long" },
        { PICOQUIC_ERROR_PATH_ID_INVALID, "invalid path ID" },
        { PICOQUIC_ERROR_RETRY_NEEDED, "retry needed" },
        { PICOQUIC_ERROR_SERVER_BUSY, "server busy" },
        { PICOQUIC_ERROR_PATH_DUPLICATE, "duplicate path" },
        { PICOQUIC_ERROR_PATH_ID_BLOCKED, "blocked by lack of path ID" },
        { PICOQUIC_ERROR_PATH_CID_BLOCKED, "blocked by lack of CID" },
        { PICOQUIC_ERROR_PATH_ADDRESS_FAMILY, "path address family" },
        { PICOQUIC_ERROR_PATH_NOT_READY, "path not ready" },
        { PICOQUIC_ERROR_PATH_LIMIT_EXCEEDED, "path limit exceeded" },
        { PICOQUIC_ERROR_REDIRECTED, "redirected to proxy (not an error)" },
        { PICOQUIC_ERROR_PADDING_PACKET, "padding_packet" },

        // Crypto error alert range (default branch)
        { 0x101, "crypto error alert" },
        { 0x150, "crypto error alert" },
        { 0x1FF, "crypto error alert" },

        // Unknown picoquic error range (default branch)
        { 0x450, "unknown picoquic error" },
        { 0x4FF, "unknown picoquic error" },

        // Unknown error (default branch)
        { 0x200, "unknown" },
        { 0x500, "unknown" },
        { 0xFFFFFFFFFFFFFFFFull, "unknown" }
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        const char* got = picoquic_error_name(cases[i].code);
        if (strcmp(got, cases[i].expected) != 0) {
            fprintf(stderr, "FAIL: error_code=0x%llx got=\"%s\" expected=\"%s\"\n",
                (unsigned long long)cases[i].code, got, cases[i].expected);
            ret = -1;
            failures++;
        }
    }

    if (failures == 0) {
        printf("All error_name_test cases passed.\n");
    }
    return ret;
}

/* Verify the connection-wide count of stream data nodes, cnx->nb_stream_data_nodes,
 * through each path that adds or removes nodes: out of order arrival, in order
 * delivery, switch to direct receive, and stream deletion. */
static int stream_data_nodes_noop_callback(picoquic_cnx_t* UNUSED(cnx),
    uint64_t UNUSED(stream_id), uint8_t* UNUSED(bytes), size_t UNUSED(length),
    picoquic_call_back_event_t UNUSED(fin_or_event), void* UNUSED(callback_ctx), void* UNUSED(v_stream_ctx))
{
    return 0;
}

#ifdef PICOQUIC_WITH_DIRECT_RECEIVE
static int stream_data_nodes_direct_receive(picoquic_cnx_t* UNUSED(cnx),
    uint64_t UNUSED(stream_id), int UNUSED(fin), const uint8_t* UNUSED(bytes), uint64_t offset, size_t UNUSED(length),
    void* direct_receive_ctx)
{
    const uint64_t* fail_at = (const uint64_t*)direct_receive_ctx;
    return fail_at != NULL && offset == *fail_at ? PICOQUIC_ERROR_MEMORY : 0;
}

static int stream_data_nodes_counted_direct_receive(picoquic_cnx_t* UNUSED(cnx),
    uint64_t UNUSED(stream_id), int UNUSED(fin), const uint8_t* UNUSED(bytes), uint64_t UNUSED(offset), size_t length,
    void* direct_receive_ctx)
{
    *(size_t*)direct_receive_ctx += length;
    return 0;
}
#endif

/* Decode a STREAM frame carrying length bytes, return the result of picoquic_decode_frames */
static int stream_data_nodes_decode_chunk(picoquic_cnx_t* cnx, uint64_t stream_id, uint64_t offset, size_t length,
    uint64_t simulated_time)
{
    int ret = 0;
    uint8_t frame[1100];
    uint8_t* bytes = frame;
    uint8_t* bytes_max = frame + sizeof(frame);

    /* STREAM frame with OFF and LEN bits. */
    *bytes++ = picoquic_frame_type_stream_range_min | 0x04 | 0x02;
    if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream_id)) == NULL ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, offset)) == NULL ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, length)) == NULL ||
        bytes + length > bytes_max) {
        ret = -1;
    }
    else {
        memset(bytes, (uint8_t)offset, length);
        bytes += length;
        ret = picoquic_decode_frames(cnx, cnx->path[0], frame, bytes - frame, NULL, picoquic_epoch_1rtt,
            (struct sockaddr*)&cnx->path[0]->first_tuple->peer_addr,
            (struct sockaddr*)&cnx->path[0]->first_tuple->local_addr,
            123, 0, NULL, simulated_time);
    }
    return ret;
}

static int stream_data_nodes_decode_byte(picoquic_cnx_t* cnx, uint64_t stream_id, uint64_t offset, uint64_t simulated_time)
{
    return stream_data_nodes_decode_chunk(cnx, stream_id, offset, 1, simulated_time);
}

static int stream_data_nodes_receive_byte(picoquic_cnx_t* cnx, uint64_t stream_id, uint64_t offset, uint64_t simulated_time)
{
    int ret = stream_data_nodes_decode_byte(cnx, stream_id, offset, simulated_time);

    if (ret != 0 || cnx->cnx_state > picoquic_state_ready) {
        DBG_PRINTF("Stream %" PRIu64 ", offset %" PRIu64 ": error 0x%x", stream_id, offset, ret);
        ret = -1;
    }
    return ret;
}

/* Return 0 if each cached minimum and the connection count match the stream trees, -1 otherwise. */
static int picoquic_check_stream_data_nodes(picoquic_cnx_t* cnx)
{
    uint64_t nb_nodes = 0;
    picoquic_stream_head_t* stream = picoquic_first_stream(cnx);

    while (stream != NULL) {
        picoquic_stream_data_node_t* first = (picoquic_stream_data_node_t*)picosplay_first(&stream->stream_data_tree);
        if (stream->first_stream_data != first) {
            DBG_PRINTF("Stream %" PRIu64 ": cached first %p, tree first %p", stream->stream_id,
                (void*)stream->first_stream_data, (void*)first);
            return -1;
        }
        nb_nodes += (uint64_t)stream->stream_data_tree.size;
        stream = picoquic_next_stream(stream);
    }
    return (nb_nodes == cnx->nb_stream_data_nodes) ? 0 : -1;
}

static int stream_data_nodes_check(picoquic_cnx_t* cnx, uint64_t expected, char const* step)
{
    int ret = 0;

    if (picoquic_check_stream_data_nodes(cnx) != 0) {
        DBG_PRINTF("%s: count %" PRIu64 " does not match the stream trees", step, cnx->nb_stream_data_nodes);
        ret = -1;
    }
    else if (cnx->nb_stream_data_nodes != expected) {
        DBG_PRINTF("%s: count %" PRIu64 ", expected %" PRIu64, step, cnx->nb_stream_data_nodes, expected);
        ret = -1;
    }
    return ret;
}

int stream_data_nodes_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t nb_nodes = 0;
#ifdef PICOQUIC_WITH_DIRECT_RECEIVE
    uint64_t fail_at = 4;
#endif
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_cnx_t* cnx = NULL;
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 0, 0);

    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }
    if (ret == 0 && (cnx = test_ctx->cnx_server) == NULL) {
        ret = -1;
    }
    if (ret == 0) {
        picoquic_set_callback(cnx, stream_data_nodes_noop_callback, NULL);
        ret = stream_data_nodes_check(cnx, 0, "start");
    }

    /* Queue one byte at offsets 6, 4 and 2, checking every new minimum. */
    for (uint64_t stream_id = 0; ret == 0 && stream_id <= 8; stream_id += 4) {
        for (uint64_t offset = 6; ret == 0 && offset > 0; offset -= 2) {
            ret = stream_data_nodes_receive_byte(cnx, stream_id, offset, simulated_time);
            if (ret == 0) {
                ret = stream_data_nodes_check(cnx, ++nb_nodes, "new minimum");
            }
        }
    }
    /* Duplicate data does not add nodes. */
    if (ret == 0 && (ret = stream_data_nodes_receive_byte(cnx, 0, 4, simulated_time)) == 0) {
        ret = stream_data_nodes_check(cnx, 9, "duplicate");
    }
    /* Fill one gap at a time, up to and including the last queued node. */
    for (size_t length = 2; ret == 0 && length <= 6; length += 2) {
        if ((ret = stream_data_nodes_decode_chunk(cnx, 0, 0, length, simulated_time)) == 0) {
            ret = stream_data_nodes_check(cnx, --nb_nodes, "in order");
        }
    }
#ifdef PICOQUIC_WITH_DIRECT_RECEIVE
    /* The first direct callback succeeds, the second fails, and a retry drains the remainder. */
    if (ret == 0) {
        if (picoquic_mark_direct_receive_stream(cnx, 4, stream_data_nodes_direct_receive, &fail_at) != PICOQUIC_ERROR_MEMORY) {
            DBG_PRINTF("%s", "Direct receive callback error was not returned");
            ret = -1;
        }
        else {
            ret = stream_data_nodes_check(cnx, --nb_nodes, "direct receive callback error");
        }
    }
    if (ret == 0 && (ret = picoquic_mark_direct_receive_stream(cnx, 4, stream_data_nodes_direct_receive, NULL)) == 0) {
        nb_nodes -= 2;
        ret = stream_data_nodes_check(cnx, nb_nodes, "direct receive retry");
    }
#else
    /* Without direct receive, deleting stream 4 removes its three nodes. */
    if (ret == 0) {
        picoquic_stream_head_t* stream = picoquic_find_stream(cnx, 4);
        if (stream == NULL) {
            DBG_PRINTF("%s", "Cannot find stream 4");
            ret = -1;
        }
        else {
            picoquic_delete_stream(cnx, stream);
            nb_nodes -= 3;
            ret = stream_data_nodes_check(cnx, nb_nodes, "stream 4 deleted");
        }
    }
#endif

    /* [1,7) inserts a new minimum and two more chunks between the buffered bytes. */
    if (ret == 0 && (ret = stream_data_nodes_decode_chunk(cnx, 8, 1, 6, simulated_time)) == 0) {
        nb_nodes += 3;
        ret = stream_data_nodes_check(cnx, nb_nodes, "split overlap");
    }
    /* Repeating that overlap changes neither cache nor node count. */
    if (ret == 0 && (ret = stream_data_nodes_decode_chunk(cnx, 8, 1, 6, simulated_time)) == 0) {
        ret = stream_data_nodes_check(cnx, nb_nodes, "overlap duplicate");
    }
    /* Deleting stream 8 removes all remaining nodes. */
    if (ret == 0) {
        picoquic_stream_head_t* stream = picoquic_find_stream(cnx, 8);
        if (stream == NULL) {
            DBG_PRINTF("%s", "Cannot find stream 8");
            ret = -1;
        }
        else {
            picoquic_delete_stream(cnx, stream);
            ret = stream_data_nodes_check(cnx, 0, "stream deleted");
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

#ifdef PICOQUIC_WITH_DIRECT_RECEIVE
/* Verify that flow-control accounting counts delivered bytes, not offset gaps,
 * both when queued data switches to direct receive and on later direct input. */
int direct_receive_flow_control_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t data_received_before = 0;
    size_t callback_bytes = 0;
    size_t callback_bytes_before = 0;
    int accounting_failed = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_cnx_t* cnx = NULL;
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 0, 0);

    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }
    if (ret == 0 && (cnx = test_ctx->cnx_server) == NULL) {
        ret = -1;
    }
    if (ret == 0) {
        picoquic_set_callback(cnx, stream_data_nodes_noop_callback, NULL);
        for (uint64_t offset = 1; ret == 0 && offset <= 5; offset += 2) {
            ret = stream_data_nodes_receive_byte(cnx, 4, offset, simulated_time);
        }
    }

    if (ret == 0) {
        data_received_before = cnx->data_received;
        ret = picoquic_mark_direct_receive_stream(cnx, 4, stream_data_nodes_counted_direct_receive, &callback_bytes);
        if (ret == 0 && (callback_bytes != 3 || cnx->data_received != data_received_before + 3)) {
            DBG_PRINTF("Switch to direct receive delivered %zu bytes, data_received advanced by %" PRIu64,
                callback_bytes, cnx->data_received - data_received_before);
            accounting_failed = 1;
        }
    }

    if (ret == 0) {
        data_received_before = cnx->data_received;
        callback_bytes_before = callback_bytes;
        ret = stream_data_nodes_receive_byte(cnx, 4, 60000, simulated_time);
        if (ret == 0 && (callback_bytes != callback_bytes_before + 1 || cnx->data_received != data_received_before + 1)) {
            DBG_PRINTF("High-offset direct receive delivered %zu bytes, data_received advanced by %" PRIu64,
                callback_bytes - callback_bytes_before, cnx->data_received - data_received_before);
            accounting_failed = 1;
        }
    }

    if (ret == 0 && accounting_failed) {
        ret = -1;
    }
    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}
#endif

/* Fragmentation attack spread over many streams: one byte frames at odd offsets,
 * 200 per stream so the per stream check never triggers. The connection must be
 * closed exactly when the connection wide count of nodes exceeds the limit. */
int stream_data_nodes_attack_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t nb_trigger = 0;
    int is_closed = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_cnx_t* cnx = NULL;
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 0, 0);

    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }
    if (ret == 0 && (cnx = test_ctx->cnx_server) == NULL) {
        ret = -1;
    }
    if (ret == 0) {
        /* Smallest count above 128 such that count * 1536 > window * 6 */
        picoquic_set_callback(cnx, stream_data_nodes_noop_callback, NULL);
        nb_trigger = ((cnx->maxdata_local - cnx->data_received) * 6) / 1536 + 1;
        if (nb_trigger < 129) {
            nb_trigger = 129;
        }
    }

    for (uint64_t stream_id = 0; ret == 0 && !is_closed && stream_id < 4 * 100; stream_id += 4) {
        for (uint64_t offset = 1; ret == 0 && !is_closed && offset < 400; offset += 2) {
            (void)stream_data_nodes_decode_byte(cnx, stream_id, offset, simulated_time);
            if (cnx->cnx_state > picoquic_state_ready) {
                is_closed = 1;
            }
            else if (cnx->nb_stream_data_nodes >= nb_trigger) {
                DBG_PRINTF("Connection not closed with %" PRIu64 " nodes, limit %" PRIu64,
                    cnx->nb_stream_data_nodes, nb_trigger);
                ret = -1;
            }
        }
    }
    if (ret == 0) {
        if (!is_closed) {
            DBG_PRINTF("Connection not closed after %" PRIu64 " nodes", cnx->nb_stream_data_nodes);
            ret = -1;
        }
        else if (cnx->nb_stream_data_nodes != nb_trigger) {
            DBG_PRINTF("Connection closed with %" PRIu64 " nodes, expected %" PRIu64,
                cnx->nb_stream_data_nodes, nb_trigger);
            ret = -1;
        }
        else if (cnx->local_error != PICOQUIC_TRANSPORT_INTERNAL_ERROR) {
            DBG_PRINTF("Connection closed with error 0x%" PRIx64, cnx->local_error);
            ret = -1;
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

/* Queue data on a local stream so the server prepares packets, which may include MAX_DATA frames */
static int stream_data_nodes_prepare(picoquic_cnx_t* cnx, uint64_t local_stream_id, uint64_t* simulated_time)
{
    uint8_t send_buffer[PICOQUIC_MAX_PACKET_SIZE];
    uint8_t data[16] = { 0 };
    int ret = picoquic_add_to_stream(cnx, local_stream_id, data, sizeof(data), 0);

    for (int i = 0; ret == 0 && i < 8; i++) {
        size_t send_length = 0;
        struct sockaddr_storage addr_to;
        struct sockaddr_storage addr_from;
        int if_index = 0;

        *simulated_time += 1000;
        ret = picoquic_prepare_packet(cnx, *simulated_time, send_buffer, sizeof(send_buffer), &send_length,
            &addr_to, &addr_from, &if_index);
    }
    return ret;
}

/* Verify that out of order fragments at high offsets do not inflate the connection
 * flow control window. The window should only grow once the holes are filled and
 * the data delivered. */
#define STREAM_DATA_NODES_WINDOW_NB_STREAMS 12
#define STREAM_DATA_NODES_WINDOW_OFFSET 60000

int stream_data_nodes_window_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t initial_window = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_cnx_t* cnx = NULL;
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 0, 0);

    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }
    if (ret == 0 && (cnx = test_ctx->cnx_server) == NULL) {
        ret = -1;
    }
    /* MAX_DATA is only sent in the ready state, not in server false start. */
    for (int i = 0; ret == 0 && cnx->cnx_state != picoquic_state_ready; i++) {
        int was_active = 0;
        if (i >= 100) {
            DBG_PRINTF("Server not ready, state %d", cnx->cnx_state);
            ret = -1;
        }
        else {
            ret = tls_api_one_sim_round(test_ctx, &simulated_time, 0, &was_active);
        }
    }
    if (ret == 0) {
        picoquic_set_callback(cnx, stream_data_nodes_noop_callback, NULL);
        initial_window = cnx->maxdata_local;
        if (initial_window > 2 * STREAM_DATA_NODES_WINDOW_NB_STREAMS * STREAM_DATA_NODES_WINDOW_OFFSET) {
            DBG_PRINTF("Initial window %" PRIu64 " too large for the test", initial_window);
            ret = -1;
        }
    }

    /* One byte at a high offset on each stream. */
    for (uint64_t i = 0; ret == 0 && i < STREAM_DATA_NODES_WINDOW_NB_STREAMS; i++) {
        ret = stream_data_nodes_receive_byte(cnx, 4 * i, STREAM_DATA_NODES_WINDOW_OFFSET, simulated_time);
    }
    if (ret == 0 && picoquic_get_reorder_queue_memory(cnx) !=
        STREAM_DATA_NODES_WINDOW_NB_STREAMS * sizeof(picoquic_stream_data_node_t)) {
        DBG_PRINTF("Reorder queue memory %zu, expected %zu", picoquic_get_reorder_queue_memory(cnx),
            STREAM_DATA_NODES_WINDOW_NB_STREAMS * sizeof(picoquic_stream_data_node_t));
        ret = -1;
    }
    if (ret == 0 && (ret = stream_data_nodes_prepare(cnx, 1, &simulated_time)) == 0 &&
        cnx->maxdata_local != initial_window) {
        DBG_PRINTF("Window grew from %" PRIu64 " to %" PRIu64 " with no data delivered",
            initial_window, cnx->maxdata_local);
        ret = -1;
    }

    /* Fill the holes, which delivers the data and empties the reorder queue. */
    for (uint64_t i = 0; ret == 0 && i < STREAM_DATA_NODES_WINDOW_NB_STREAMS; i++) {
        for (uint64_t offset = 0; ret == 0 && offset < STREAM_DATA_NODES_WINDOW_OFFSET; offset += 1000) {
            if (stream_data_nodes_decode_chunk(cnx, 4 * i, offset, 1000, simulated_time) != 0 ||
                cnx->cnx_state > picoquic_state_ready) {
                DBG_PRINTF("Error filling stream %" PRIu64 " at offset %" PRIu64, 4 * i, offset);
                ret = -1;
            }
        }
    }
    if (ret == 0 && picoquic_get_reorder_queue_memory(cnx) != 0) {
        DBG_PRINTF("Reorder queue memory %zu after filling holes", picoquic_get_reorder_queue_memory(cnx));
        ret = -1;
    }
    if (ret == 0 && (ret = stream_data_nodes_prepare(cnx, 5, &simulated_time)) == 0 &&
        cnx->maxdata_local <= initial_window) {
        DBG_PRINTF("Window did not grow after %" PRIu64 " bytes delivered", cnx->data_received);
        ret = -1;
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

#ifdef PICOQUIC_WITH_DIRECT_RECEIVE
/* Duplicate frames on a direct receive stream must not push data_received past the flow control
 * offsets, which would wrap the connection wide fragment check and disable it. */
int direct_receive_duplicate_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t nb_trigger = 0;
    size_t callback_bytes = 0;
    int is_closed = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_cnx_t* cnx = NULL;
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 0, 0);

    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }
    if (ret == 0 && (cnx = test_ctx->cnx_server) == NULL) {
        ret = -1;
    }
    if (ret == 0) {
        picoquic_set_callback(cnx, stream_data_nodes_noop_callback, NULL);
        if (stream_data_nodes_decode_chunk(cnx, 4, 0, 1000, simulated_time) != 0 ||
            picoquic_mark_direct_receive_stream(cnx, 4, stream_data_nodes_counted_direct_receive, &callback_bytes) != 0) {
            DBG_PRINTF("%s", "Cannot set up direct receive on stream 4");
            ret = -1;
        }
    }
    /* Resend the same 1000 bytes until twice the connection window has been passed to the application. */
    for (uint64_t i = 0; ret == 0 && i < (2 * cnx->maxdata_local) / 1000; i++) {
        if (stream_data_nodes_decode_chunk(cnx, 4, 0, 1000, simulated_time) != 0 || cnx->cnx_state > picoquic_state_ready) {
            DBG_PRINTF("Error on duplicate %" PRIu64, i);
            ret = -1;
        }
    }
    if (ret == 0 && (cnx->data_received > cnx->offset_received || cnx->data_received > cnx->maxdata_local)) {
        DBG_PRINTF("data_received %" PRIu64 ", offset_received %" PRIu64 ", maxdata_local %" PRIu64,
            cnx->data_received, cnx->offset_received, cnx->maxdata_local);
        ret = -1;
    }
    if (ret == 0) {
        nb_trigger = ((cnx->maxdata_local - cnx->data_received) * 6) / 1536 + 1;
        if (nb_trigger < 129) {
            nb_trigger = 129;
        }
    }

    /* One byte fragments spread over many streams, 200 per stream, must still trip the connection check. */
    for (uint64_t stream_id = 8; ret == 0 && !is_closed && stream_id < 8 + 4 * 100; stream_id += 4) {
        for (uint64_t offset = 1; ret == 0 && !is_closed && offset < 400; offset += 2) {
            (void)stream_data_nodes_decode_byte(cnx, stream_id, offset, simulated_time);
            if (cnx->cnx_state > picoquic_state_ready) {
                is_closed = 1;
            }
            else if (cnx->nb_stream_data_nodes >= nb_trigger) {
                DBG_PRINTF("Connection not closed with %" PRIu64 " nodes, limit %" PRIu64,
                    cnx->nb_stream_data_nodes, nb_trigger);
                ret = -1;
            }
        }
    }
    if (ret == 0 && (!is_closed || cnx->nb_stream_data_nodes != nb_trigger)) {
        DBG_PRINTF("Closed %d with %" PRIu64 " nodes, expected %" PRIu64, is_closed, cnx->nb_stream_data_nodes, nb_trigger);
        ret = -1;
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}
#endif

/* Issue 2333: in order data grows the stream window far past the max_data limit, then one byte
 * fragments at odd offsets. The connection wide check must still close the connection once the
 * node count exceeds 6 times the connection window, which the limit bounds. */
#define STREAM_DATA_NODES_LIMIT 0x40000

int stream_data_nodes_limit_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t offset = 0;
    uint64_t nb_trigger = 0;
    uint64_t stream_trigger = 0;
    int is_closed = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_cnx_t* cnx = NULL;
    picoquic_stream_head_t* stream = NULL;
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 0, 0);

    if (ret == 0) {
        picoquic_set_max_data_control(test_ctx->qserver, STREAM_DATA_NODES_LIMIT);
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }
    if (ret == 0 && (cnx = test_ctx->cnx_server) == NULL) {
        ret = -1;
    }
    /* MAX_DATA and MAX_STREAM_DATA are only sent in the ready state. */
    for (int i = 0; ret == 0 && cnx->cnx_state != picoquic_state_ready; i++) {
        int was_active = 0;
        if (i >= 100) {
            DBG_PRINTF("Server not ready, state %d", cnx->cnx_state);
            ret = -1;
        }
        else {
            ret = tls_api_one_sim_round(test_ctx, &simulated_time, 0, &was_active);
        }
    }
    if (ret == 0) {
        picoquic_set_callback(cnx, stream_data_nodes_noop_callback, NULL);
    }

    /* Deliver in order data on stream 0, letting the server send MAX_DATA and MAX_STREAM_DATA. */
    for (int i = 0; ret == 0 && (stream == NULL || stream->maxdata_local < 8 * STREAM_DATA_NODES_LIMIT); i++) {
        if (i >= 4096) {
            DBG_PRINTF("Stream window only grew to %" PRIu64, (stream == NULL) ? 0 : stream->maxdata_local);
            ret = -1;
        }
        else if (stream_data_nodes_decode_chunk(cnx, 0, offset, 1000, simulated_time) != 0 ||
            cnx->cnx_state > picoquic_state_ready) {
            DBG_PRINTF("Error delivering stream 0 at offset %" PRIu64, offset);
            ret = -1;
        }
        else {
            offset += 1000;
            stream = picoquic_find_stream(cnx, 0);
            if ((i % 16) == 15) {
                ret = stream_data_nodes_prepare(cnx, 1, &simulated_time);
            }
        }
    }

    if (ret == 0) {
        nb_trigger = ((cnx->maxdata_local - cnx->data_received) * 6) / 1536 + 1;
        if (nb_trigger < 129) {
            nb_trigger = 129;
        }
        stream_trigger = ((stream->maxdata_local - stream->consumed_offset) * 6) / 1536 + 1;
        if (nb_trigger > (STREAM_DATA_NODES_LIMIT * 6) / 1536 + 1 || stream_trigger <= nb_trigger) {
            DBG_PRINTF("Connection trigger %" PRIu64 ", stream trigger %" PRIu64, nb_trigger, stream_trigger);
            ret = -1;
        }
    }

    for (uint64_t i = 0; ret == 0 && !is_closed && i < 2 * nb_trigger; i++) {
        (void)stream_data_nodes_decode_byte(cnx, 0, offset + 1 + 2 * i, simulated_time);
        if (cnx->cnx_state > picoquic_state_ready) {
            is_closed = 1;
        }
        else if (cnx->nb_stream_data_nodes >= nb_trigger) {
            DBG_PRINTF("Connection not closed with %" PRIu64 " nodes, limit %" PRIu64,
                cnx->nb_stream_data_nodes, nb_trigger);
            ret = -1;
        }
    }
    if (ret == 0) {
        if (!is_closed) {
            DBG_PRINTF("Connection not closed after %" PRIu64 " nodes", cnx->nb_stream_data_nodes);
            ret = -1;
        }
        else if (cnx->nb_stream_data_nodes != nb_trigger) {
            DBG_PRINTF("Connection closed with %" PRIu64 " nodes, expected %" PRIu64,
                cnx->nb_stream_data_nodes, nb_trigger);
            ret = -1;
        }
        else if (cnx->local_error != PICOQUIC_TRANSPORT_INTERNAL_ERROR) {
            DBG_PRINTF("Connection closed with error 0x%" PRIx64, cnx->local_error);
            ret = -1;
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

/* Receiver side of a reset after FIN: once the FIN was delivered to the application, the stream is
 * in the terminal "Data Read" state (RFC 9000 3.2), and a later RESET_STREAM must not be signalled. */
typedef struct st_reset_after_fin_ctx_t {
    int nb_fin[3];
    int nb_reset[3];
} reset_after_fin_ctx_t;

static int reset_after_fin_callback(picoquic_cnx_t* UNUSED(cnx),
    uint64_t stream_id, uint8_t* UNUSED(bytes), size_t UNUSED(length),
    picoquic_call_back_event_t fin_or_event, void* callback_ctx, void* UNUSED(v_stream_ctx))
{
    reset_after_fin_ctx_t* ctx = (reset_after_fin_ctx_t*)callback_ctx;
    size_t index = (size_t)(stream_id / 4);

    if (index < 3) {
        if (fin_or_event == picoquic_callback_stream_fin) {
            ctx->nb_fin[index]++;
        }
        else if (fin_or_event == picoquic_callback_stream_reset) {
            ctx->nb_reset[index]++;
        }
    }
    return 0;
}

static int reset_after_fin_decode(picoquic_cnx_t* cnx, uint8_t* frame, size_t length, uint64_t simulated_time)
{
    int ret = picoquic_decode_frames(cnx, cnx->path[0], frame, length, NULL, picoquic_epoch_1rtt,
        (struct sockaddr*)&cnx->path[0]->first_tuple->peer_addr,
        (struct sockaddr*)&cnx->path[0]->first_tuple->local_addr,
        123, 0, NULL, simulated_time);

    if (ret != 0 || cnx->cnx_state > picoquic_state_ready) {
        ret = -1;
    }
    return ret;
}

/* Receive a STREAM frame with OFF and LEN bits, and the FIN bit if requested. */
static int reset_after_fin_stream(picoquic_cnx_t* cnx, uint64_t stream_id, uint64_t offset, size_t length, int fin, uint64_t simulated_time)
{
    int ret = 0;
    uint8_t frame[64];
    uint8_t* bytes = frame;
    uint8_t* bytes_max = frame + sizeof(frame);

    *bytes++ = picoquic_frame_type_stream_range_min | 0x04 | 0x02 | ((fin) ? 0x01 : 0);
    if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream_id)) == NULL ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, offset)) == NULL ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, length)) == NULL ||
        bytes + length > bytes_max) {
        ret = -1;
    }
    else {
        memset(bytes, 'x', length);
        ret = reset_after_fin_decode(cnx, frame, (bytes + length) - frame, simulated_time);
    }
    return ret;
}

static int reset_after_fin_reset(picoquic_cnx_t* cnx, uint64_t stream_id, uint64_t final_size, uint64_t simulated_time)
{
    int ret = 0;
    uint8_t frame[32];
    uint8_t* bytes = frame;
    uint8_t* bytes_max = frame + sizeof(frame);

    *bytes++ = picoquic_frame_type_reset_stream;
    if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream_id)) == NULL ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, 0x17)) == NULL ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, final_size)) == NULL) {
        ret = -1;
    }
    else {
        ret = reset_after_fin_decode(cnx, frame, bytes - frame, simulated_time);
    }
    return ret;
}

int reset_after_fin_received_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_cnx_t* cnx = NULL;
    reset_after_fin_ctx_t cb_ctx;
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 0, 0);

    memset(&cb_ctx, 0, sizeof(cb_ctx));
    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }
    if (ret == 0 && (cnx = test_ctx->cnx_server) == NULL) {
        ret = -1;
    }
    if (ret == 0) {
        picoquic_set_callback(cnx, reset_after_fin_callback, &cb_ctx);
        /* Stream 0: all data and FIN delivered, then reset: the reset is not signalled. */
        if ((ret = reset_after_fin_stream(cnx, 0, 0, 5, 1, simulated_time)) == 0) {
            ret = reset_after_fin_reset(cnx, 0, 5, simulated_time);
        }
        /* Stream 4: data without FIN, then reset: the reset is signalled. */
        if (ret == 0 && (ret = reset_after_fin_stream(cnx, 4, 0, 3, 0, simulated_time)) == 0) {
            ret = reset_after_fin_reset(cnx, 4, 5, simulated_time);
        }
        /* Stream 8: FIN received after a gap, so not delivered, then reset: the reset is signalled. */
        if (ret == 0 && (ret = reset_after_fin_stream(cnx, 8, 2, 3, 1, simulated_time)) == 0) {
            ret = reset_after_fin_reset(cnx, 8, 5, simulated_time);
        }
        if (ret != 0) {
            DBG_PRINTF("%s", "Error decoding the test frames");
        }
        else if (cb_ctx.nb_fin[0] != 1 || cb_ctx.nb_reset[0] != 0) {
            DBG_PRINTF("Stream 0: %d FIN, %d reset, expected 1, 0", cb_ctx.nb_fin[0], cb_ctx.nb_reset[0]);
            ret = -1;
        }
        else if (cb_ctx.nb_fin[1] != 0 || cb_ctx.nb_reset[1] != 1) {
            DBG_PRINTF("Stream 4: %d FIN, %d reset, expected 0, 1", cb_ctx.nb_fin[1], cb_ctx.nb_reset[1]);
            ret = -1;
        }
        else if (cb_ctx.nb_fin[2] != 0 || cb_ctx.nb_reset[2] != 1) {
            DBG_PRINTF("Stream 8: %d FIN, %d reset, expected 0, 1", cb_ctx.nb_fin[2], cb_ctx.nb_reset[2]);
            ret = -1;
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

/* RESET_STREAM_AT received before the reliable part of the stream: the application must get all the
 * reliable bytes, in order, and then a single reset. Each byte holds its offset in the stream. */
#define RELIABLE_RESET_FINAL_SIZE 40
#define RELIABLE_RESET_MAX_CHUNKS 3

typedef struct st_reliable_reset_chunk_t {
    uint64_t offset;
    size_t length;
} reliable_reset_chunk_t;

typedef struct st_reliable_reset_case_t {
    char const* name;
    uint64_t reliable_size;
    reliable_reset_chunk_t before[RELIABLE_RESET_MAX_CHUNKS]; /* received before the reset */
    reliable_reset_chunk_t after[RELIABLE_RESET_MAX_CHUNKS]; /* received after the reset */
} reliable_reset_case_t;

static const reliable_reset_case_t reliable_reset_cases[] = {
    { "One chunk", 10, { { 0, 0 } }, { { 0, 10 } } },
    { "Several chunks", 10, { { 0, 0 } }, { { 0, 3 }, { 3, 3 }, { 6, 4 } } },
    { "Chunks out of order", 10, { { 0, 0 } }, { { 6, 4 }, { 3, 3 }, { 0, 3 } } },
    { "Gap, reliable data behind it", 20, { { 0, 5 }, { 10, 10 } }, { { 5, 5 } } },
    { "Gap, other data behind it", 10, { { 0, 5 }, { 10, 10 } }, { { 5, 5 } } },
    { "Ends inside a chunk", 10, { { 0, 0 } }, { { 0, 5 }, { 5, 10 } } },
    { "Reliable size equals final size", RELIABLE_RESET_FINAL_SIZE, { { 0, 0 } }, { { 0, RELIABLE_RESET_FINAL_SIZE } } }
};

typedef struct st_reliable_reset_ctx_t {
    uint64_t nb_bytes;
    uint64_t nb_bytes_at_reset;
    int nb_reset;
    int is_out_of_order;
} reliable_reset_ctx_t;

static int reliable_reset_callback(picoquic_cnx_t* UNUSED(cnx),
    uint64_t UNUSED(stream_id), uint8_t* bytes, size_t length,
    picoquic_call_back_event_t fin_or_event, void* callback_ctx, void* UNUSED(v_stream_ctx))
{
    reliable_reset_ctx_t* ctx = (reliable_reset_ctx_t*)callback_ctx;

    if (fin_or_event == picoquic_callback_stream_data) {
        for (size_t i = 0; i < length; i++) {
            ctx->is_out_of_order |= (bytes[i] != (uint8_t)ctx->nb_bytes);
            ctx->nb_bytes++;
        }
    }
    else if (fin_or_event == picoquic_callback_stream_reset) {
        ctx->nb_bytes_at_reset = ctx->nb_bytes;
        ctx->nb_reset++;
    }
    return 0;
}

static int reliable_reset_receive(picoquic_cnx_t* cnx, uint64_t stream_id, reliable_reset_chunk_t const* chunks, uint64_t simulated_time)
{
    int ret = 0;

    for (int i = 0; ret == 0 && i < RELIABLE_RESET_MAX_CHUNKS && chunks[i].length > 0; i++) {
        uint8_t frame[64];
        uint8_t* bytes = frame;
        uint8_t* bytes_max = frame + sizeof(frame);

        *bytes++ = picoquic_frame_type_stream_range_min | 0x04 | 0x02;
        if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream_id)) == NULL ||
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, chunks[i].offset)) == NULL ||
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, chunks[i].length)) == NULL ||
            bytes + chunks[i].length > bytes_max) {
            ret = -1;
        }
        else {
            for (size_t j = 0; j < chunks[i].length; j++) {
                *bytes++ = (uint8_t)(chunks[i].offset + j);
            }
            ret = reset_after_fin_decode(cnx, frame, bytes - frame, simulated_time);
        }
    }
    return ret;
}

static int reset_credit_reset_at(picoquic_cnx_t* cnx, uint64_t stream_id, uint64_t final_size, uint64_t reliable_size, uint64_t simulated_time);

int reset_stream_at_early_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_cnx_t* cnx = NULL;
    const size_t nb_cases = sizeof(reliable_reset_cases) / sizeof(reliable_reset_case_t);
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 0, 0);

    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }
    if (ret == 0 && (cnx = test_ctx->cnx_server) == NULL) {
        ret = -1;
    }
    if (ret == 0) {
        cnx->is_reset_stream_at_enabled = 1;
    }
    /* Each case on a bidirectional and on a unidirectional stream. */
    for (size_t i = 0; ret == 0 && i < 2 * nb_cases; i++) {
        reliable_reset_case_t const* c = &reliable_reset_cases[i / 2];
        uint64_t stream_id = 4 * (uint64_t)(i / 2) + 2 * (i % 2);
        reliable_reset_ctx_t ctx = { 0 };

        picoquic_set_callback(cnx, reliable_reset_callback, &ctx);
        if ((ret = reliable_reset_receive(cnx, stream_id, c->before, simulated_time)) == 0 &&
            (ret = reset_credit_reset_at(cnx, stream_id, RELIABLE_RESET_FINAL_SIZE, c->reliable_size, simulated_time)) == 0) {
            if (ctx.nb_reset != 0) {
                DBG_PRINTF("%s, stream %" PRIu64 ": reset before the reliable data", c->name, stream_id);
                ret = -1;
            }
            else {
                ret = reliable_reset_receive(cnx, stream_id, c->after, simulated_time);
            }
        }
        if (ret == 0 && (ctx.nb_reset != 1 || ctx.is_out_of_order || ctx.nb_bytes_at_reset < c->reliable_size)) {
            DBG_PRINTF("%s, stream %" PRIu64 ": %d resets, %" PRIu64 " bytes before the reset, expected %" PRIu64 "%s", c->name, stream_id,
                ctx.nb_reset, ctx.nb_bytes_at_reset, c->reliable_size, (ctx.is_out_of_order) ? ", bytes missing" : "");
            ret = -1;
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

/* RESET_STREAM_AT whose reliable size is the final size, with the FIN already received: once all
 * the data is delivered, the stream ends with the FIN, and the reset is not signalled (RFC 9000 3.2). */
typedef struct st_reliable_fin_ctx_t {
    uint64_t nb_bytes;
    int nb_fin;
    int nb_reset;
    int is_out_of_order;
} reliable_fin_ctx_t;

static int reliable_fin_callback(picoquic_cnx_t* UNUSED(cnx),
    uint64_t UNUSED(stream_id), uint8_t* bytes, size_t length,
    picoquic_call_back_event_t fin_or_event, void* callback_ctx, void* UNUSED(v_stream_ctx))
{
    reliable_fin_ctx_t* ctx = (reliable_fin_ctx_t*)callback_ctx;

    if (fin_or_event == picoquic_callback_stream_data || fin_or_event == picoquic_callback_stream_fin) {
        for (size_t i = 0; i < length; i++) {
            ctx->is_out_of_order |= (bytes[i] != (uint8_t)ctx->nb_bytes);
            ctx->nb_bytes++;
        }
        ctx->nb_fin += (fin_or_event == picoquic_callback_stream_fin);
    }
    else if (fin_or_event == picoquic_callback_stream_reset) {
        ctx->nb_reset++;
    }
    return 0;
}

/* Receive a STREAM frame in which each byte holds its offset, with the FIN bit if requested. */
static int reliable_fin_receive(picoquic_cnx_t* cnx, uint64_t stream_id, uint64_t offset, size_t length, int fin, uint64_t simulated_time)
{
    int ret = 0;
    uint8_t frame[64];
    uint8_t* bytes = frame;
    uint8_t* bytes_max = frame + sizeof(frame);

    *bytes++ = picoquic_frame_type_stream_range_min | 0x04 | 0x02 | ((fin) ? 0x01 : 0);
    if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream_id)) == NULL ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, offset)) == NULL ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, length)) == NULL ||
        bytes + length > bytes_max) {
        ret = -1;
    }
    else {
        for (size_t j = 0; j < length; j++) {
            *bytes++ = (uint8_t)(offset + j);
        }
        ret = reset_after_fin_decode(cnx, frame, bytes - frame, simulated_time);
    }
    return ret;
}

int reset_stream_at_fin_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_cnx_t* cnx = NULL;
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 0, 0);

    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }
    if (ret == 0 && (cnx = test_ctx->cnx_server) == NULL) {
        ret = -1;
    }
    if (ret == 0) {
        cnx->is_reset_stream_at_enabled = 1;
    }
    /* With and without the FIN, on a bidirectional and on a unidirectional stream: bytes 4 to 8 arrive
     * first, then RESET_STREAM_AT with final and reliable size 8, then bytes 0 to 4. */
    for (int i = 0; ret == 0 && i < 4; i++) {
        int has_fin = i / 2;
        uint64_t stream_id = 4 * (uint64_t)(i / 2) + 2 * (uint64_t)(i % 2);
        reliable_fin_ctx_t ctx = { 0 };

        picoquic_set_callback(cnx, reliable_fin_callback, &ctx);
        if ((ret = reliable_fin_receive(cnx, stream_id, 4, 4, has_fin, simulated_time)) == 0 &&
            (ret = reset_credit_reset_at(cnx, stream_id, 8, 8, simulated_time)) == 0) {
            ret = reliable_fin_receive(cnx, stream_id, 0, 4, 0, simulated_time);
        }
        if (ret == 0 && (ctx.nb_bytes != 8 || ctx.is_out_of_order || ctx.nb_fin != has_fin || ctx.nb_reset != 1 - has_fin)) {
            DBG_PRINTF("Stream %" PRIu64 ", FIN %d: %" PRIu64 " bytes%s, %d FIN, %d resets", stream_id, has_fin,
                ctx.nb_bytes, (ctx.is_out_of_order) ? " out of order" : "", ctx.nb_fin, ctx.nb_reset);
            ret = -1;
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

/* RESET_STREAM_AT below the final size, FIN received before the reliable data: once the reset is
 * signalled, the application gets no more data and no FIN, even if the rest of the stream is queued. */
typedef struct st_reset_fin_order_ctx_t {
    uint64_t nb_bytes;
    int nb_fin;
    int nb_reset;
    int nb_after_reset;
} reset_fin_order_ctx_t;

static int reset_fin_order_callback(picoquic_cnx_t* UNUSED(cnx),
    uint64_t UNUSED(stream_id), uint8_t* UNUSED(bytes), size_t length,
    picoquic_call_back_event_t fin_or_event, void* callback_ctx, void* UNUSED(v_stream_ctx))
{
    reset_fin_order_ctx_t* ctx = (reset_fin_order_ctx_t*)callback_ctx;

    if (fin_or_event == picoquic_callback_stream_data || fin_or_event == picoquic_callback_stream_fin) {
        ctx->nb_after_reset += (ctx->nb_reset > 0);
        ctx->nb_bytes += length;
        ctx->nb_fin += (fin_or_event == picoquic_callback_stream_fin);
    }
    else if (fin_or_event == picoquic_callback_stream_reset) {
        ctx->nb_reset++;
    }
    return 0;
}

int reset_stream_at_fin_order_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_cnx_t* cnx = NULL;
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 0, 0);

    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }
    if (ret == 0 && (cnx = test_ctx->cnx_server) == NULL) {
        ret = -1;
    }
    if (ret == 0) {
        cnx->is_reset_stream_at_enabled = 1;
    }
    /* On a bidirectional and on a unidirectional stream: bytes 4 to 8 with FIN, then RESET_STREAM_AT
     * with final size 8 and reliable size 4, then bytes 0 to 4. */
    for (int i = 0; ret == 0 && i < 2; i++) {
        uint64_t stream_id = 2 * (uint64_t)i;
        reset_fin_order_ctx_t ctx = { 0 };

        picoquic_set_callback(cnx, reset_fin_order_callback, &ctx);
        if ((ret = reliable_fin_receive(cnx, stream_id, 4, 4, 1, simulated_time)) == 0 &&
            (ret = reset_credit_reset_at(cnx, stream_id, 8, 4, simulated_time)) == 0) {
            ret = reliable_fin_receive(cnx, stream_id, 0, 4, 0, simulated_time);
        }
        if (ret == 0 && (ctx.nb_bytes != 4 || ctx.nb_fin != 0 || ctx.nb_reset != 1 || ctx.nb_after_reset != 0)) {
            DBG_PRINTF("Stream %" PRIu64 ": %" PRIu64 " bytes, %d FIN, %d resets, %d deliveries after the reset", stream_id,
                ctx.nb_bytes, ctx.nb_fin, ctx.nb_reset, ctx.nb_after_reset);
            ret = -1;
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

#ifdef PICOQUIC_WITH_DIRECT_RECEIVE
/* Direct receive after RESET_STREAM: the FIN arrives before the rest of the data, and the application
 * returns PICOQUIC_STREAM_RECEIVE_COMPLETE on the last frame, which has no FIN. The connection stays up. */
typedef struct st_reset_fin_direct_ctx_t {
    uint8_t received[8];
    int fin_received;
} reset_fin_direct_ctx_t;

static int reset_fin_direct_fn(picoquic_cnx_t* UNUSED(cnx), uint64_t UNUSED(stream_id), int fin,
    const uint8_t* UNUSED(bytes), uint64_t offset, size_t length, void* direct_receive_ctx)
{
    reset_fin_direct_ctx_t* ctx = (reset_fin_direct_ctx_t*)direct_receive_ctx;
    int is_complete = 1;

    ctx->fin_received |= fin;
    for (size_t i = 0; i < length && offset + i < sizeof(ctx->received); i++) {
        ctx->received[offset + i] = 1;
    }
    for (size_t i = 0; i < sizeof(ctx->received); i++) {
        is_complete &= ctx->received[i];
    }
    return (is_complete && ctx->fin_received) ? PICOQUIC_STREAM_RECEIVE_COMPLETE : 0;
}

int reset_fin_direct_receive_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_cnx_t* cnx = NULL;
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 0, 0);

    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }
    if (ret == 0 && (cnx = test_ctx->cnx_server) == NULL) {
        ret = -1;
    }
    /* With and without a reset first, on a bidirectional and on a unidirectional stream: bytes 4 to 8
     * with FIN, then bytes 0 to 4. */
    for (int i = 0; ret == 0 && i < 4; i++) {
        int has_reset = i / 2;
        uint64_t stream_id = 4 * (uint64_t)(i / 2) + 2 * (uint64_t)(i % 2);
        reset_fin_direct_ctx_t ctx = { 0 };

        if (picoquic_find_or_create_stream(cnx, stream_id, 1) == NULL ||
            picoquic_mark_direct_receive_stream(cnx, stream_id, reset_fin_direct_fn, &ctx) != 0) {
            DBG_PRINTF("Cannot mark stream %" PRIu64 " as direct receive", stream_id);
            ret = -1;
        }
        else if ((!has_reset || (ret = reset_after_fin_reset(cnx, stream_id, 8, simulated_time)) == 0) &&
            (ret = reliable_fin_receive(cnx, stream_id, 4, 4, 1, simulated_time)) == 0) {
            ret = reliable_fin_receive(cnx, stream_id, 0, 4, 0, simulated_time);
        }
        if (ret != 0) {
            DBG_PRINTF("Stream %" PRIu64 ", reset %d: connection closed, error 0x%" PRIx64, stream_id, has_reset, cnx->local_error);
        }
        /* RESET_STREAM deletes a unidirectional stream at once, so its callback gets nothing */
        else if ((!has_reset || IS_BIDIR_STREAM_ID(stream_id)) &&
            (!ctx.fin_received || memchr(ctx.received, 0, sizeof(ctx.received)) != NULL)) {
            DBG_PRINTF("Stream %" PRIu64 ", reset %d: data or FIN missing in the callback", stream_id, has_reset);
            ret = -1;
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}
#endif

/* Stream credit for streams that the peer resets: the stream counts towards MAX_STREAMS once the data
 * that the reset guarantees has been received, even if other data was lost. */
static int reset_credit_reset_at(picoquic_cnx_t* cnx, uint64_t stream_id, uint64_t final_size, uint64_t reliable_size, uint64_t simulated_time)
{
    int ret = 0;
    uint8_t frame[32];
    uint8_t* bytes = frame;
    uint8_t* bytes_max = frame + sizeof(frame);

    if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, picoquic_frame_type_reset_stream_at)) == NULL ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream_id)) == NULL ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, 0x17)) == NULL ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, final_size)) == NULL ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, reliable_size)) == NULL) {
        ret = -1;
    }
    else {
        ret = reset_after_fin_decode(cnx, frame, bytes - frame, simulated_time);
    }
    return ret;
}

static int reset_credit_check(picoquic_cnx_t* cnx, uint64_t nb_unidir, uint64_t nb_bidir, char const* step)
{
    int ret = 0;

    if (cnx->max_streams_unidir_local_computed != nb_unidir || cnx->max_streams_bidir_local_computed != nb_bidir) {
        DBG_PRINTF("%s: %" PRIu64 " unidir, %" PRIu64 " bidir streams counted, expected %" PRIu64 ", %" PRIu64, step,
            cnx->max_streams_unidir_local_computed, cnx->max_streams_bidir_local_computed, nb_unidir, nb_bidir);
        ret = -1;
    }
    return ret;
}

int reset_stream_credit_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_cnx_t* cnx = NULL;
    picoquic_stream_head_t* stream = NULL;
    uint64_t uni = 0;
    uint64_t bidi = 0;
    reset_after_fin_ctx_t cb_ctx;
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 0, 0);

    memset(&cb_ctx, 0, sizeof(cb_ctx));
    if (ret == 0) {
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }
    if (ret == 0 && (cnx = test_ctx->cnx_server) == NULL) {
        ret = -1;
    }
    if (ret == 0) {
        picoquic_set_callback(cnx, reset_after_fin_callback, &cb_ctx);
        cnx->is_reset_stream_at_enabled = 1;
        uni = cnx->max_streams_unidir_local_computed;
        bidi = cnx->max_streams_bidir_local_computed;
    }
    /* Stream 2: the end of the data is missing. */
    if (ret == 0 && (ret = reset_after_fin_stream(cnx, 2, 0, 10, 0, simulated_time)) == 0 &&
        (ret = reset_after_fin_reset(cnx, 2, 20, simulated_time)) == 0) {
        ret = reset_credit_check(cnx, ++uni, bidi, "End missing");
    }
    /* Stream 6: there is a gap before the data. */
    if (ret == 0 && (ret = reset_after_fin_stream(cnx, 6, 10, 10, 0, simulated_time)) == 0 &&
        (ret = reset_after_fin_reset(cnx, 6, 20, simulated_time)) == 0) {
        ret = reset_credit_check(cnx, ++uni, bidi, "Start missing");
    }
    /* Stream 10: no data was received. A repeated reset is not counted again. */
    if (ret == 0 && (ret = reset_after_fin_reset(cnx, 10, 20, simulated_time)) == 0 &&
        (ret = reset_after_fin_reset(cnx, 10, 20, simulated_time)) == 0) {
        ret = reset_credit_check(cnx, ++uni, bidi, "No data");
    }
    /* Stream 14: FIN received after a gap: not counted until the reset. */
    if (ret == 0 && (ret = reset_after_fin_stream(cnx, 14, 10, 5, 0, simulated_time)) == 0 &&
        (ret = reset_after_fin_stream(cnx, 14, 15, 5, 1, simulated_time)) == 0 &&
        (ret = reset_credit_check(cnx, uni, bidi, "FIN after a gap")) == 0 &&
        (ret = reset_after_fin_reset(cnx, 14, 20, simulated_time)) == 0) {
        ret = reset_credit_check(cnx, ++uni, bidi, "FIN after a gap, then reset");
    }
    /* Stream 18: all the data and the FIN were received: the reset is not counted again. */
    if (ret == 0 && (ret = reset_after_fin_stream(cnx, 18, 0, 10, 1, simulated_time)) == 0 &&
        (ret = reset_credit_check(cnx, ++uni, bidi, "All received")) == 0 &&
        (ret = reset_after_fin_reset(cnx, 18, 10, simulated_time)) == 0) {
        ret = reset_credit_check(cnx, uni, bidi, "All received, then reset");
    }
    /* Stream 22: RESET_STREAM_AT: not counted before the reliable size is received. */
    if (ret == 0 && (ret = reset_credit_reset_at(cnx, 22, 20, 10, simulated_time)) == 0 &&
        (ret = reset_credit_check(cnx, uni, bidi, "Reliable data missing")) == 0 &&
        (ret = reset_after_fin_stream(cnx, 22, 0, 10, 0, simulated_time)) == 0) {
        ret = reset_credit_check(cnx, ++uni, bidi, "Reliable data received");
    }
    /* Stream 0: a bidirectional stream is not counted before our side is finished. */
    if (ret == 0 && (ret = reset_after_fin_stream(cnx, 0, 0, 10, 0, simulated_time)) == 0 &&
        (ret = reset_after_fin_reset(cnx, 0, 20, simulated_time)) == 0 &&
        (ret = reset_credit_check(cnx, uni, bidi, "Bidir, sending side open")) == 0) {
        if ((stream = picoquic_find_stream(cnx, 0)) == NULL) {
            ret = -1;
        }
        else {
            stream->fin_requested = 1;
            stream->fin_sent = 1;
            (void)picoquic_delete_stream_if_closed(cnx, stream);
            ret = reset_credit_check(cnx, uni, ++bidi, "Bidir, sending side finished");
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

/* Connection flow control credit for streams that the peer resets: all bytes up to the final size count
 * as received once the reset is signalled, so that MAX_DATA keeps growing when data was lost. */
#define RESET_DATA_CREDIT_LIMIT 0x10000
#define RESET_DATA_CREDIT_SIZE 20000

static int reset_data_credit_check(picoquic_cnx_t* cnx, uint64_t nb_bytes, char const* step)
{
    int ret = 0;

    if (cnx->data_received != nb_bytes) {
        DBG_PRINTF("%s: %" PRIu64 " bytes counted, expected %" PRIu64, step, cnx->data_received, nb_bytes);
        ret = -1;
    }
    return ret;
}

/* Each stream uses more than a quarter of the limit, so the next packet must carry a MAX_DATA frame. */
static int reset_data_credit_check_max(picoquic_cnx_t* cnx, uint64_t nb_bytes, char const* step, uint64_t* simulated_time)
{
    int ret = reset_data_credit_check(cnx, nb_bytes, step);

    if (ret == 0 && (ret = stream_data_nodes_prepare(cnx, 1, simulated_time)) == 0 &&
        cnx->maxdata_local != nb_bytes + RESET_DATA_CREDIT_LIMIT) {
        DBG_PRINTF("%s: MAX_DATA %" PRIu64 ", expected %" PRIu64, step, cnx->maxdata_local, nb_bytes + RESET_DATA_CREDIT_LIMIT);
        ret = -1;
    }
    return ret;
}

int reset_data_credit_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t nb_bytes = 0;
    reset_after_fin_ctx_t cb_ctx;
    int ret = tls_api_init_ctx(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 0, 0);

    memset(&cb_ctx, 0, sizeof(cb_ctx));
    if (ret == 0) {
        picoquic_set_max_data_control(test_ctx->qserver, RESET_DATA_CREDIT_LIMIT);
        ret = tls_api_connection_loop(test_ctx, &loss_mask, 0, &simulated_time);
    }
    if (ret == 0 && (cnx = test_ctx->cnx_server) == NULL) {
        ret = -1;
    }
    /* MAX_DATA is only sent in the ready state. */
    for (int i = 0; ret == 0 && cnx->cnx_state != picoquic_state_ready; i++) {
        int was_active = 0;
        if (i >= 100) {
            DBG_PRINTF("Server not ready, state %d", cnx->cnx_state);
            ret = -1;
        }
        else {
            ret = tls_api_one_sim_round(test_ctx, &simulated_time, 0, &was_active);
        }
    }
    if (ret == 0) {
        picoquic_set_callback(cnx, reset_after_fin_callback, &cb_ctx);
        cnx->is_reset_stream_at_enabled = 1;
        ret = reset_data_credit_check(cnx, 0, "Start");
    }
    /* Stream 2: the end of the data is missing. */
    if (ret == 0 && (ret = reset_after_fin_stream(cnx, 2, 0, 10, 0, simulated_time)) == 0 &&
        (ret = reset_after_fin_reset(cnx, 2, RESET_DATA_CREDIT_SIZE, simulated_time)) == 0) {
        nb_bytes += RESET_DATA_CREDIT_SIZE;
        ret = reset_data_credit_check_max(cnx, nb_bytes, "End missing", &simulated_time);
    }
    /* Stream 6: there is a gap before the data. */
    if (ret == 0 && (ret = reset_after_fin_stream(cnx, 6, 10, 10, 0, simulated_time)) == 0 &&
        (ret = reset_after_fin_reset(cnx, 6, RESET_DATA_CREDIT_SIZE, simulated_time)) == 0) {
        nb_bytes += RESET_DATA_CREDIT_SIZE;
        ret = reset_data_credit_check_max(cnx, nb_bytes, "Start missing", &simulated_time);
    }
    /* Stream 10: no data was received. A repeated reset is not counted again. */
    if (ret == 0 && (ret = reset_after_fin_reset(cnx, 10, RESET_DATA_CREDIT_SIZE, simulated_time)) == 0 &&
        (ret = reset_after_fin_reset(cnx, 10, RESET_DATA_CREDIT_SIZE, simulated_time)) == 0) {
        nb_bytes += RESET_DATA_CREDIT_SIZE;
        ret = reset_data_credit_check_max(cnx, nb_bytes, "No data", &simulated_time);
    }
    /* Stream 14: RESET_STREAM_AT: the missing bytes are counted once the reliable size is received. */
    if (ret == 0 && (ret = reset_credit_reset_at(cnx, 14, RESET_DATA_CREDIT_SIZE, 10, simulated_time)) == 0 &&
        (ret = reset_data_credit_check(cnx, nb_bytes, "Reliable data missing")) == 0 &&
        (ret = reset_after_fin_stream(cnx, 14, 0, 10, 0, simulated_time)) == 0) {
        nb_bytes += RESET_DATA_CREDIT_SIZE;
        ret = reset_data_credit_check_max(cnx, nb_bytes, "Reliable data received", &simulated_time);
    }
    /* Stream 0: our side is open, so the stream remains. Data that fills the gap after the reset is not counted again. */
    if (ret == 0 && (ret = reset_after_fin_stream(cnx, 0, 10, 10, 0, simulated_time)) == 0 &&
        (ret = reset_after_fin_reset(cnx, 0, RESET_DATA_CREDIT_SIZE, simulated_time)) == 0) {
        nb_bytes += RESET_DATA_CREDIT_SIZE;
        if ((ret = reset_data_credit_check_max(cnx, nb_bytes, "Bidir", &simulated_time)) == 0 &&
            (ret = reset_after_fin_stream(cnx, 0, 0, 10, 0, simulated_time)) == 0) {
            ret = reset_data_credit_check(cnx, nb_bytes, "Bidir, late data");
        }
    }
    /* Stream 4: discarded by the application before the reset. */
    if (ret == 0 && (ret = reset_after_fin_stream(cnx, 4, 0, 10, 0, simulated_time)) == 0 &&
        (ret = picoquic_discard_stream(cnx, 4, 0)) == 0 &&
        (ret = reset_after_fin_reset(cnx, 4, RESET_DATA_CREDIT_SIZE, simulated_time)) == 0) {
        nb_bytes += RESET_DATA_CREDIT_SIZE;
        ret = reset_data_credit_check_max(cnx, nb_bytes, "Discarded", &simulated_time);
    }
    /* Stream 8: all the data and the FIN were received: the reset adds nothing. */
    if (ret == 0 && (ret = reset_after_fin_stream(cnx, 8, 0, 10, 1, simulated_time)) == 0 &&
        (ret = reset_after_fin_reset(cnx, 8, 10, simulated_time)) == 0) {
        nb_bytes += 10;
        ret = reset_data_credit_check(cnx, nb_bytes, "All received, then reset");
    }
    /* Nothing is outstanding: the bytes used by the peer are the bytes counted. */
    if (ret == 0 && cnx->offset_received != nb_bytes) {
        DBG_PRINTF("%" PRIu64 " bytes used, expected %" PRIu64, cnx->offset_received, nb_bytes);
        ret = -1;
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

/* Autotuned max data gap (issue 2466): stream resets must not grow the window, and out of order
 * nodes accepted under a large earned window must fit once the window decays. */
#define MAX_DATA_GAP_CHUNK 1000
#define MAX_DATA_GAP_STREAM_SIZE 60000

/* The loss mask must belong to the caller: the simulated links keep a pointer to it.
 * If initial_max_data is not NULL, it sets the server's initial MAX_DATA and local bidir stream window. */
static int max_data_gap_ready(picoquic_test_tls_api_ctx_t** p_test_ctx, uint64_t* loss_mask,
    uint64_t* simulated_time, picoquic_cnx_t** p_cnx, const uint64_t* initial_max_data)
{
    picoquic_cnx_t* cnx = NULL;
    int ret = tls_api_init_ctx(p_test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1,
        PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, simulated_time, NULL, NULL, 0, 0, 0);

    if (ret == 0 && initial_max_data != NULL) {
        ret = picoquic_set_default_tp_value((*p_test_ctx)->qserver, picoquic_tp_initial_max_data, *initial_max_data);
        if (ret == 0) {
            ret = picoquic_set_default_tp_value((*p_test_ctx)->qserver, picoquic_tp_initial_max_stream_data_bidi_local, *initial_max_data);
        }
    }
    if (ret == 0) {
        ret = tls_api_connection_loop(*p_test_ctx, loss_mask, 0, simulated_time);
    }
    if (ret == 0 && (cnx = (*p_test_ctx)->cnx_server) == NULL) {
        ret = -1;
    }
    /* MAX_DATA is only sent in the ready state. */
    for (int i = 0; ret == 0 && cnx->cnx_state != picoquic_state_ready; i++) {
        int was_active = 0;
        if (i >= 100) {
            DBG_PRINTF("Server not ready, state %d", cnx->cnx_state);
            ret = -1;
        }
        else {
            ret = tls_api_one_sim_round(*p_test_ctx, simulated_time, 0, &was_active);
        }
    }
    if (ret == 0) {
        picoquic_set_callback(cnx, stream_data_nodes_noop_callback, NULL);
        *p_cnx = cnx;
    }
    return ret;
}

/* Deliver half the gap in order, on fresh streams, until the gap reaches the target */
static int max_data_gap_grow(picoquic_cnx_t* cnx, uint64_t* simulated_time, uint64_t* next_stream_id, uint64_t target_gap)
{
    int ret = 0;

    for (int round = 0; ret == 0 && round < 16 && cnx->max_data_gap < target_gap; round++) {
        uint64_t nb_bytes = 0;
        uint64_t nb_target = cnx->max_data_gap / 2;

        ret = stream_data_nodes_prepare(cnx, 1, simulated_time);
        while (ret == 0 && nb_bytes < nb_target) {
            for (uint64_t offset = 0; ret == 0 && offset < MAX_DATA_GAP_STREAM_SIZE; offset += MAX_DATA_GAP_CHUNK) {
                ret = stream_data_nodes_decode_chunk(cnx, *next_stream_id, offset, MAX_DATA_GAP_CHUNK, *simulated_time);
            }
            nb_bytes += MAX_DATA_GAP_STREAM_SIZE;
            *next_stream_id += 4;
        }
        if (ret == 0) {
            ret = stream_data_nodes_prepare(cnx, 1, simulated_time);
        }
    }
    if (ret == 0 && cnx->max_data_gap < target_gap) {
        DBG_PRINTF("Gap %" PRIu64 " did not reach %" PRIu64, cnx->max_data_gap, target_gap);
        ret = -1;
    }
    return ret;
}

/* Send keep alive packets until the gap decays to its initial value, or the connection closes */
static int max_data_gap_wait_decay(picoquic_cnx_t* cnx, uint64_t* simulated_time, uint64_t initial_gap, int* is_closed)
{
    int ret = 0;

    for (int i = 0; ret == 0 && !*is_closed && i < 100 && cnx->max_data_gap > initial_gap; i++) {
        int prepare_ret;

        *simulated_time += 100000;
        prepare_ret = stream_data_nodes_prepare(cnx, 1, simulated_time);
        if (cnx->cnx_state > picoquic_state_ready) {
            *is_closed = 1;
        }
        else {
            ret = prepare_ret;
        }
    }
    return ret;
}

/* Issue 2466: resets at a large final size, without data, must not grow the gap,
 * so the node guard stops tiny out of order frames at the initial window. */
int max_data_gap_reset_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t initial_gap = 0;
    uint64_t nb_trigger = 0;
    int is_closed = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_cnx_t* cnx = NULL;
    int ret = max_data_gap_ready(&test_ctx, &loss_mask, &simulated_time, &cnx, NULL);

    if (ret == 0) {
        initial_gap = cnx->max_data_gap;
        for (uint64_t i = 0; ret == 0 && i < 64; i++) {
            ret = reset_after_fin_reset(cnx, 4 * i + 2, 65535, simulated_time);
            if (ret == 0 && (i % 8) == 7) {
                ret = stream_data_nodes_prepare(cnx, 1, &simulated_time);
            }
        }
    }
    if (ret == 0 && (cnx->data_reset != 64 * 65535 || cnx->max_data_gap != initial_gap)) {
        DBG_PRINTF("Reset credit %" PRIu64 ", gap %" PRIu64 ", initial %" PRIu64,
            cnx->data_reset, cnx->max_data_gap, initial_gap);
        ret = -1;
    }
    if (ret == 0) {
        uint64_t window = cnx->maxdata_local - cnx->data_received;

        window = (window < cnx->max_data_gap) ? window : cnx->max_data_gap;
        nb_trigger = (window * 6) / 1536 + 1;
    }
    for (uint64_t stream_id = 0; ret == 0 && !is_closed && stream_id < 4 * 100; stream_id += 4) {
        for (uint64_t offset = 1; ret == 0 && !is_closed && offset < 400; offset += 2) {
            (void)stream_data_nodes_decode_byte(cnx, stream_id, offset, simulated_time);
            if (cnx->cnx_state > picoquic_state_ready) {
                is_closed = 1;
            }
        }
    }
    if (ret == 0 && (!is_closed || cnx->nb_stream_data_nodes != nb_trigger ||
        cnx->local_error != PICOQUIC_TRANSPORT_INTERNAL_ERROR)) {
        DBG_PRINTF("Closed %d with %" PRIu64 " nodes, expected %" PRIu64 ", error 0x%" PRIx64,
            is_closed, cnx->nb_stream_data_nodes, nb_trigger, cnx->local_error);
        ret = -1;
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

/* Earn a large gap, then hold tiny out of order frames that only fit the large gap:
 * the connection must close once the gap decays. */
int max_data_gap_decay_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t initial_gap = 0;
    uint64_t next_stream_id = 0;
    uint64_t nb_nodes = 0;
    int is_closed = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_cnx_t* cnx = NULL;
    int ret = max_data_gap_ready(&test_ctx, &loss_mask, &simulated_time, &cnx, NULL);

    if (ret == 0) {
        initial_gap = cnx->max_data_gap;
        ret = max_data_gap_grow(cnx, &simulated_time, &next_stream_id, 8 * initial_gap);
    }
    if (ret == 0) {
        /* Twice the nodes allowed by the initial gap */
        nb_nodes = 2 * ((initial_gap * 6) / 1536);
        while (ret == 0 && cnx->nb_stream_data_nodes < nb_nodes) {
            for (uint64_t offset = 1; ret == 0 && offset < 400 && cnx->nb_stream_data_nodes < nb_nodes; offset += 2) {
                ret = stream_data_nodes_decode_byte(cnx, next_stream_id, offset, simulated_time);
            }
            next_stream_id += 4;
        }
        if (ret == 0 && cnx->cnx_state > picoquic_state_ready) {
            DBG_PRINTF("Closed with %" PRIu64 " nodes under gap %" PRIu64, cnx->nb_stream_data_nodes, cnx->max_data_gap);
            ret = -1;
        }
    }
    if (ret == 0) {
        ret = max_data_gap_wait_decay(cnx, &simulated_time, initial_gap, &is_closed);
    }
    if (ret == 0 && (!is_closed || cnx->local_error != PICOQUIC_TRANSPORT_INTERNAL_ERROR)) {
        DBG_PRINTF("Closed %d, gap %" PRIu64 ", error 0x%" PRIx64, is_closed, cnx->max_data_gap, cnx->local_error);
        ret = -1;
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

/* A good peer stalled on loss repair holds full size out of order frames:
 * the connection must survive the decay of the gap. */
int max_data_gap_stalled_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t initial_gap = 0;
    uint64_t next_stream_id = 0;
    uint64_t nb_nodes = 0;
    int is_closed = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_cnx_t* cnx = NULL;
    int ret = max_data_gap_ready(&test_ctx, &loss_mask, &simulated_time, &cnx, NULL);

    if (ret == 0) {
        initial_gap = cnx->max_data_gap;
        ret = max_data_gap_grow(cnx, &simulated_time, &next_stream_id, 8 * initial_gap);
    }
    if (ret == 0) {
        /* More full size nodes than the initial gap allows, each stream missing its first chunk */
        nb_nodes = (initial_gap * 6) / 1536 + 128;
        while (ret == 0 && cnx->nb_stream_data_nodes < nb_nodes) {
            for (uint64_t offset = MAX_DATA_GAP_CHUNK; ret == 0 && offset < MAX_DATA_GAP_STREAM_SIZE; offset += MAX_DATA_GAP_CHUNK) {
                ret = stream_data_nodes_decode_chunk(cnx, next_stream_id, offset, MAX_DATA_GAP_CHUNK, simulated_time);
            }
            next_stream_id += 4;
        }
    }
    if (ret == 0) {
        ret = max_data_gap_wait_decay(cnx, &simulated_time, initial_gap, &is_closed);
    }
    if (ret == 0 && (is_closed || cnx->max_data_gap != initial_gap)) {
        DBG_PRINTF("Closed %d with %" PRIu64 " nodes, gap %" PRIu64 ", error 0x%" PRIx64,
            is_closed, cnx->nb_stream_data_nodes, cnx->max_data_gap, cnx->local_error);
        ret = -1;
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

/* Deliver data in order on a stream, until the connection credit is used or nb_bytes delivered */
static int max_data_gap_deliver(picoquic_cnx_t* cnx, uint64_t stream_id, uint64_t* offset, uint64_t nb_bytes,
    uint64_t simulated_time)
{
    int ret = 0;
    uint64_t target = cnx->data_received + nb_bytes;

    while (ret == 0 && cnx->data_received < target && cnx->data_received < cnx->maxdata_local) {
        uint64_t length = cnx->maxdata_local - cnx->data_received;

        length = (length < target - cnx->data_received) ? length : target - cnx->data_received;
        length = (length < MAX_DATA_GAP_CHUNK) ? length : MAX_DATA_GAP_CHUNK;
        ret = stream_data_nodes_decode_chunk(cnx, stream_id, *offset, (size_t)length, simulated_time);
        *offset += length;
    }
    return ret;
}

/* A one byte initial window must not stall once its credit is used, even after a delay */
int max_data_gap_tiny_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t initial_max_data = 1;
    uint64_t offset = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_cnx_t* cnx = NULL;
    int ret = max_data_gap_ready(&test_ctx, &loss_mask, &simulated_time, &cnx, &initial_max_data);

    if (ret == 0) {
        ret = max_data_gap_deliver(cnx, 0, &offset, UINT64_MAX / 2, simulated_time);
    }
    if (ret == 0) {
        /* Wait past the first epoch, so the gap cannot grow */
        simulated_time += 5000000;
        ret = stream_data_nodes_prepare(cnx, 1, &simulated_time);
    }
    if (ret == 0 && (cnx->maxdata_local <= cnx->data_received || cnx->max_data_gap_min != PICOQUIC_MAX_PACKET_SIZE)) {
        DBG_PRINTF("Max data %" PRIu64 ", received %" PRIu64 ", floor %" PRIu64,
            cnx->maxdata_local, cnx->data_received, cnx->max_data_gap_min);
        ret = -1;
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

/* A zero initial window stays closed until the application opens it, then autotunes from the grant */
int max_data_gap_grant_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t initial_max_data = 0;
    uint64_t grant = 16384;
    uint64_t offset = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_cnx_t* cnx = NULL;
    int ret = max_data_gap_ready(&test_ctx, &loss_mask, &simulated_time, &cnx, &initial_max_data);

    if (ret == 0) {
        /* Also opens the local stream 1 */
        ret = stream_data_nodes_prepare(cnx, 1, &simulated_time);
    }
    if (ret == 0 && cnx->maxdata_local != 0) {
        DBG_PRINTF("Max data %" PRIu64 " before any grant", cnx->maxdata_local);
        ret = -1;
    }
    if (ret == 0) {
        ret = picoquic_open_flow_control(cnx, 1, grant);
    }
    if (ret == 0) {
        ret = max_data_gap_deliver(cnx, 1, &offset, grant, simulated_time);
    }
    if (ret == 0 && cnx->data_received != grant) {
        DBG_PRINTF("Received %" PRIu64 " of the %" PRIu64 " granted", cnx->data_received, grant);
        ret = -1;
    }
    if (ret == 0) {
        ret = stream_data_nodes_prepare(cnx, 1, &simulated_time);
    }
    if (ret == 0 && (cnx->maxdata_local <= grant || cnx->max_data_gap_min != grant)) {
        DBG_PRINTF("Max data %" PRIu64 ", floor %" PRIu64, cnx->maxdata_local, cnx->max_data_gap_min);
        ret = -1;
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

/* An update that comes late decays the gap for the epochs it missed, even if data was consumed */
int max_data_gap_late_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    uint64_t initial_gap = 0;
    uint64_t next_stream_id = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_cnx_t* cnx = NULL;
    int ret = max_data_gap_ready(&test_ctx, &loss_mask, &simulated_time, &cnx, NULL);

    if (ret == 0) {
        initial_gap = cnx->max_data_gap;
        ret = max_data_gap_grow(cnx, &simulated_time, &next_stream_id, 8 * initial_gap);
    }
    if (ret == 0) {
        /* Consume a quarter of the gap without sending, then update long after the epoch end */
        uint64_t target = cnx->data_received + cnx->max_data_gap / 4;

        while (ret == 0 && cnx->data_received < target && cnx->data_received < cnx->maxdata_local) {
            uint64_t offset = 0;
            ret = max_data_gap_deliver(cnx, next_stream_id, &offset, MAX_DATA_GAP_STREAM_SIZE, simulated_time);
            next_stream_id += 4;
        }
    }
    if (ret == 0) {
        simulated_time += 10000000;
        picoquic_update_max_data_gap(cnx, simulated_time);
        if (cnx->max_data_gap != initial_gap) {
            DBG_PRINTF("Gap %" PRIu64 " not decayed to %" PRIu64, cnx->max_data_gap, initial_gap);
            ret = -1;
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

/* Growth near the maximum must stop at the maximum */
int max_data_gap_cap_test(void)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_cnx_t* cnx = NULL;
    int ret = max_data_gap_ready(&test_ctx, &loss_mask, &simulated_time, &cnx, NULL);

    if (ret == 0) {
        /* Pretend the whole gap was consumed within the current epoch */
        cnx->max_data_gap = PICOQUIC_MAX_DATA_GAP_MAX - 1;
        cnx->max_data_gap_epoch_end = simulated_time + 1000000;
        cnx->max_data_gap_epoch_consumed = 0;
        cnx->data_reset = 0;
        cnx->data_received = cnx->max_data_gap;
        picoquic_update_max_data_gap(cnx, simulated_time);
        if (cnx->max_data_gap != PICOQUIC_MAX_DATA_GAP_MAX) {
            DBG_PRINTF("Gap %" PRIu64 " instead of %" PRIu64, cnx->max_data_gap, (uint64_t)PICOQUIC_MAX_DATA_GAP_MAX);
            ret = -1;
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}
