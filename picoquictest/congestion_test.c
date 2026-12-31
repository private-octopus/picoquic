/*
* Author: Christian Huitema
* Copyright (c) 2017, Private Octopus, Inc.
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

#include "tls_api.h"
#include "picoquic_internal.h"
#include "picoquictest_internal.h"
#include <stdlib.h>
#include <string.h>

#include "picoquic_qlog.h"
#include "picoquic_logger.h"

#include "picoquic_newreno.h"
#include "picoquic_cubic.h"
#include "picoquic_bbr.h"
#include "picoquic_bbr1.h"
#include "picoquic_fastcc.h"
#include "picoquic_prague.h"
#include "picoquic_c4.h"
#include "cc_common.h"

static test_api_stream_desc_t test_scenario_congestion[] = {
    { 4, 0, 257, 1000000 },
    { 8, 4, 257, 1000000 },
    { 12, 8, 257, 1000000 },
    { 16, 12, 257, 1000000 }
};

static test_api_stream_desc_t test_scenario_10mb[] = {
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

static test_api_stream_desc_t test_scenario_very_long[] = {
    { 4, 0, 257, 1000000 }
};


static char const* ticket_file_name = "resume_tests_tickets.bin";

static int congestion_control_test(picoquic_congestion_algorithm_t* ccalgo, uint64_t max_completion_time, uint64_t jitter, uint8_t jitter_id)
{
    uint64_t simulated_time = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_connection_id_t initial_cid = { {0xcc, 0xcc, 0, 0, 0, 0, 0, 0}, 8 };
    int ret;

    initial_cid.id[2] = ccalgo->congestion_algorithm_number;
    initial_cid.id[3] = jitter_id;

    ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1, PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    /* Set the congestion algorithm to specified value. Also, request a packet trace */
    if (ret == 0) {

        picoquic_set_default_congestion_algorithm(test_ctx->qserver, ccalgo);
        picoquic_set_congestion_algorithm(test_ctx->cnx_client, ccalgo);

        test_ctx->c_to_s_link->jitter = jitter;
        test_ctx->s_to_c_link->jitter = jitter;

        picoquic_set_qlog(test_ctx->qserver, ".");

        ret = tls_api_one_scenario_body(test_ctx, &simulated_time,
            test_scenario_congestion, sizeof(test_scenario_congestion), 0, 0, 0, 20000 + 2 * jitter, max_completion_time);
    }

    /* Free the resource, which will close the log file.
     */

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

int cubic_test(void)
{
    return congestion_control_test(picoquic_cubic_algorithm, 3500000, 0, 0);
}

int cubic_jitter_test(void)
{
    return congestion_control_test(picoquic_cubic_algorithm, 3550000, 5000, 5);
}

int c4_test(void)
{
    return congestion_control_test(c4_algorithm, 3600000, 0, 0);
}

int c4_jitter_test(void)
{
    return congestion_control_test(c4_algorithm, 3650000, 5000, 5);
}

int fastcc_test(void)
{
    return congestion_control_test(picoquic_fastcc_algorithm, 3700000, 0, 0);
}

int fastcc_jitter_test(void)
{
    return congestion_control_test(picoquic_fastcc_algorithm, 4050000, 5000, 5);
}

int bbr_test(void)
{
    return congestion_control_test(picoquic_bbr_algorithm, 3500000, 0, 0);
}

int bbr_jitter_test(void)
{
    return congestion_control_test(picoquic_bbr_algorithm, 3600000, 5000, 5);
}

static int congestion_long_test(picoquic_congestion_algorithm_t* ccalgo)
{
    uint64_t simulated_time = 0;
    uint64_t loss_mask = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_connection_id_t initial_cid = { {0xbb, 0xcc, 0x10, 0, 0, 0, 0, 0}, 8 };
    int ret;


    ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1, PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    /* Set the congestion algorithm to specified value. Also, request a packet trace */
    if (ret == 0) {
        picoquic_set_default_congestion_algorithm(test_ctx->qserver, ccalgo);
        picoquic_set_congestion_algorithm(test_ctx->cnx_client, ccalgo);


        test_ctx->c_to_s_link->jitter = 0;
        test_ctx->s_to_c_link->jitter = 0;
        test_ctx->c_to_s_link->picosec_per_byte = 8000000; /* Simulate 1 Mbps */

        picoquic_set_qlog(test_ctx->qserver, ".");
        test_ctx->qserver->use_long_log = 1;

        ret = tls_api_one_scenario_body_connect(test_ctx, &simulated_time, 0, 0);
        if (ret != 0)
        {
            DBG_PRINTF("Connection loop returns %d\n", ret);
        }
    }

    /* Prepare to send data */
    if (ret == 0) {
        ret = test_api_init_send_recv_scenario(test_ctx, test_scenario_congestion, sizeof(test_scenario_congestion));

        if (ret != 0)
        {
            DBG_PRINTF("Init send receive scenario returns %d\n", ret);
        }
    }

    /* Run a data sending loop for 1024 rounds, causing BBR to detect a low RTT */
    if (ret == 0) {
        ret = tls_api_data_sending_loop(test_ctx, &loss_mask, &simulated_time, 1024);

        if (ret != 0)
        {
            DBG_PRINTF("Data sending loop returns %d\n", ret);
        }
    }

    /* Increase the RTT from the previous value, which will cause the bandwidth to drop unless RTT is reset  */
    if (ret == 0) {
        test_ctx->c_to_s_link->microsec_latency = 5 * test_ctx->c_to_s_link->microsec_latency;
        test_ctx->s_to_c_link->microsec_latency = 5 * test_ctx->s_to_c_link->microsec_latency;
    }


    /* Perform a data sending loop */
    if (ret == 0) {
        ret = tls_api_data_sending_loop(test_ctx, &loss_mask, &simulated_time, 0);

        if (ret != 0)
        {
            DBG_PRINTF("Data sending loop returns %d\n", ret);
        }
    }

    if (ret == 0) {
        ret = tls_api_one_scenario_body_verify(test_ctx, &simulated_time, 15000000);
    }

    /* Free the resource, which will close the log file. */

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

int bbr_long_test(void)
{
    return congestion_long_test(picoquic_bbr_algorithm);
}

int c4_long_test(void)
{
    return congestion_long_test(c4_algorithm);
}

int bbr1_test(void)
{
    return congestion_control_test(picoquic_bbr1_algorithm, 3600000, 0, 0);
}

int bbr1_long_test(void)
{
    return congestion_long_test(picoquic_bbr1_algorithm);
}

/* Performance test.
 * Check a variety of challenging scenarios
 */

int performance_test_one(uint64_t max_completion_time, uint64_t mbps, uint64_t rkbps, uint64_t latency,
    uint64_t jitter, uint64_t buffer_size, picoquic_tp_t* server_parameters)
{
    uint64_t simulated_time = 0x0005a138fbde8743; /* Init to non zero time to test handling of time in cc algorithm */
    uint64_t picoseq_per_byte_100 = (1000000ull * 8) / mbps;
    uint64_t picoseq_per_byte_return = (rkbps == 0) ? picoseq_per_byte_100 : (1000000000ull * 8) / rkbps;
    picoquic_connection_id_t initial_cid = { {0xbb, 0xcc, 0, 0, 0, 0, 0, 0}, 8 };
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_congestion_algorithm_t* ccalgo = picoquic_bbr_algorithm;
    uint64_t buffer_id = (buffer_size * 16) / (latency + jitter);
    int ret = 0;


    initial_cid.id[3] = (rkbps > 0xff) ? 0xff : (uint8_t)rkbps;
    initial_cid.id[4] = (mbps > 0xff) ? 0xff : (uint8_t)mbps;
    initial_cid.id[5] = (latency > 2550000) ? 0xff : (uint8_t)(latency / 10000);
    initial_cid.id[6] = (jitter > 255000) ? 0xff : (uint8_t)(jitter / 1000);
    initial_cid.id[7] = (buffer_id > 255) ? 0xff : (uint8_t)buffer_id;

    ret = tls_api_one_scenario_init_ex(&test_ctx, &simulated_time, PICOQUIC_INTERNAL_TEST_VERSION_1, NULL, server_parameters, &initial_cid);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    if (ret == 0) {
        picoquic_set_default_congestion_algorithm(test_ctx->qserver, ccalgo);
        picoquic_set_congestion_algorithm(test_ctx->cnx_client, ccalgo);
        test_ctx->qserver->use_long_log = 1;

        picoquic_set_qlog(test_ctx->qserver, ".");
        picoquic_set_qlog(test_ctx->qclient, ".");

        test_ctx->c_to_s_link->jitter = jitter;
        test_ctx->c_to_s_link->microsec_latency = latency;
        test_ctx->c_to_s_link->picosec_per_byte = picoseq_per_byte_return;
        test_ctx->s_to_c_link->microsec_latency = latency;
        test_ctx->s_to_c_link->picosec_per_byte = picoseq_per_byte_100;
        test_ctx->s_to_c_link->jitter = jitter;

        if (ret == 0) {
            ret = tls_api_one_scenario_body(test_ctx, &simulated_time, test_scenario_10mb, sizeof(test_scenario_10mb), 0, 0, 0, buffer_size, max_completion_time);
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

int performance_test(uint64_t max_completion_time, uint64_t mbps, uint64_t latency, uint64_t jitter, uint64_t buffer_size)
{
    return performance_test_one(max_completion_time, mbps, 0, latency, jitter, buffer_size, NULL);
}

/* BBR Performance test.
 * Verify that 10 MB can be downloaded in less than 1 second on a 100 mbps link.
 */

int bbr_performance_test(void)
{
    uint64_t max_completion_time = 1050000;
    uint64_t latency = 10000;
    uint64_t jitter = 3000;
    uint64_t buffer = 2 * (latency + jitter);
    uint64_t mbps = 100;

    int ret = performance_test(max_completion_time, mbps, latency, jitter, buffer);

    return ret;
}

/* BBR Performance test on a slow long link
 * Verify that 10 MB can be downloaded in less than 100 seconds on a 1 mbps link.
 */

int bbr_slow_long_test(void)
{
    uint64_t max_completion_time = 81000000;
    uint64_t latency = 300000;
    uint64_t jitter = 3000;
    uint64_t buffer = 2 * (latency + jitter);
    uint64_t mbps = 1;

    int ret = performance_test(max_completion_time, mbps, latency, jitter, buffer);

    return ret;
}

/* BBR Performance test on a pathological long link, with 2 seconds RTT
 * Verify that 10 MB can be downloaded in less than 128 seconds on a 1 mbps link.
 */

int bbr_one_second_test(void)
{
    uint64_t max_completion_time = 90000000;
    uint64_t latency = 1000000;
    uint64_t jitter = 3000;
    uint64_t buffer = 2 * (latency + jitter);
    uint64_t mbps = 1;

    int ret = performance_test(max_completion_time, mbps, latency, jitter, buffer);

    return ret;
}


/* AWS like performance test
 * Verify that 10MB can be downloaded very fast on a low latency Gbps link. */
int gbps_performance_test(void)
{
    uint64_t max_completion_time = 250000;
    uint64_t latency = 4000;
    uint64_t jitter = 2000;
    uint64_t buffer = 2 * (latency + jitter);
    uint64_t mbps = 1000;

    int ret = performance_test(max_completion_time, mbps, latency, jitter, buffer);

    return ret;
}


/* Asymmetric test.
 * Verify that 10MB can be downloaded reasonably fast on a low latency 10Mbps link with 100kbps return path
 * The buffer size is set to a high value, which allows queues to grow and delays to build up. In theory,
 * BBR should minimize these queues, but the test verifies that it actually does.
 */
int bbr_asym100_test(void)
{
    uint64_t max_completion_time = 8500000;
    uint64_t latency = 1000;
    uint64_t jitter = 750;
    uint64_t buffer = 50000;
    uint64_t mbps = 10;
    uint64_t kbps = 100;

    int ret = performance_test_one(max_completion_time, mbps, kbps, latency, jitter, buffer, NULL);

    return ret;
}

/* Asymmetric test, no delay.
 * Variant in which the negotiation of delayed ACK is disabled.
 */
int bbr_asym100_nodelay_test(void)
{
    uint64_t max_completion_time = 8800000;
    uint64_t latency = 1000;
    uint64_t jitter = 750;
    uint64_t buffer = 50000;
    uint64_t mbps = 10;
    uint64_t kbps = 100;
    picoquic_tp_t server_parameters;

    memset(&server_parameters, 0, sizeof(picoquic_tp_t));
    picoquic_init_transport_parameters(&server_parameters);
    server_parameters.min_ack_delay = 0;

    int ret = performance_test_one(max_completion_time, mbps, kbps, latency, jitter, buffer,
        &server_parameters);

    return ret;
}

/* Turn off the BBR extensions on a long delay path.
 * Verify that the option "X" is equivalent to the list of individual options,
 * and that turning off the extensions does change the behavior.
 */
static int bbr_extension_test_one(char const* cc_option, uint64_t max_completion_time, uint64_t* completion_time)
{
    uint64_t simulated_time = 0;
    uint64_t latency = 150000;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_connection_id_t initial_cid = { {0xbb, 0xe8, 0, 0, 0, 0, 0, 0}, 8 };
    int ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1, PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN,
        &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    if (ret == 0) {
        picoquic_set_default_congestion_algorithm_ex(test_ctx->qserver, picoquic_bbr_algorithm, cc_option);
        picoquic_set_congestion_algorithm_ex(test_ctx->cnx_client, picoquic_bbr_algorithm, cc_option);

        test_ctx->c_to_s_link->microsec_latency = latency;
        test_ctx->s_to_c_link->microsec_latency = latency;

        ret = tls_api_one_scenario_body(test_ctx, &simulated_time, test_scenario_congestion, sizeof(test_scenario_congestion),
            0, 0, 0, 2 * latency, max_completion_time);
        *completion_time = simulated_time;
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

int bbr_extension_test(void)
{
    char const* cc_options[3] = { NULL, "X", "ERLDAPGCKNWFI" };
    uint64_t completion_time[3] = { 0, 0, 0 };
    int ret = 0;

    for (int i = 0; ret == 0 && i < 3; i++) {
        ret = bbr_extension_test_one(cc_options[i], 15000000, &completion_time[i]);
        if (ret != 0) {
            DBG_PRINTF("BBR extension test %d fails, ret = %d", i, ret);
        }
    }

    if (ret == 0 && (completion_time[1] != completion_time[2] || completion_time[1] == completion_time[0])) {
        DBG_PRINTF("Unexpected completion times: default %" PRIu64 ", X %" PRIu64 ", all letters %" PRIu64,
            completion_time[0], completion_time[1], completion_time[2]);
        ret = -1;
    }

    return ret;
}

/* Asymmetric test.
 * Variant using 400 kbps return path and a 40 Mbps link
 */
int bbr_asym400_test(void)
{
    uint64_t max_completion_time = 2350000;
    uint64_t latency = 1000;
    uint64_t jitter = 750;
    uint64_t buffer = 50000;
    uint64_t mbps = 40;
    uint64_t kbps = 400;

    int ret = performance_test_one(max_completion_time, mbps, kbps, latency, jitter, buffer, NULL);

    return ret;
}

/* Tests of BDP option.
 * = Verify that a download works faster with BDP option enabled
 * = Verify that the BDP option is not validated if the min rtt changes
 * - Verify that the BDP option is not validated if the IP address changes
 * - Verify that the BDP option is not validated if the delay is too long
 */

typedef enum {
    bdp_test_option_none = 0,
    bdp_test_option_basic,
    bdp_test_option_rtt,
    bdp_test_option_ip,
    bdp_test_option_delay,
    bdp_test_option_reno,
    bdp_test_option_cubic,
    bdp_test_option_short,
    bdp_test_option_short_lo,
    bdp_test_option_short_hi,
    bdp_test_option_bbr1,
    bdp_test_option_retry,
    bdp_test_option_loss
} bdp_test_option_enum;

int bdp_option_test_one(bdp_test_option_enum bdp_test_option)
{
    uint64_t simulated_time = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    char const* sni = PICOQUIC_TEST_SNI;
    char const* alpn = PICOQUIC_TEST_ALPN;
    uint32_t proposed_version = 0;
    uint64_t max_completion_time = 6800000;
    uint64_t latency = 300000ull;
    uint64_t buffer_size = 2 * latency;
    picoquic_connection_id_t initial_cid = { {0xbd, 0x80, 0, 0, 0, 0, 0, 0}, 8 };
    picoquic_congestion_algorithm_t* ccalgo = picoquic_bbr_algorithm;
    char const* cc_option = NULL;
    picoquic_tp_t server_parameters;
    picoquic_tp_t client_parameters;

    int ret = 0;

    /* Initialize an empty ticket store */
    ret = picoquic_save_tickets(NULL, simulated_time, ticket_file_name);

    for (int i = 0; ret == 0 && i < 2; i++) {
        /* If testing delay, insert a 24 hour delay before the second connection attempt */    
        if (i == 1 && bdp_test_option == bdp_test_option_delay) {
            simulated_time += 24ull * 3600ull * 1000000ull;
        }
        initial_cid.id[2] = i;
        initial_cid.id[3] = (uint8_t)bdp_test_option;
        /* Set up the context, while setting the ticket store parameter for the client */
        ret = tls_api_init_ctx_ex(&test_ctx,
            (i == 0) ? 0 : proposed_version, sni, alpn, &simulated_time, ticket_file_name, NULL, 0, 1, 0, &initial_cid);
        /* Set the various parameters */
        if (ret == 0) {
            test_ctx->c_to_s_link->microsec_latency = latency;
            test_ctx->s_to_c_link->microsec_latency = latency;
            test_ctx->c_to_s_link->picosec_per_byte = (1000000ull * 8) / 20;
            test_ctx->s_to_c_link->picosec_per_byte = (1000000ull * 8) / 20;

            if (bdp_test_option == bdp_test_option_short ||
                bdp_test_option == bdp_test_option_short_lo ||
                bdp_test_option == bdp_test_option_short_hi) {
                /* Test that the BDP option also works well if delay < 250 ms */
                max_completion_time = 4500000;
                test_ctx->c_to_s_link->microsec_latency = 100000ull;
                test_ctx->s_to_c_link->microsec_latency = 100000ull;
                buffer_size = 2 * test_ctx->c_to_s_link->microsec_latency;
                if (i == 0) {
                    if (bdp_test_option == bdp_test_option_short_lo) {
                        test_ctx->c_to_s_link->picosec_per_byte *= 2;
                        test_ctx->s_to_c_link->picosec_per_byte *= 2;
                    }
                    else if (bdp_test_option == bdp_test_option_short_hi) {
                        test_ctx->c_to_s_link->picosec_per_byte /= 2;
                        test_ctx->s_to_c_link->picosec_per_byte /= 2;
                    }
                }
                else if (i == 1 && bdp_test_option == bdp_test_option_short_lo) {
                    max_completion_time = 4850000;
                }
            }
            else if (i > 0) {
                switch (bdp_test_option) {
                case bdp_test_option_none:
                    break;
                case bdp_test_option_basic:
                    max_completion_time = 5900000;
                    break;
                case bdp_test_option_rtt:
                    max_completion_time = 4610000;
                    test_ctx->c_to_s_link->microsec_latency = 50000ull;
                    test_ctx->s_to_c_link->microsec_latency = 50000ull;
                    buffer_size = 2 * test_ctx->c_to_s_link->microsec_latency;
                    break;
                case bdp_test_option_ip:
                    picoquic_set_test_address(&test_ctx->client_addr, 0x08080808, 2345);
                    max_completion_time = 9000000;
                    break;
                case bdp_test_option_delay:
                    max_completion_time = 8000000;
                    break;
                case bdp_test_option_reno:
                    max_completion_time = 6750000;
                    break;
                case bdp_test_option_retry:
                    picoquic_set_cookie_mode(test_ctx->qserver, 1);
                    break;
                case bdp_test_option_loss:
                    max_completion_time = 7200000;
                    break;
                default:
                    break;
                }
            }
            if (bdp_test_option == bdp_test_option_reno) {
                ccalgo = picoquic_newreno_algorithm;
            }
            else if (bdp_test_option == bdp_test_option_cubic) {
                ccalgo = picoquic_cubic_algorithm;
                max_completion_time = 10000000;
            }
            else if (bdp_test_option == bdp_test_option_bbr1) {
                ccalgo = picoquic_bbr1_algorithm;
                /* The BDP seed of BBR1 applies to the Hystart startup */
                cc_option = "H";
            }
            picoquic_set_default_congestion_algorithm_ex(test_ctx->qserver, ccalgo, cc_option);
            picoquic_set_congestion_algorithm_ex(test_ctx->cnx_client, ccalgo, cc_option);
            picoquic_set_default_bdp_frame_option(test_ctx->qclient, 1);
            picoquic_set_default_bdp_frame_option(test_ctx->qserver, 1);
            test_ctx->qserver->use_long_log = 1;
            picoquic_set_qlog(test_ctx->qserver, ".");
            /* Set parameters */
            picoquic_init_transport_parameters(&server_parameters);
            picoquic_init_transport_parameters(&client_parameters);
            server_parameters.enable_bdp_frame = 1;
            client_parameters.enable_bdp_frame = 1;
            client_parameters.initial_max_stream_data_bidi_remote = 1000000;
            client_parameters.initial_max_data = 10000000;
            picoquic_set_transport_parameters(test_ctx->cnx_client, &client_parameters);
            ret = picoquic_set_default_tp(test_ctx->qserver, &server_parameters);

            if (ret == 0 && i == 1 && bdp_test_option == bdp_test_option_loss) {
                /* Lose the first client datagram, which carries the Initial and the 0-RTT BDP frame */
                test_ctx->loss_mask_default = 1;
                if ((ret = picoquic_start_client_cnx(test_ctx->cnx_client)) == 0 &&
                    (ret = tls_api_connection_loop(test_ctx, &test_ctx->loss_mask_default, buffer_size, &simulated_time)) == 0 &&
                    (ret = test_api_init_send_recv_scenario(test_ctx, test_scenario_10mb, sizeof(test_scenario_10mb))) == 0 &&
                    (ret = tls_api_data_sending_loop(test_ctx, &test_ctx->loss_mask_default, &simulated_time, 0)) == 0) {
                    ret = tls_api_one_scenario_body_verify(test_ctx, &simulated_time, max_completion_time);
                }
            }
            else if (ret == 0) {
                ret = tls_api_one_scenario_body(test_ctx, &simulated_time, test_scenario_10mb, sizeof(test_scenario_10mb), 0, 0, 0, buffer_size,
                    (i == 0) ? 0 : max_completion_time);
            }

            /* Verify that the BDP option was set and processed */
            if (ret == 0) {
                if (i == 1 && test_ctx->cnx_client->nb_zero_rtt_acked == 0 && bdp_test_option != bdp_test_option_delay) {
                    DBG_PRINTF("BDP RTT test (bdp test: %d), cnx %d, no zero RTT data acked.\n",
                        bdp_test_option, i);
                    ret = -1;
                }
                if (!test_ctx->cnx_client->send_receive_bdp_frame) {
                    DBG_PRINTF("BDP RTT test (bdp test: %d), cnx %d, bdp option not negotiated on client.\n",
                        bdp_test_option, i);
                    ret = -1;
                }
                if (!test_ctx->cnx_server->send_receive_bdp_frame) {
                    DBG_PRINTF("BDP RTT test (bdp test: %d), cnx %d, bdp option not negotiated on server.\n",
                        bdp_test_option, i);
                    ret = -1;
                }
                if (ret == 0 && i == 1) {
                    if (test_ctx->cnx_server->nb_retransmission_total * 10 >
                        test_ctx->cnx_server->nb_packets_sent &&
                        bdp_test_option != bdp_test_option_cubic &&
                        bdp_test_option != bdp_test_option_delay &&
                        bdp_test_option != bdp_test_option_ip) {
                        DBG_PRINTF("BDP RTT test (bdp test: %d), cnx %d, too many losses, %"PRIu64"/%"PRIu64".\n",
                            bdp_test_option, i, test_ctx->cnx_server->nb_retransmission_total,
                            test_ctx->cnx_server->nb_packets_sent);
                        ret = -1;

                    }
                    /* Verify bdp test option was executed */
                    if (!test_ctx->cnx_client->path[0]->is_bdp_sent) {
                        DBG_PRINTF("BDP RTT test (bdp test: %d), cnx %d, bdp frame not sent by client.\n",
                            bdp_test_option, i);
                        ret = -1;
                    }
                    else if (bdp_test_option == bdp_test_option_basic ||
                        bdp_test_option == bdp_test_option_reno ||
                        bdp_test_option == bdp_test_option_short ||
                        bdp_test_option == bdp_test_option_short_hi ||
                        bdp_test_option == bdp_test_option_short_lo ||
                        bdp_test_option == bdp_test_option_cubic ||
                        bdp_test_option == bdp_test_option_bbr1 ||
                        bdp_test_option == bdp_test_option_retry ||
                        bdp_test_option == bdp_test_option_loss) {
                        if (!test_ctx->cnx_server->cwin_notified_from_seed) {
                            DBG_PRINTF("BDP RTT test (bdp test: %d), cnx %d, cwin not seed on server.\n",
                                bdp_test_option, i);
                            ret = -1;
                        }
                    }
                    else if (test_ctx->cnx_server->cwin_notified_from_seed) {
                        DBG_PRINTF("BDP RTT test (bdp test: %d), cnx %d, unexpected cwin seed on server.\n",
                            bdp_test_option, i);
                        ret = -1;
                    }
                }
            }

            /* Save the session tickets */
            if (ret == 0) {
                if (test_ctx->qclient->p_first_ticket == NULL) {
                    DBG_PRINTF("BDP RTT test (bdp option: %d), cnx %d, no ticket received.\n",
                        bdp_test_option, i);
                    ret = -1;
                }
                else {
                    ret = picoquic_save_tickets(test_ctx->qclient->p_first_ticket, simulated_time, ticket_file_name);
                    if (ret != 0) {
                        DBG_PRINTF("Zero RTT test (bdp test option: %d), cnx %d, ticket save error (0x%x).\n",
                            bdp_test_option, i, ret);
                    }
                }
            }

            /* Free the resource, which will close the log file. */
            if (test_ctx != NULL) {
                tls_api_delete_ctx(test_ctx);
                test_ctx = NULL;
            }
        }
    }

    return ret;
}

int bdp_basic_test(void)
{
    return bdp_option_test_one(bdp_test_option_basic);
}

int bdp_rtt_test(void)
{
    /* TODO: this test succeeds for the wrong reason.
    * The goal of the test is to verify that the BDP is NOT set
    * if the RTT on the second connection does not match the RTT
    * on the first one. The test does that, but only because the
    * second connection's RTT is lower than BBRLongRttThreshold,
    * thus uses regular BBR startup, in which the BDP option is
    * not implemented.
     */
    return bdp_option_test_one(bdp_test_option_rtt);
}

int bdp_ip_test(void)
{
    return bdp_option_test_one(bdp_test_option_ip);
}

int bdp_delay_test(void)
{
    return bdp_option_test_one(bdp_test_option_delay);
}

int bdp_reno_test(void)
{
    return bdp_option_test_one(bdp_test_option_reno);
}

int bdp_short_test(void)
{
    return bdp_option_test_one(bdp_test_option_short);
}

int bdp_short_hi_test(void)
{
    return bdp_option_test_one(bdp_test_option_short_hi);
}

int bdp_short_lo_test(void)
{
    return bdp_option_test_one(bdp_test_option_short_lo);
}

#if defined(_WINDOWS) && !defined(_WINDOWS64)
int bdp_cubic_test(void)
{
    /* We do not run this test in Win32 builds. */
    return 0;
}
#else
int bdp_cubic_test(void)
{
    return bdp_option_test_one(bdp_test_option_cubic);
}
#endif

int bdp_bbr1_test(void)
{
    return bdp_option_test_one(bdp_test_option_bbr1);
}

int bdp_retry_test(void)
{
    return bdp_option_test_one(bdp_test_option_retry);
}

int bdp_zero_rtt_loss_test(void)
{
    return bdp_option_test_one(bdp_test_option_loss);
}

#define BDP_FRAME_TEST_CWIN 100000
#define BDP_FRAME_TEST_RTT 20000

/* Store a client ticket with BDP values for the SNI and ALPN of the connection. */
static int bdp_frame_test_store_ticket(picoquic_cnx_t* cnx)
{
    int ret = 0;
    /* Issued at time 0, lifetime 3600 seconds in bytes 15 to 18. */
    uint8_t ticket[19] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0e, 0x10 };
    uint8_t ip_addr[4] = { 10, 0, 0, 1 };

    if (picoquic_store_ticket(cnx->quic, cnx->sni, (uint16_t)strlen(cnx->sni), cnx->alpn, (uint16_t)strlen(cnx->alpn),
        picoquic_supported_versions[cnx->version_index].version, ip_addr, (uint8_t)sizeof(ip_addr),
        ip_addr, (uint8_t)sizeof(ip_addr), ticket, (uint16_t)sizeof(ticket), NULL) != 0) {
        ret = -1;
    }
    else {
        cnx->quic->p_first_ticket->tp_0rtt[picoquic_tp_0rtt_cwin_remote] = BDP_FRAME_TEST_CWIN;
        cnx->quic->p_first_ticket->tp_0rtt[picoquic_tp_0rtt_rtt_remote] = BDP_FRAME_TEST_RTT;
    }
    return ret;
}

/* The client sends its BDP frame in every 0-RTT packet, not just once. */
int bdp_client_frame_each_test(void)
{
    uint64_t simulated_time = 0;
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = NULL;
    int ret = picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time);

    if (ret == 0) {
        ret = bdp_frame_test_store_ticket(cnx);
    }
    for (int i = 0; ret == 0 && i < 2; i++) {
        uint8_t buffer[256];
        int more_data = 0;
        int is_pure_ack = 1;
        uint8_t* bytes_next = picoquic_format_bdp_frame(cnx, buffer, buffer + sizeof(buffer), cnx->path[0],
            &more_data, &is_pure_ack);

        if (bytes_next == buffer) {
            DBG_PRINTF("BDP frame %d has %d bytes", i, (int)(bytes_next - buffer));
            ret = -1;
        }
    }

    if (cnx != NULL) {
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/* The client keeps the received BDP values in path 0, whatever path the frame arrived on. */
int bdp_client_frame_path_test(void)
{
    uint64_t simulated_time = 0;
    int path_index = -1;
    struct sockaddr_in addr_local = { 0 };
    struct sockaddr_in addr_peer = { 0 };
    uint8_t ip_addr[4] = { 10, 0, 0, 1 };
    uint8_t frame[64];
    uint8_t* bytes = frame;
    uint8_t* bytes_max = frame + sizeof(frame);
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = NULL;
    int ret = picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time);

    addr_local.sin_family = AF_INET;
    addr_local.sin_port = htons(1234);
    addr_peer.sin_family = AF_INET;
    addr_peer.sin_port = htons(4321);
    if (ret == 0) {
        cnx->send_receive_bdp_frame = 1;
        if ((path_index = picoquic_create_path(cnx, simulated_time, (struct sockaddr*)&addr_local,
            (struct sockaddr*)&addr_peer, 0, 0)) <= 0) {
            DBG_PRINTF("%s", "Cannot create the second path");
            ret = -1;
        }
    }
    /* BDP frame body, type already skipped: lifetime, bytes in flight, min RTT, IP address. */
    if (ret == 0 &&
        ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, 3600000000ull)) == NULL ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, BDP_FRAME_TEST_CWIN)) == NULL ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, BDP_FRAME_TEST_RTT)) == NULL ||
        (bytes = picoquic_frames_length_data_encode(bytes, bytes_max, sizeof(ip_addr), ip_addr)) == NULL)) {
        ret = -1;
    }
    if (ret == 0) {
        if (picoquic_decode_bdp_frame(cnx, frame, bytes, simulated_time, NULL, cnx->path[path_index]) == NULL) {
            DBG_PRINTF("%s", "Cannot decode the BDP frame");
            ret = -1;
        }
        else if (cnx->path[0]->cwin_remote != BDP_FRAME_TEST_CWIN ||
            cnx->path[0]->rtt_min_remote != BDP_FRAME_TEST_RTT ||
            cnx->path[path_index]->cwin_remote != 0) {
            DBG_PRINTF("BDP CWIN in path 0: %" PRIu64 ", in path %d: %" PRIu64,
                cnx->path[0]->cwin_remote, path_index, cnx->path[path_index]->cwin_remote);
            ret = -1;
        }
    }

    if (cnx != NULL) {
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/*
 * The "blackhole" test simulates a link breakage of 2 seconds, during which all packets
 * are lost. The connection is expected to survive the blackhole, and then recover.
*/

static int blackhole_test_one(picoquic_congestion_algorithm_t* ccalgo, uint64_t max_completion_time, uint64_t jitter)
{
    uint64_t simulated_time = 0;
    uint64_t latency = 15000;
    uint64_t picoseq_per_byte_10 = (1000000ull * 8) / 10;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_connection_id_t initial_cid = { {0xb1, 0xac, 2, 3, 4, 5, 6, 7}, 8 };
    int ret = 0;

    initial_cid.id[2] = ccalgo->congestion_algorithm_number;

    ret = tls_api_init_ctx_ex(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1, PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, &simulated_time, NULL, NULL, 0, 1, 0, &initial_cid);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    /* Simulate 10 ms link, 15ms latency, 2 seconds blackhole */
    if (ret == 0) {
        picoquic_set_default_congestion_algorithm(test_ctx->qserver, ccalgo);
        picoquic_set_congestion_algorithm(test_ctx->cnx_client, ccalgo);

        test_ctx->c_to_s_link->jitter = jitter;
        test_ctx->c_to_s_link->microsec_latency = latency;
        test_ctx->c_to_s_link->picosec_per_byte = picoseq_per_byte_10;
        test_ctx->s_to_c_link->microsec_latency = latency;
        test_ctx->s_to_c_link->picosec_per_byte = picoseq_per_byte_10;
        test_ctx->s_to_c_link->jitter = jitter;
        test_ctx->blackhole_end = 7000000;
        test_ctx->blackhole_start = 5000000;


        picoquic_set_qlog(test_ctx->qserver, ".");

        if (ret == 0) {
            ret = tls_api_one_scenario_body(test_ctx, &simulated_time, test_scenario_10mb, sizeof(test_scenario_10mb), 0, 0, 0, 2 * latency, max_completion_time);
        }
        /* The 2 seconds blackhole is far longer than the persistent congestion duration of the sender's path. */
        if (ret == 0 && (test_ctx->cnx_server == NULL || test_ctx->cnx_server->path[0]->nb_persistent_congestion == 0)) {
            DBG_PRINTF("No persistent congestion detected on the server path, cc %s", ccalgo->congestion_algorithm_id);
            ret = -1;
        }
    }

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    return ret;
}

int blackhole_test(void)
{
    picoquic_congestion_algorithm_t* ccalgos[] = {
        picoquic_bbr_algorithm,
        picoquic_bbr1_algorithm,
        picoquic_cubic_algorithm,
        c4_algorithm
    };
    int ret = 0;

    for (size_t i = 0; i < sizeof(ccalgos) / sizeof(ccalgos[0]); i++) {
        if (blackhole_test_one(ccalgos[i], 15000000, 0) != 0) {
            DBG_PRINTF("Blackhole test fails for <%s>", ccalgos[i]->congestion_algorithm_id);
            ret = -1;
        }
    }

    return ret;
}

/*
* Application limited test.
* The application is set to limit the max data values to stay lower than a set flow control window.
* We verify that in these scenario the CWIN does not grow too much above the flow control window.
*/
#define APP_LIMIT_TRACE_QLOG "acc1020304050607.server.qlog"

int app_limit_cc_test_one(
    picoquic_congestion_algorithm_t* ccalgo, uint64_t max_completion_time)
{
    uint64_t simulated_time = 0;
    uint64_t latency = 300000;
    uint64_t picoseq_per_byte_1 = (1000000ull * 8) / 1;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_tp_t client_parameters;
    uint64_t cwin_limit = 120000;
    picoquic_connection_id_t initial_cid = { {0xac, 0xc1, 2, 3, 4, 5, 6, 7}, 8 };
    int ret = 0;

    (void)picoquic_file_delete(APP_LIMIT_TRACE_QLOG, NULL);

    memset(&client_parameters, 0, sizeof(picoquic_tp_t));
    picoquic_init_transport_parameters(&client_parameters);
    client_parameters.initial_max_data = 40000;

    ret = tls_api_one_scenario_init_ex(&test_ctx, &simulated_time, PICOQUIC_INTERNAL_TEST_VERSION_1, &client_parameters,
        NULL, &initial_cid);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    if (ret == 0) {

        picoquic_set_default_congestion_algorithm(test_ctx->qserver, ccalgo);
        picoquic_set_congestion_algorithm(test_ctx->cnx_client, ccalgo);
        picoquic_set_qlog(test_ctx->qserver, ".");
        test_ctx->qserver->use_long_log = 1;
        picoquic_set_max_data_control(test_ctx->qclient, client_parameters.initial_max_data);

        test_ctx->c_to_s_link->jitter = 0;
        test_ctx->c_to_s_link->microsec_latency = latency;
        test_ctx->c_to_s_link->picosec_per_byte = picoseq_per_byte_1;
        test_ctx->s_to_c_link->microsec_latency = latency;
        test_ctx->s_to_c_link->picosec_per_byte = picoseq_per_byte_1;
        test_ctx->s_to_c_link->jitter = 0;

        if (ret == 0) {
            ret = tls_api_one_scenario_body(test_ctx, &simulated_time,
                test_scenario_very_long, sizeof(test_scenario_very_long), 0, 0, 0, 2 * latency, max_completion_time);
        }
    }

    /* Free the resource, which will close the log file.
     */

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }


    /* Get the max bytes in flight from QLOG file, and check it is under the limit */
    if (ret == 0) {
        uint64_t bytes_in_flight_max;
        ret = picoquic_check_bytes_in_flight(APP_LIMIT_TRACE_QLOG, &bytes_in_flight_max);
        if (ret == 0 && bytes_in_flight_max > cwin_limit) {
            DBG_PRINTF("MAX In Flight = %" PRIu64 ", larger than %" PRIu64, bytes_in_flight_max, cwin_limit);
            ret = -1;
        }
    }

    return ret;
}

int app_limit_cc_test(void)
{
    picoquic_congestion_algorithm_t* ccalgos[] = {
        picoquic_newreno_algorithm,
        picoquic_cubic_algorithm,
        picoquic_dcubic_algorithm,
        picoquic_bbr_algorithm,
        picoquic_fastcc_algorithm,
        picoquic_bbr1_algorithm
    };
    uint64_t max_completion_times[] = {
        22000000,
        23500000,
        22000000,
        21000000,
        25000000,
        25000000
    };
    int ret = 0;

    for (size_t i = 0; i < sizeof(ccalgos) / sizeof(picoquic_congestion_algorithm_t*); i++) {
        ret = app_limit_cc_test_one(ccalgos[i], max_completion_times[i]);
        if (ret != 0) {
            DBG_PRINTF("Appplication limited congestion test fails for <%s>", ccalgos[i]->congestion_algorithm_id);
            break;
        }
    }

    return ret;
}

/* Test the effectiveness of the CWIN MAX option
 */

#define CWIN_MAX_TRACE_QLOG "c9149a0102030405.server.qlog"

int picoquic_check_bytes_in_flight(char const * qlog_file, uint64_t* max_bytes_in_flight)
{
    int ret = 0;
    FILE* F = picoquic_file_open(qlog_file, "r");

    if (F == NULL) {
        DBG_PRINTF("Cannot open <%s>", qlog_file);
        ret = -1;
    }
    else {
        *max_bytes_in_flight = 0;
        while (ret == 0 && F != NULL) {
            char buffer[512];
            int c_index = 0;
            if (fgets(buffer, 512, F) == NULL) {
                break;
            }
            /* Look for bytes_in_flight property */
            while (buffer[c_index] != 0 && (
                buffer[c_index] != '\"' ||
                strcmp("\"bytes_in_flight\":", &buffer[c_index]) != 0)) {
                c_index++;
            }
            if (buffer[c_index] != 0) {
                uint64_t bytes_in_flight = 0;
                while (buffer[c_index] != 0 && buffer[c_index] != ':') {
                    c_index++;
                }
                while (buffer[c_index] != 0 && (buffer[c_index] < '0' || buffer[c_index] > '9')) {
                    c_index++;
                }
                while (buffer[c_index] >= '0' && buffer[c_index] <= '9') {
                    bytes_in_flight *= 10;
                    bytes_in_flight += (uint64_t)buffer[c_index] - '0';
                    c_index++;
                }
                if (bytes_in_flight > *max_bytes_in_flight) {
                    *max_bytes_in_flight = bytes_in_flight;
                }
            }
        }
        picoquic_file_close(F);
    }
    return ret;
}

int cwin_max_test_one(
    picoquic_congestion_algorithm_t* ccalgo, char const* cc_option, uint64_t cwin_limit, uint64_t max_completion_time)
{
    uint64_t simulated_time = 0;
    uint64_t latency = 300000;
    uint64_t picoseq_per_byte_1 = (1000000ull * 8) / 100;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    picoquic_tp_t client_parameters;
    picoquic_connection_id_t initial_cid = { {0xc9, 0x14, 0x9a, 1, 2, 3, 4, 5}, 8 };
    int ret = 0;

    (void)picoquic_file_delete(CWIN_MAX_TRACE_QLOG, NULL);

    memset(&client_parameters, 0, sizeof(picoquic_tp_t));
    picoquic_init_transport_parameters(&client_parameters);

    ret = tls_api_one_scenario_init_ex(&test_ctx, &simulated_time, PICOQUIC_INTERNAL_TEST_VERSION_1, &client_parameters,
        NULL, &initial_cid);

    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }

    if (ret == 0) {
        picoquic_set_default_congestion_algorithm_ex(test_ctx->qserver, ccalgo, cc_option);
        picoquic_set_congestion_algorithm_ex(test_ctx->cnx_client, ccalgo, cc_option);
        picoquic_set_cwin_max(test_ctx->qserver, 0x10000);
        picoquic_set_qlog(test_ctx->qserver, ".");
        test_ctx->qserver->use_long_log = 1;
        picoquic_set_max_data_control(test_ctx->qclient, client_parameters.initial_max_data);

        test_ctx->c_to_s_link->jitter = 0;
        test_ctx->c_to_s_link->microsec_latency = latency;
        test_ctx->c_to_s_link->picosec_per_byte = picoseq_per_byte_1;
        test_ctx->s_to_c_link->microsec_latency = latency;
        test_ctx->s_to_c_link->picosec_per_byte = picoseq_per_byte_1;
        test_ctx->s_to_c_link->jitter = 0;

        if (ret == 0) {
            ret = tls_api_one_scenario_body(test_ctx, &simulated_time,
                test_scenario_very_long, sizeof(test_scenario_very_long), 0, 0, 0, 2 * latency, max_completion_time);
        }
    }

    /* Free the resource, which will close the log file.
    */

    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
        test_ctx = NULL;
    }

    /* Get the max bytes in flight from QLOG file, and check it is under the limit */
    if (ret == 0) {
        uint64_t bytes_in_flight_max;
        ret = picoquic_check_bytes_in_flight(CWIN_MAX_TRACE_QLOG, &bytes_in_flight_max);
        if (ret == 0 && bytes_in_flight_max > cwin_limit) {
            DBG_PRINTF("MAX In Flight = %" PRIu64 ", larger than %" PRIu64, bytes_in_flight_max, cwin_limit);
            ret = -1;
        }
    }

    return ret;
}

int cwin_max_test(void)
{
    picoquic_congestion_algorithm_t* ccalgos[] = {
        picoquic_newreno_algorithm,
        picoquic_cubic_algorithm,
        picoquic_dcubic_algorithm,
        picoquic_bbr_algorithm,
        picoquic_fastcc_algorithm,
        picoquic_bbr1_algorithm
    };
    uint64_t max_completion_times[] = {
        11000000,
        11000000,
        11000000,
        11000000,
        12100000,
        11000000
    };
    /* bbr1 uses the Hystart startup at this 600 ms RTT */
    char const* cc_options[] = { NULL, NULL, NULL, NULL, NULL, "H" };
    int ret = 0;

    for (size_t i = 0; i < sizeof(ccalgos) / sizeof(picoquic_congestion_algorithm_t*); i++) {
        ret = cwin_max_test_one(ccalgos[i], cc_options[i], 68000, max_completion_times[i]);
        if (ret != 0) {
            DBG_PRINTF("CWIN Max test fails for <%s>", ccalgos[i]->congestion_algorithm_id);
            break;
        }
    }

    return ret;
}

/* BBR1ExitStartupSeedBDP is only reached when a 0-RTT ticket-based BDP seed notification
 * arrives while BBR1 is in its startup_long_rtt state. Drive that directly: force entry into
 * startup_long_rtt with a single high-RTT ACK, then deliver the seed_cwin notification. */
int bbr1_seed_bdp_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    picoquic_per_ack_state_t ack_state = { 0 };
    uint64_t seeded_bdp = 200000;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        /* The wifi_shadow_rtt option exercises both the option-string parser and BBR1Inflight's
         * shadow-RTT floor (rt_prop stays well below it in this test). */
        picoquic_set_congestion_algorithm_ex(cnx, picoquic_bbr1_algorithm, "HT5000000");

        /* A large bandwidth_estimate on the first round pushes the computed pacing rate above
         * the send_quantum clamp in BBR1SetSendQuantum. */
        cnx->path[0]->bandwidth_estimate = 100000000;

        /* rtt_min above BBR1's long-RTT hystart threshold forces entry into startup_long_rtt */
        cnx->path[0]->rtt_min = 100000;
        ack_state.rtt_measurement = 100000;
        ack_state.nb_bytes_acknowledged = 1000;
        cnx->congestion_alg->alg_notify(cnx, cnx->path[0], picoquic_congestion_notification_acknowledgement,
            &ack_state, simulated_time);

        memset(&ack_state, 0, sizeof(ack_state));
        ack_state.nb_bytes_acknowledged = seeded_bdp;
        cnx->congestion_alg->alg_notify(cnx, cnx->path[0], picoquic_congestion_notification_seed_cwin,
            &ack_state, simulated_time);

        if (cnx->path[0]->cwin != seeded_bdp) {
            DBG_PRINTF("BBR1 seed BDP did not set cwin as expected, cwin=%" PRIu64, cnx->path[0]->cwin);
            ret = -1;
        }

        /* Exercise the explicit reset notification, e.g. sent on PMTU blackhole recovery. */
        cnx->congestion_alg->alg_notify(cnx, cnx->path[0], picoquic_congestion_notification_reset,
            &ack_state, simulated_time);
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* The plain-startup half of the seed_cwin case (as opposed to the startup_long_rtt half covered
 * by bbr1_seed_bdp_test above) only updates the pacing rate once a prior ACK has already given
 * BBR1 a non-zero bandwidth estimate. Establish that baseline first, then seed with a larger
 * estimate so the seed is applied and the pacing rate gets pushed to the sender. */
int bbr1_seed_startup_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    picoquic_per_ack_state_t ack_state = { 0 };

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];

        picoquic_set_congestion_algorithm(cnx, picoquic_bbr1_algorithm);

        /* First, a normal low-RTT ACK: stays in plain startup, establishes a baseline pacing rate. */
        path_x->bandwidth_estimate = 1000000;
        ack_state.rtt_measurement = 20000;
        ack_state.nb_bytes_acknowledged = 1000;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement,
            &ack_state, simulated_time);

        /* Then a seed_cwin notification with a large enough acked count that the derived bandwidth
         * estimate exceeds bandwidth_estimate_max, so BBR1 updates the pacing rate again. */
        path_x->smoothed_rtt = 20000;
        memset(&ack_state, 0, sizeof(ack_state));
        ack_state.nb_bytes_acknowledged = 10000000;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_seed_cwin,
            &ack_state, simulated_time);
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* BBR1's long-term-bandwidth (policer detection) sampling is reached on every ACK, but only
 * does something once losses accumulate at a sustained ~20%+ ratio over several rounds. Drive
 * enough synthetic rounds of consistent loss to exercise both branches of BBR1ltbwIntervalDone:
 * the first interval (remembers the estimated bandwidth) and a second, matching interval
 * (confirms the estimate and switches to using it). */
int bbr1_ltbw_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    uint64_t delivered_per_round = 100000;
    uint64_t lost_per_round = 25000; /* 25%, above the ~20% long-term-bandwidth target ratio */

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];

        picoquic_set_congestion_algorithm(cnx, picoquic_bbr1_algorithm);

        for (int i = 0; i < 10; i++) {
            picoquic_per_ack_state_t ack_state = { 0 };

            simulated_time += 10000;
            path_x->delivered += delivered_per_round;
            path_x->delivered_last_packet = path_x->delivered;
            path_x->total_bytes_lost += lost_per_round;
            path_x->last_bw_estimate_path_limited = 0;

            ack_state.rtt_measurement = 20000;
            ack_state.nb_bytes_acknowledged = delivered_per_round;
            cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement,
                &ack_state, simulated_time);
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* Two more early-return branches in BBR1ltbwSampling, past the point where losses are confirmed
 * present: "no new data delivered since sampling started" (delivered frozen while losses still
 * accumulate) and "sampling interval too short to be meaningful" (rounds advance current_time by
 * under a microsecond each, so the 4-round interval never reaches the 1000-microsecond floor). */
int bbr1_ltbw_edge_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];

        picoquic_set_congestion_algorithm(cnx, picoquic_bbr1_algorithm);

        /* Losses accumulate every round, but delivered never advances: previous_sampling_delivered
         * stays equal to delivered forever, so BBR1ltbwSampling returns before computing a ratio. */
        for (int i = 0; i < 6; i++) {
            picoquic_per_ack_state_t ack_state = { 0 };

            simulated_time += 10000;
            path_x->delivered_last_packet = 1;
            path_x->total_bytes_lost += 25000;
            path_x->last_bw_estimate_path_limited = 0;

            ack_state.rtt_measurement = 20000;
            cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement,
                &ack_state, simulated_time);
        }

        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_reset, NULL, simulated_time);

        /* This time delivered and losses both advance at a 25% ratio, satisfying the loss-ratio
         * test, but current_time barely moves: the interval is under the 1000-microsecond floor. */
        for (int i = 0; i < 6; i++) {
            picoquic_per_ack_state_t ack_state = { 0 };

            simulated_time += 100;
            path_x->delivered += 100000;
            path_x->delivered_last_packet = path_x->delivered;
            path_x->total_bytes_lost += 25000;
            path_x->last_bw_estimate_path_limited = 0;

            ack_state.rtt_measurement = 20000;
            ack_state.nb_bytes_acknowledged = 100000;
            cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement,
                &ack_state, simulated_time);
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* Exercise the fastcc notifications that no other test reaches: an explicit reset (e.g. sent on
 * PMTU blackhole recovery), a direct ECN-CE reaction (no test currently pairs fastcc with an L4S
 * or ECN-marking scenario), the spurious-repeat "undo" of a prior congestion-event count, and
 * both branches of picoquic_fastcc_seed_cwin (outside vs inside the initial state, and with
 * bytes_in_flight below vs above the current cwin). */
int fastcc_notify_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    picoquic_per_ack_state_t ack_state = { 0 };

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];

        picoquic_set_congestion_algorithm(cnx, picoquic_fastcc_algorithm);

        /* Direct ECN-CE reaction: freezes the congestion window. */
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_ecn_ec,
            &ack_state, simulated_time);

        /* Seed while frozen (not the initial state): picoquic_fastcc_seed_cwin is a no-op. */
        ack_state.nb_bytes_acknowledged = 1000000;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_seed_cwin,
            &ack_state, simulated_time);

        /* Explicit reset, e.g. sent on PMTU blackhole recovery: back to the initial state. */
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_reset,
            &ack_state, simulated_time);

        /* Seed in the initial state with a bytes_in_flight above cwin: cwin is raised. */
        ack_state.nb_bytes_acknowledged = 1000000;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_seed_cwin,
            &ack_state, simulated_time);
        if (path_x->cwin != 1000000) {
            DBG_PRINTF("fastcc seed_cwin did not raise cwin as expected, cwin=%" PRIu64, path_x->cwin);
            ret = -1;
        }

        /* Seed again, this time below the now-raised cwin: cwin is left unchanged. */
        ack_state.nb_bytes_acknowledged = 100;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_seed_cwin,
            &ack_state, simulated_time);
        if (path_x->cwin != 1000000) {
            DBG_PRINTF("fastcc seed_cwin lowered cwin unexpectedly, cwin=%" PRIu64, path_x->cwin);
            ret = -1;
        }

        /* First RTT sample after reset always trusts rtt_min, so delta_rtt is forced to 0 --
         * that may or may not clear delay_threshold, so nb_cc_events could be 0 or 1 here. */
        ack_state.rtt_measurement = 1000;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_rtt_measurement,
            &ack_state, simulated_time);

        /* A huge jump in RTT is always well above the delay threshold (capped at 25000
         * microseconds regardless of rtt_min), so this reliably raises nb_cc_events by 1,
         * to at least 1 and at most 2 -- short of the freeze threshold of 4 either way. */
        simulated_time += 20000;
        ack_state.rtt_measurement = 501000;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_rtt_measurement,
            &ack_state, simulated_time);

        /* Spurious repeat: undoes one pending congestion event. */
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_spurious_repeat,
            &ack_state, simulated_time);
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* Exercise two c4 notifications that no other test reaches: c4_era_check's early return before
 * the connection reaches the ready state, and an explicit reset notification (e.g. sent on PMTU
 * blackhole recovery). */
int c4_notify_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    picoquic_per_ack_state_t ack_state = { 0 };

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];

        picoquic_set_congestion_algorithm(cnx, c4_algorithm);

        /* cnx_state is well before "ready" here: era_check will return 0 immediately below. */
        ack_state.nb_bytes_acknowledged = 200000;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_seed_cwin,
            &ack_state, simulated_time);

        memset(&ack_state, 0, sizeof(ack_state));
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement,
            &ack_state, simulated_time);

        /* Explicit reset, e.g. sent on PMTU blackhole recovery. */
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_reset,
            &ack_state, simulated_time);
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* Deliver one rate sample: after a seed, careful resume needs one to measure the nominal rate */
static void c4_test_rate_sample(picoquic_cnx_t* cnx, uint64_t rate, uint64_t time)
{
    picoquic_path_t* path_x = cnx->path[0];
    picoquic_per_ack_state_t ack = { 0 };

    ack.rtt_measurement = path_x->smoothed_rtt;
    ack.nb_bytes_delivered_since_packet_sent = PICOQUIC_BYTES_FROM_RATE(path_x->smoothed_rtt, rate);
    path_x->bandwidth_estimate = rate;
    cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement, &ack, time);
    path_x->bandwidth_estimate = 0;
}

/* Careful resume: a seed in Initial starts at 80% of the seed plus the 25% push, i.e., the seed, also
 * when the measured RTT is below the default initial RTT. A sender that never sends at the seed rate cannot
 * verify it, and must leave the seeded Initial at the measured rate. */
int c4_seed_initial_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    uint64_t seeded_bdp = 200000;
    picoquic_per_ack_state_t ack_state = { 0 };

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];

        picoquic_set_congestion_algorithm(cnx, c4_algorithm);
        cnx->cnx_state = picoquic_state_ready;

        /* The seed is applied after the first RTT sample, here 40 ms, below the default initial RTT */
        path_x->smoothed_rtt = 40000;
        /* Seed the CWIN/rate: c4 is in its default initial state after set_congestion_algorithm. */
        ack_state.nb_bytes_acknowledged = seeded_bdp;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_seed_cwin,
            &ack_state, simulated_time);
        if (path_x->cwin != seeded_bdp) {
            DBG_PRINTF("c4 seed did not set cwin as expected, cwin=%" PRIu64, path_x->cwin);
            ret = -1;
        }

        /* The limited sender only reaches half the seed rate */
        c4_test_rate_sample(cnx, PICOQUIC_RATE_FROM_BYTES(seeded_bdp, path_x->smoothed_rtt) / 2, simulated_time);
        /* c4_era_check requires the lowest unacked sequence number to have moved past the
         * sequence number recorded when entering Initial (0, since nothing was ever sent). */
        cnx->pkt_ctx[picoquic_packet_context_application].highest_acknowledged = 1000;

        memset(&ack_state, 0, sizeof(ack_state));
        if (ret == 0) {
            uint64_t state = 0;
            uint64_t param = 0;
            /* Then nothing is sent: the eras without growth end the seeded Initial */
            for (int i = 0; i < 10 && state == 0; i++) {
                cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement,
                    &ack_state, simulated_time);
                cnx->congestion_alg->alg_observe(path_x, &state, &param);
            }
            if (state == 0) {
                DBG_PRINTF("%s", "c4 limited sender still in seeded Initial");
                ret = -1;
            }
            else if (path_x->cwin >= seeded_bdp) {
                DBG_PRINTF("c4 kept the seed after a sample at half the seed rate, cwin=%" PRIu64, path_x->cwin);
                ret = -1;
            }
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* Send nb packets, then optionally ack them all, so the next ACK notification ends the era */
static void c4_review_test_send(picoquic_cnx_t* cnx, uint64_t nb_packets, int ack_all)
{
    picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];

    pkt_ctx->send_sequence += nb_packets;
    if (ack_all) {
        pkt_ctx->highest_acknowledged = pkt_ctx->send_sequence - 1;
    }
}

/* A seed while nominal_max_rtt equals smoothed_rtt, as right after c4_enter_initial, must still
 * set delay_threshold: the first delay-based congestion signal divides by it. */
int c4_seed_delay_threshold_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    picoquic_per_ack_state_t ack_state = { 0 };

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];

        picoquic_set_congestion_algorithm(cnx, c4_algorithm);
        cnx->cnx_state = picoquic_state_ready;

        ack_state.nb_bytes_acknowledged = 200000;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_seed_cwin,
            &ack_state, simulated_time);

        /* An RTT above nominal_max_rtt in the seeded Initial signals delay congestion. */
        memset(&ack_state, 0, sizeof(ack_state));
        c4_review_test_send(cnx, 1, 1);
        ack_state.rtt_measurement = 2 * path_x->smoothed_rtt;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_rtt_measurement,
            &ack_state, simulated_time);

        if (path_x->cwin == 0) {
            DBG_PRINTF("%s", "c4 cwin is 0 after a delay signal in the seeded Initial");
            ret = -1;
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* In the seeded Initial, a single delay sample must not drop the seed, but delays over eras without
 * growth must, without keeping the whole seed or stalling the sender. */
int c4_seed_backoff_test(void)
{
    int ret = 0;
    uint64_t state = 0;
    uint64_t param = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    uint64_t seeded_bdp = 200000;
    picoquic_per_ack_state_t ack_state = { 0 };

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];

        picoquic_set_congestion_algorithm(cnx, c4_algorithm);
        cnx->cnx_state = picoquic_state_ready;

        ack_state.nb_bytes_acknowledged = seeded_bdp;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_seed_cwin,
            &ack_state, simulated_time);

        memset(&ack_state, 0, sizeof(ack_state));
        c4_review_test_send(cnx, 1, 1);
        ack_state.rtt_measurement = 2 * path_x->smoothed_rtt;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_rtt_measurement,
            &ack_state, simulated_time);
        cnx->congestion_alg->alg_observe(path_x, &state, &param);
        if (state != 0 || path_x->cwin < seeded_bdp) {
            DBG_PRINTF("c4 dropped the seed after a single delay sample, cwin %" PRIu64, path_x->cwin);
            ret = -1;
        }
        for (int i = 0; ret == 0 && i < 10 && state == 0; i++) {
            /* Each era delivers a quarter of the seed rate, with delays */
            c4_review_test_send(cnx, 1, 1);
            c4_test_rate_sample(cnx, PICOQUIC_RATE_FROM_BYTES(seeded_bdp, path_x->smoothed_rtt) / 4, simulated_time);
            cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_rtt_measurement,
                &ack_state, simulated_time);
            cnx->congestion_alg->alg_observe(path_x, &state, &param);
        }

        if (ret == 0 && (state == 0 || path_x->cwin < PICOQUIC_CWIN_MINIMUM || path_x->cwin > (3 * seeded_bdp) / 4 ||
            path_x->pacing.packet_time_microsec > path_x->smoothed_rtt / 2)) {
            DBG_PRINTF("c4 cwin is %" PRIu64 ", packet time %" PRIu64 " us after delays in the seeded Initial, seed %" PRIu64,
                path_x->cwin, path_x->pacing.packet_time_microsec, seeded_bdp);
            ret = -1;
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* A slow C4 flow gets small ACKs: 2 CE marks among 4 packets must not count as a 50% marking rate and cut the rate */
int c4_ecn_small_ack_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    picoquic_per_ack_state_t ack_state = { 0 };

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];
        uint64_t state = 0;
        uint64_t param = 0;
        uint64_t state_before = 0;

        picoquic_set_congestion_algorithm(cnx, c4_algorithm);
        cnx->cnx_state = picoquic_state_ready;
        ack_state.nb_bytes_acknowledged = 200000;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_seed_cwin,
            &ack_state, simulated_time);
        c4_test_rate_sample(cnx, PICOQUIC_RATE_FROM_BYTES(200000, path_x->smoothed_rtt), simulated_time);
        pkt_ctx->highest_acknowledged = 1000;
        memset(&ack_state, 0, sizeof(ack_state));
        /* Era ends without growth in the seeded Initial, then one in recovery: C4 is cruising */
        for (int i = 0; i < 10 && state_before != 2; i++) {
            simulated_time += 20000;
            cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement,
                &ack_state, simulated_time);
            cnx->congestion_alg->alg_observe(path_x, &state_before, &param);
        }
        path_x->ecn_ect1_total_remote += 2;
        path_x->ecn_ce_total_remote += 2;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_ecn_ec,
            &ack_state, simulated_time);
        cnx->congestion_alg->alg_observe(path_x, &state, &param);
        /* A congestion signal moves C4 from cruising (2) to recovery (1) */
        if (state_before != 2 || state != 2) {
            DBG_PRINTF("c4 state %" PRIu64 " -> %" PRIu64 " on 2 CE marks among 4 packets, expected cruising (2) throughout",
                state_before, state);
            ret = -1;
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

static uint64_t c4_review_test_state(picoquic_cnx_t* cnx)
{
    uint64_t state = 0;
    uint64_t param = 0;

    cnx->congestion_alg->alg_observe(cnx->path[0], &state, &param);
    return state;
}

static void c4_review_test_notify(picoquic_cnx_t* cnx, picoquic_congestion_notification_t notification,
    uint64_t lost_packet_number, uint64_t* simulated_time)
{
    picoquic_per_ack_state_t ack_state = { 0 };

    ack_state.lost_packet_number = lost_packet_number;
    *simulated_time += 1000;
    cnx->congestion_alg->alg_notify(cnx, cnx->path[0], notification, &ack_state, *simulated_time);
}

/* Seed C4 and end eras until it is cruising (2), then end one more era so that all sent packets are acked */
static int c4_review_test_start(picoquic_quic_t** quic, picoquic_cnx_t** cnx, uint64_t* simulated_time)
{
    int ret = picoquic_test_set_minimal_cnx_with_time(quic, cnx, simulated_time);

    if (ret == 0) {
        picoquic_per_ack_state_t ack_state = { 0 };
        picoquic_packet_context_t* pkt_ctx = &(*cnx)->pkt_ctx[picoquic_packet_context_application];

        picoquic_set_congestion_algorithm(*cnx, c4_algorithm);
        (*cnx)->cnx_state = picoquic_state_ready;
        ack_state.nb_bytes_acknowledged = 100000;
        (*cnx)->congestion_alg->alg_notify(*cnx, (*cnx)->path[0], picoquic_congestion_notification_seed_cwin,
            &ack_state, *simulated_time);
        c4_test_rate_sample(*cnx, PICOQUIC_RATE_FROM_BYTES(100000, (*cnx)->path[0]->smoothed_rtt), *simulated_time);
        /* As in c4_ecn_small_ack_test: nothing sent, the eras end without growth */
        pkt_ctx->highest_acknowledged = 1000;
        for (int i = 0; i < 10 && c4_review_test_state(*cnx) != 2; i++) {
            c4_review_test_notify(*cnx, picoquic_congestion_notification_acknowledgement, 0, simulated_time);
        }
        pkt_ctx->send_sequence = pkt_ctx->highest_acknowledged + 1;
        c4_review_test_notify(*cnx, picoquic_congestion_notification_acknowledgement, 0, simulated_time);
        if (c4_review_test_state(*cnx) != 2) {
            DBG_PRINTF("c4 state %" PRIu64 ", expected cruising (2)", c4_review_test_state(*cnx));
            ret = -1;
        }
    }
    return ret;
}

static void c4_review_seed_rate(picoquic_cnx_t* cnx, uint64_t time)
{
    picoquic_path_t* path_x = cnx->path[0];
    picoquic_per_ack_state_t ack = { 0 };

    ack.rtt_measurement = 20000;
    ack.nb_bytes_delivered_since_packet_sent = 100000;
    path_x->bandwidth_estimate = 5000000;
    path_x->rtt_sample = 20000;
    path_x->rtt_init_time = time;
    path_x->smoothed_rtt = 20000;
    path_x->rtt_min = 20000;
    path_x->rtt_variant = 5000;
    cnx->congestion_alg->alg_notify(cnx, path_x,
        picoquic_congestion_notification_acknowledgement, &ack, time);
}

static int c4_review_queue_packets(picoquic_cnx_t* cnx, int count, uint64_t sent_time)
{
    picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];

    for (int i = 0; i < count; i++) {
        picoquic_packet_t* packet = picoquic_create_packet(cnx->quic);
        if (packet == NULL) {
            return -1;
        }
        packet->ptype = picoquic_packet_1rtt_protected;
        packet->pc = picoquic_packet_context_application;
        packet->sequence_number = pkt_ctx->send_sequence++;
        packet->length = 40;
        packet->bytes[0] = picoquic_frame_type_ping;
        memset(packet->bytes + 1, picoquic_frame_type_padding, packet->length - 1);
        packet->send_time = sent_time + i * 100;
        packet->send_path = cnx->path[0];
        packet->is_evaluated = 1;
        packet->is_ack_eliciting = 1;
        picoquic_queue_for_retransmit(cnx, cnx->path[0], packet, packet->length, packet->send_time);
    }
    return 0;
}

static int c4_review_ecn_ack(picoquic_cnx_t* cnx, uint64_t first, uint8_t count, uint8_t ce, uint64_t time)
{
    uint64_t largest = first + count - 1;
    uint8_t frame[] = { picoquic_frame_type_ack_ecn, 0x40 | (uint8_t)(largest >> 8), (uint8_t)largest,
        0, 0, count - 1, 0, count - ce, ce };

    int ret = picoquic_decode_ack_frame(cnx, frame, frame + sizeof(frame), time,
        picoquic_epoch_1rtt, 1, 0, NULL) == frame + sizeof(frame) ? 0 : -1;
    if (ret != 0) {
        DBG_PRINTF("ACK_ECN decode failed: first %" PRIu64 ", count %u, CE %u", first, count, ce);
    }
    return ret;
}

/* A clean ACK completing an ECN sample must not apply a second cut after exiting recovery. */
int c4_ecn_recovery_ack_test(void)
{
    int ret = 0;
    uint64_t expected_rate = 0;

    for (int split = 0; split < 2 && ret == 0; split++) {
        picoquic_quic_t* quic = NULL;
        picoquic_cnx_t* cnx = NULL;
        uint64_t time = 0;

        ret = c4_review_test_start(&quic, &cnx, &time);
        if (ret == 0) {
            picoquic_path_t* path_x = cnx->path[0];
            picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];

            c4_review_seed_rate(cnx, ++time);
            c4_review_test_send(cnx, 64, 1);
            c4_review_test_notify(cnx, picoquic_congestion_notification_acknowledgement, 0, &time);
            time += 100000;
            uint64_t first = pkt_ctx->send_sequence;

            ret = c4_review_queue_packets(cnx, 26, time);
            if (ret == 0) {
                ret = c4_review_ecn_ack(cnx, first + 2, 16, 0, time + 21700);
            }
            if (ret == 0 && c4_review_test_state(cnx) != 1) {
                ret = -1;
            }
            uint64_t recovery_rate = path_x->pacing.rate;
            if (ret == 0) {
                ret = c4_review_queue_packets(cnx, 8, time + 22000);
            }
            if (ret == 0 && split) {
                ret = c4_review_ecn_ack(cnx, first + 2, 24, 8, time + 22500);
            }
            if (ret == 0) {
                ret = c4_review_ecn_ack(cnx, first + 2, 32, 8, time + 42700);
            }
            if (ret == 0) {
                uint64_t rate = path_x->pacing.rate;
                /* One CE response changes recovery pacing from 960/1024 to 896/1024. */
                if (c4_review_test_state(cnx) != 1 || rate != recovery_rate * 14 / 15) {
                    DBG_PRINTF("ECN recovery pacing: before CE %" PRIu64 ", final %" PRIu64,
                        recovery_rate, rate);
                    ret = -1;
                }
                else if (split == 0) {
                    expected_rate = rate;
                }
                else if (rate != expected_rate) {
                    DBG_PRINTF("ECN recovery pacing: one ACK %" PRIu64 ", split ACKs %" PRIu64,
                        expected_rate, rate);
                    ret = -1;
                }
            }
        }
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/* Old CE marks must not be replayed into C4 after a path reset and restoration. */
int c4_ecn_reset_baseline_test(void)
{
    int ret = 0;

    for (int late_feedback = 0; late_feedback < 2 && ret == 0; late_feedback++) {
        picoquic_quic_t* quic = NULL;
        picoquic_cnx_t* cnx = NULL;
        uint64_t time = 0;

        ret = c4_review_test_start(&quic, &cnx, &time);
        if (ret == 0) {
            picoquic_path_t* path_x = cnx->path[0];
            picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];
            uint64_t first = pkt_ctx->send_sequence;
            time += 100000;
            c4_review_seed_rate(cnx, time);
            ret = c4_review_queue_packets(cnx, 16, time);
            if (ret == 0 && !late_feedback) {
                ret = c4_review_ecn_ack(cnx, first, 16, 16, time + 20000);
            }
            if (ret == 0) {
                picoquic_reset_path_congestion(cnx, path_x, time + 21000);
                picoquic_spurious_path_congestion(cnx, path_x, time + 22000);
                if (c4_review_test_state(cnx) != 2) {
                    DBG_PRINTF("C4 state after restored path: %" PRIu64, c4_review_test_state(cnx));
                    ret = -1;
                }
            }
            if (ret == 0 && late_feedback) {
                ret = c4_review_ecn_ack(cnx, first, 16, 16, time + 23000);
            }
            if (ret == 0) {
                ret = c4_review_queue_packets(cnx, 2, time + 24000);
            }
            if (ret == 0) {
                uint64_t before = path_x->pacing.rate;
                ret = c4_review_ecn_ack(cnx, first, 17, 16, time + 44000);
                if (ret == 0 && (c4_review_test_state(cnx) != 2 || path_x->pacing.rate != before)) {
                    DBG_PRINTF("Old ECN feedback %s reset: pacing %" PRIu64 " -> %" PRIu64 ", C4 state %" PRIu64,
                        late_feedback ? "after" : "before", before, path_x->pacing.rate, c4_review_test_state(cnx));
                    ret = -1;
                }
            }
        }
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/* ECN marks on a packet ACKed in a gap must reach the same path as one contiguous ACK. */
int c4_ecn_reordered_ack_test(void)
{
    int ret = 0;
    uint64_t expected_rate = 0;

    for (int gap = 0; gap < 2 && ret == 0; gap++) {
        picoquic_quic_t* quic = NULL;
        picoquic_cnx_t* cnx = NULL;
        uint64_t time = 0;

        ret = c4_review_test_start(&quic, &cnx, &time);
        if (ret == 0) {
            picoquic_path_t* path_x = cnx->path[0];
            uint64_t first = cnx->pkt_ctx[picoquic_packet_context_application].send_sequence;
            uint64_t last = first + 15;

            time += 100000;
            c4_review_seed_rate(cnx, time);
            ret = c4_review_queue_packets(cnx, 16, time);
            if (ret == 0 && gap) {
                uint8_t frame[] = { picoquic_frame_type_ack_ecn, 0x40 | (uint8_t)(last >> 8), (uint8_t)last,
                    0, 1, 0, 0, 13, 0, 8, 7 };
                ret = picoquic_decode_ack_frame(cnx, frame, frame + sizeof(frame), time + 21500,
                    picoquic_epoch_1rtt, 1, 0, NULL) == frame + sizeof(frame) ? 0 : -1;
            }
            if (ret == 0) {
                ret = c4_review_ecn_ack(cnx, first, 16, 8, time + 21600);
            }
            if (ret == 0) {
                uint64_t rate = path_x->pacing.rate;
                if (!gap) {
                    expected_rate = rate;
                }
                if (c4_review_test_state(cnx) != 1 || rate != expected_rate || path_x->ecn_ce_total_remote != 8) {
                    DBG_PRINTF("ECN gap %d: state %" PRIu64 ", pacing %" PRIu64 "/%" PRIu64 ", CE %" PRIu64,
                        gap, c4_review_test_state(cnx), rate, expected_rate, path_x->ecn_ce_total_remote);
                    ret = -1;
                }
            }
        }
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/* A CE report below the sample minimum must not cause a second back-off. */
int c4_ecn_incomplete_sample_test(void)
{
    int ret = 0;
    uint64_t expected_rate = 0;

    for (int split = 0; split < 2 && ret == 0; split++) {
        picoquic_quic_t* quic = NULL;
        picoquic_cnx_t* cnx = NULL;
        uint64_t time = 0;

        ret = c4_review_test_start(&quic, &cnx, &time);
        if (ret == 0) {
            picoquic_path_t* path_x = cnx->path[0];
            c4_review_seed_rate(cnx, ++time);
            c4_review_test_send(cnx, 18, 0);
            path_x->ecn_ce_total_remote = split ? 8 : 9;
            path_x->ecn_ect1_total_remote = split ? 8 : 9;
            c4_review_test_notify(cnx, picoquic_congestion_notification_ecn_ec, 0, &time);
            if (split) {
                path_x->ecn_ce_total_remote++;
                path_x->ecn_ect1_total_remote++;
                c4_review_test_notify(cnx, picoquic_congestion_notification_ecn_ec, 0, &time);
            }
            if (c4_review_test_state(cnx) != 1) {
                ret = -1;
            }
            else if (!split) {
                expected_rate = path_x->pacing.rate;
            }
            else if (path_x->pacing.rate != expected_rate) {
                DBG_PRINTF("ECN pacing: one report %" PRIu64 ", split reports %" PRIu64,
                    expected_rate, path_x->pacing.rate);
                ret = -1;
            }
        }
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/* C4 sends ECT(0), so a single CE mark gets the same reaction as a loss (RFC 3168) */
int c4_ecn_ect0_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t time = 0;

    if (c4_review_test_start(&quic, &cnx, &time) != 0) {
        ret = -1;
    }
    else if (cnx->congestion_alg->ecn_mark != PICOQUIC_ECN_ECT_0) {
        DBG_PRINTF("C4 ECN mark %d, expected ECT(0)", cnx->congestion_alg->ecn_mark);
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        uint64_t rate_before = 0;

        c4_review_seed_rate(cnx, ++time);
        rate_before = path_x->pacing.rate;
        c4_review_test_send(cnx, 16, 0);
        path_x->ecn_ce_total_remote += 1;
        path_x->ecn_ect0_total_remote += 15;
        c4_review_test_notify(cnx, picoquic_congestion_notification_ecn_ec, 0, &time);
        if (c4_review_test_state(cnx) != 1 || path_x->pacing.rate >= rate_before * 15 / 16) {
            DBG_PRINTF("After one CE in 16: state %" PRIu64 ", pacing %" PRIu64 " -> %" PRIu64,
                c4_review_test_state(cnx), rate_before, path_x->pacing.rate);
            ret = -1;
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* The same ECN feedback must cause the same reaction, whether reported in one ACK or split, the clean ACK completing the sample */
int c4_ecn_split_ack_test(void)
{
    int ret = 0;

    for (int variant = 0; ret == 0 && variant < 3; variant++) {
        picoquic_quic_t* quic = NULL;
        picoquic_cnx_t* cnx = NULL;
        uint64_t simulated_time = 0;
        /* One ACK and split ACKs report 8 CE among 16 packets, the clean sample reports none */
        uint64_t expected = (variant == 2) ? 2 : 1;

        if (c4_review_test_start(&quic, &cnx, &simulated_time) != 0) {
            ret = -1;
        }
        else {
            c4_review_test_send(cnx, 16, 0);
            if (variant == 0) {
                cnx->path[0]->ecn_ce_total_remote += 8;
                cnx->path[0]->ecn_ect1_total_remote += 8;
                c4_review_test_notify(cnx, picoquic_congestion_notification_ecn_ec, 0, &simulated_time);
            }
            else if (variant == 1) {
                cnx->path[0]->ecn_ce_total_remote += 8;
                c4_review_test_notify(cnx, picoquic_congestion_notification_ecn_ec, 0, &simulated_time);
                cnx->path[0]->ecn_ect1_total_remote += 8;
                c4_review_test_notify(cnx, picoquic_congestion_notification_acknowledgement, 0, &simulated_time);
            }
            else {
                cnx->path[0]->ecn_ect1_total_remote += 16;
                c4_review_test_notify(cnx, picoquic_congestion_notification_acknowledgement, 0, &simulated_time);
            }
            if (c4_review_test_state(cnx) != expected) {
                DBG_PRINTF("Variant %d: c4 state %" PRIu64 ", expected %" PRIu64, variant, c4_review_test_state(cnx), expected);
                ret = -1;
            }
        }
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }

    return ret;
}

/* CE marks received in recovery, too few to complete a sample, must not cause a cut after recovery or persistent congestion */
int c4_ecn_partial_sample_test(void)
{
    int ret = 0;

    for (int variant = 0; ret == 0 && variant < 2; variant++) {
        picoquic_quic_t* quic = NULL;
        picoquic_cnx_t* cnx = NULL;
        uint64_t simulated_time = 0;

        if (c4_review_test_start(&quic, &cnx, &simulated_time) != 0) {
            ret = -1;
        }
        else {
            picoquic_path_t* path_x = cnx->path[0];
            uint64_t state_before = 0;

            /* Enter recovery on a CE marking rate of 50% */
            c4_review_seed_rate(cnx, ++simulated_time);
            c4_review_test_send(cnx, 16, 0);
            path_x->ecn_ce_total_remote += 8;
            path_x->ecn_ect1_total_remote += 8;
            c4_review_test_notify(cnx, picoquic_congestion_notification_ecn_ec, 0, &simulated_time);
            if (c4_review_test_state(cnx) != 1) {
                DBG_PRINTF("Variant %d: no recovery on CE marks", variant);
                ret = -1;
            }
            /* Partial sample: 8 CE marks, then end recovery */
            c4_review_test_send(cnx, 128, 1);
            path_x->ecn_ce_total_remote += 8;
            c4_review_test_notify(cnx, picoquic_congestion_notification_ecn_ec, 0, &simulated_time);
            c4_review_test_notify(cnx, (variant == 0) ? picoquic_congestion_notification_acknowledgement :
                picoquic_congestion_notification_persistent_congestion, 0, &simulated_time);
            state_before = c4_review_test_state(cnx);
            /* 8 clean packets complete the old sample, but the era does not end */
            c4_review_test_send(cnx, 16, 0);
            path_x->ecn_ect1_total_remote += 8;
            c4_review_test_notify(cnx, picoquic_congestion_notification_acknowledgement, 0, &simulated_time);
            if (ret == 0 && (state_before == 1 || c4_review_test_state(cnx) != state_before)) {
                DBG_PRINTF("Variant %d: c4 state %" PRIu64 " -> %" PRIu64 " on a clean ACK", variant,
                    state_before, c4_review_test_state(cnx));
                ret = -1;
            }
        }
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }

    return ret;
}

/* An audio flow exits Initial after losses: the max RTT must not exceed the measured RTT, pacing must allow 2 packets per RTT */
int c4_app_limited_exit_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    const uint64_t rtt = 100000;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];
        picoquic_per_ack_state_t ack_state = { 0 };
        uint64_t state = 0;
        uint64_t max_rtt = 0;

        picoquic_set_congestion_algorithm(cnx, c4_algorithm);
        cnx->cnx_state = picoquic_state_ready;
        path_x->smoothed_rtt = rtt;
        path_x->rtt_min = rtt;
        path_x->bandwidth_estimate = 16500;
        ack_state.rtt_measurement = rtt;
        ack_state.nb_bytes_acknowledged = 100;
        ack_state.nb_bytes_delivered_since_packet_sent = 500;
        /* One packet of 100 bytes every 20 ms, 5 packets in flight */
        pkt_ctx->send_sequence = 5;
        for (int i = 0; i < 200; i++) {
            simulated_time += 20000;
            pkt_ctx->highest_acknowledged = pkt_ctx->send_sequence - 5;
            c4_review_test_send(cnx, 1, 0);
            cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_rtt_measurement, &ack_state, simulated_time);
            cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement, &ack_state, simulated_time);
        }
        if (c4_review_test_state(cnx) != 0) {
            DBG_PRINTF("c4 state %" PRIu64 " before losses, expected initial (0)", c4_review_test_state(cnx));
            ret = -1;
        }
        else {
            c4_review_test_notify(cnx, picoquic_congestion_notification_repeat, pkt_ctx->send_sequence - 3, &simulated_time);
            c4_review_test_notify(cnx, picoquic_congestion_notification_repeat, pkt_ctx->send_sequence - 2, &simulated_time);
            /* The next ACK applies the new pacing rate */
            c4_review_test_notify(cnx, picoquic_congestion_notification_acknowledgement, 0, &simulated_time);
            cnx->congestion_alg->alg_observe(path_x, &state, &max_rtt);
            if (state != 1 || max_rtt > rtt || path_x->pacing.rate < (PICOQUIC_CWIN_MINIMUM * 1000000ull) / rtt) {
                DBG_PRINTF("After losses, c4 state %" PRIu64 ", max RTT %" PRIu64 ", pacing rate %" PRIu64, state, max_rtt, path_x->pacing.rate);
                ret = -1;
            }
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* Reentering Initial at 500 kB/s after a capacity drop: ignore the old peak rate, but use the peaks measured later */
int c4_stale_peak_rate_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;

    if (c4_review_test_start(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        picoquic_per_ack_state_t ack_state = { 0 };

        /* Measure the rate and the min RTT */
        path_x->bandwidth_estimate = 500000;
        path_x->rtt_sample = 20000;
        path_x->smoothed_rtt = 20000;
        ack_state.rtt_measurement = 20000;
        ack_state.nb_bytes_delivered_since_packet_sent = 10000;
        simulated_time += 1000;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_rtt_measurement, &ack_state, simulated_time);
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement, &ack_state, simulated_time);

        /* Over a second after leaving Initial, high jitter causes C4 to reenter it */
        path_x->peak_bandwidth_estimate = 10000000;
        path_x->rtt_sample = 200000;
        simulated_time += 1100000;
        for (int i = 0; i < 10 && c4_review_test_state(cnx) != 0; i++) {
            c4_review_test_send(cnx, 64, 1);
            c4_review_test_notify(cnx, picoquic_congestion_notification_acknowledgement, 0, &simulated_time);
        }
        if (c4_review_test_state(cnx) != 0) {
            DBG_PRINTF("c4 state %" PRIu64 ", expected initial (0)", c4_review_test_state(cnx));
            ret = -1;
        }
        else {
            /* In Initial, C4 paces at twice the nominal rate */
            c4_review_test_notify(cnx, picoquic_congestion_notification_acknowledgement, 0, &simulated_time);
            if (path_x->pacing.rate != 1000000) {
                DBG_PRINTF("Pacing rate %" PRIu64 " with an old peak, expected 1000000", path_x->pacing.rate);
                ret = -1;
            }
            /* C4 paces at the average of that rate and the new peak */
            path_x->peak_bandwidth_estimate = 3000000;
            c4_review_test_notify(cnx, picoquic_congestion_notification_acknowledgement, 0, &simulated_time);
            if (path_x->pacing.rate != 2000000) {
                DBG_PRINTF("Pacing rate %" PRIu64 " with a new peak, expected 2000000", path_x->pacing.rate);
                ret = -1;
            }
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* Losses of packets sent during recovery, reported after recovery ends, must not cause a second cut */
int c4_recovery_loss_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;

    if (c4_review_test_start(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];
        uint64_t recovery_start = 0;
        uint64_t state_after = 0;

        /* Enter recovery on a CE marking rate of 50% */
        c4_review_test_send(cnx, 16, 0);
        cnx->path[0]->ecn_ce_total_remote += 8;
        cnx->path[0]->ecn_ect1_total_remote += 8;
        c4_review_test_notify(cnx, picoquic_congestion_notification_ecn_ec, 0, &simulated_time);
        recovery_start = pkt_ctx->send_sequence;
        /* Send 128 packets in recovery; acking them ends it */
        c4_review_test_send(cnx, 128, 1);
        c4_review_test_notify(cnx, picoquic_congestion_notification_acknowledgement, 0, &simulated_time);
        state_after = c4_review_test_state(cnx);
        if (state_after == 1) {
            DBG_PRINTF("%s", "c4 still in recovery after acking the recovery flight");
            ret = -1;
        }
        else {
            /* Two losses from that flight are reported, no packet sent since */
            c4_review_test_notify(cnx, picoquic_congestion_notification_repeat, recovery_start + 10, &simulated_time);
            c4_review_test_notify(cnx, picoquic_congestion_notification_repeat, recovery_start + 11, &simulated_time);
            if (c4_review_test_state(cnx) != state_after) {
                DBG_PRINTF("c4 state %" PRIu64 " -> %" PRIu64 " on losses from the recovery flight",
                    state_after, c4_review_test_state(cnx));
                ret = -1;
            }
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* Acknowledge all packets up to the specified number with that RTT, return the nominal max RTT */
static uint64_t c4_push_rtt_test_ack(picoquic_cnx_t* cnx, uint64_t acked, uint64_t rtt, uint64_t* simulated_time)
{
    uint64_t state = 0;
    uint64_t nominal_max_rtt = 0;
    picoquic_per_ack_state_t ack_state = { 0 };

    cnx->pkt_ctx[picoquic_packet_context_application].highest_acknowledged = acked;
    cnx->path[0]->rtt_sample = rtt;
    ack_state.rtt_measurement = rtt;
    /* Let C4 consider the bandwidth estimate, which is zero unless the test sets it */
    ack_state.nb_bytes_delivered_since_packet_sent = 1;
    *simulated_time += 1000;
    cnx->congestion_alg->alg_notify(cnx, cnx->path[0], picoquic_congestion_notification_rtt_measurement, &ack_state, *simulated_time);
    cnx->congestion_alg->alg_notify(cnx, cnx->path[0], picoquic_congestion_notification_acknowledgement, &ack_state, *simulated_time);
    cnx->congestion_alg->alg_observe(cnx->path[0], &state, &nominal_max_rtt);
    return nominal_max_rtt;
}

/* Send 8 packets and acknowledge them 10 ms later, with that rate and RTT, return the pacing rate */
static uint64_t c4_capacity_drop_test_ack(picoquic_cnx_t* cnx, uint64_t rate, uint64_t rtt, uint64_t in_transit, uint64_t* simulated_time)
{
    c4_review_test_send(cnx, 8, 1);
    cnx->path[0]->bandwidth_estimate = rate;
    cnx->path[0]->smoothed_rtt = rtt;
    cnx->path[0]->bytes_in_transit = in_transit;
    *simulated_time += 9000;
    (void)c4_push_rtt_test_ack(cnx, cnx->pkt_ctx[picoquic_packet_context_application].highest_acknowledged, rtt, simulated_time);
    return cnx->path[0]->pacing.rate;
}

typedef enum {
    c4_capacity_drop_jitter = 0,
    c4_capacity_drop_slower,
    c4_capacity_drop_longer,
    c4_capacity_drop_max
} c4_capacity_drop_enum;

/* The path was at 10 Mb/s, 50 ms. Depending on the case, one ACK out of 3 is late, or the link becomes
 * 10 times slower and a queue builds up, or the path becomes 6 times longer. */
static int c4_capacity_drop_test_one(c4_capacity_drop_enum test_case)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    const uint64_t rate = 1250000;
    const uint64_t in_transit = 200000;

    if (c4_review_test_start(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        uint64_t pacing_rate = 0;
        uint64_t max_rtt_before = 0;
        uint64_t max_rtt = 0;
        uint64_t state = 0;
        int nb_acks = 0;

        for (int i = 0; i < 20 || (i < 40 && c4_review_test_state(cnx) != 2); i++) {
            pacing_rate = c4_capacity_drop_test_ack(cnx, rate, 50000, 0, &simulated_time);
        }
        cnx->congestion_alg->alg_observe(cnx->path[0], &state, &max_rtt_before);
        if (state != 2 || pacing_rate < rate / 2) {
            DBG_PRINTF("c4 state %" PRIu64 ", pacing rate %" PRIu64 " before the event", state, pacing_rate);
            ret = -1;
        }
        if (ret == 0 && test_case == c4_capacity_drop_jitter) {
            for (int i = 0; ret == 0 && i < 60; i++) {
                int is_late = (i % 3 == 0);
                pacing_rate = c4_capacity_drop_test_ack(cnx, (is_late) ? rate / 10 : rate, (is_late) ? 300000 : 50000, in_transit, &simulated_time);
                if (pacing_rate < rate / 2) {
                    DBG_PRINTF("Pacing rate %" PRIu64 " after isolated late ACK", pacing_rate);
                    ret = -1;
                }
            }
        }
        else if (ret == 0) {
            uint64_t low_rate = (test_case == c4_capacity_drop_slower) ? rate / 10 : rate / 6;

            /* React after one max RTT, i.e., between 5 and 8 ACKs */
            while (nb_acks < 20 && pacing_rate > rate / 2) {
                nb_acks++;
                pacing_rate = c4_capacity_drop_test_ack(cnx, low_rate,
                    (test_case == c4_capacity_drop_slower) ? 150000 + 9000 * (uint64_t)nb_acks : 300000, in_transit, &simulated_time);
            }
            cnx->congestion_alg->alg_observe(cnx->path[0], &state, &max_rtt);
            if (nb_acks < 5 || nb_acks > 8 || pacing_rate > low_rate || state != 1 || max_rtt > max_rtt_before) {
                DBG_PRINTF("After %d ACKs, c4 state %" PRIu64 ", pacing rate %" PRIu64 ", max RTT %" PRIu64, nb_acks, state, pacing_rate, max_rtt);
                ret = -1;
            }
            for (int i = 0; ret == 0 && i < 4; i++) {
                /* The queue is drained */
                pacing_rate = c4_capacity_drop_test_ack(cnx, low_rate, (test_case == c4_capacity_drop_slower) ? 55000 : 300000, 0, &simulated_time);
            }
            cnx->congestion_alg->alg_observe(cnx->path[0], &state, &max_rtt);
            if (ret == 0 && ((test_case == c4_capacity_drop_slower) ?
                (pacing_rate > 2 * low_rate || max_rtt > max_rtt_before) : (pacing_rate < rate / 2 || max_rtt < 300000))) {
                DBG_PRINTF("After draining, case %d, pacing rate %" PRIu64 ", max RTT %" PRIu64, (int)test_case, pacing_rate, max_rtt);
                ret = -1;
            }
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* Without losses or CE marks, C4 must follow a capacity drop, but ignore jitter and undo the reaction if the path became longer */
int c4_capacity_drop_test(void)
{
    int ret = 0;

    for (int i = 0; ret == 0 && i < c4_capacity_drop_max; i++) {
        ret = c4_capacity_drop_test_one((c4_capacity_drop_enum)i);
        if (ret != 0) {
            DBG_PRINTF("C4 capacity drop test fails, case %d", i);
        }
    }

    return ret;
}

/* One era at 10 Mb/s, 50 ms. If is_limited, the application limits the sender during that era. Return the pacing rate */
static uint64_t c4_app_limited_test_era(picoquic_cnx_t* cnx, uint64_t rate, uint64_t rtt, uint64_t in_transit, int is_limited, uint64_t* simulated_time)
{
    if (is_limited) {
        cnx->path[0]->last_sender_limited_time = *simulated_time;
    }
    return c4_capacity_drop_test_ack(cnx, rate, rtt, in_transit, simulated_time);
}

/* After an application limited era, C4 paces at 90% of the peak rate if that is much more than the nominal rate.
 * Delay and CE signals suspend that for a few eras, losses do not. Losses with a high delay reduce the peak rate. */
int c4_app_limited_peak_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    const uint64_t rate = 1250000;
    const uint64_t high_peak = 4 * rate;
    const uint64_t low_peak = (8 * rate) / 5; /* 90% of that is less than 1.5 times the nominal rate */

    if (c4_review_test_start(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        uint64_t pacing_rate = 0;
        int nb_acks = 0;
        int nb_low_checks = 0;

        for (int i = 0; i < 20 || (i < 40 && c4_review_test_state(cnx) != 2); i++) {
            pacing_rate = c4_app_limited_test_era(cnx, rate, 50000, 0, 0, &simulated_time);
        }
        for (int i = 0; ret == 0 && i < 40; i++) {
            /* Test all C4 states: each era is limited or not, and the peak is high or low */
            int is_limited = i & 1;
            int is_high = (i >> 1) & 1;

            path_x->peak_bandwidth_estimate = (is_high) ? high_peak : low_peak;
            pacing_rate = c4_app_limited_test_era(cnx, rate, 50000, 0, is_limited, &simulated_time);
            if (c4_review_test_state(cnx) == 0 ||
                ((is_limited && is_high) ?
                    (pacing_rate < (85 * high_peak) / 100 || pacing_rate > (95 * high_peak) / 100 ||
                        path_x->cwin < PICOQUIC_BYTES_FROM_RATE(45000, pacing_rate)) :
                    (pacing_rate > 2 * rate || path_x->cwin > PICOQUIC_BYTES_FROM_RATE(100000, 2 * rate)))) {
                DBG_PRINTF("Era %d, c4 state %" PRIu64 ", pacing rate %" PRIu64 ", cwin %" PRIu64,
                    i, c4_review_test_state(cnx), pacing_rate, path_x->cwin);
                ret = -1;
            }
            if (is_limited && !is_high && c4_review_test_state(cnx) == 2) {
                /* Cruising is not pushing: any increase would come from the peak rate */
                nb_low_checks++;
                if (pacing_rate > (11 * rate) / 10) {
                    DBG_PRINTF("Era %d, pacing rate %" PRIu64 " with low peak", i, pacing_rate);
                    ret = -1;
                }
            }
        }
        if (ret == 0 && nb_low_checks == 0) {
            DBG_PRINTF("%s", "Low peak not tested in cruising");
            ret = -1;
        }
        for (int is_late = 0; ret == 0 && is_late < 2; is_late++) {
            /* 8 losses while cruising, after an ACK with a normal or high delay */
            uint64_t expected_peak = (is_late) ? (3 * high_peak) / 4 : high_peak;
            uint64_t first_lost;

            path_x->peak_bandwidth_estimate = high_peak;
            for (int i = 0; i < 8 || (i < 40 && c4_review_test_state(cnx) != 2); i++) {
                (void)c4_app_limited_test_era(cnx, rate, 50000, 0, 1, &simulated_time);
            }
            (void)c4_app_limited_test_era(cnx, rate, (is_late) ? 90000 : 50000, 0, 1, &simulated_time);
            path_x->last_sender_limited_time = simulated_time;
            c4_review_test_send(cnx, 16, 0);
            first_lost = cnx->pkt_ctx[picoquic_packet_context_application].send_sequence - 16;
            if (c4_review_test_state(cnx) != 2) {
                DBG_PRINTF("C4 state %" PRIu64 " before losses, expected cruising", c4_review_test_state(cnx));
                ret = -1;
            }
            for (uint64_t i = 0; i < 8; i++) {
                c4_review_test_notify(cnx, picoquic_congestion_notification_repeat, first_lost + i, &simulated_time);
            }
            if (path_x->peak_bandwidth_estimate + 1024 < expected_peak || path_x->peak_bandwidth_estimate > expected_peak + 1024) {
                DBG_PRINTF("After losses, delay %s, peak %" PRIu64 ", expected %" PRIu64, (is_late) ? "high" : "normal",
                    path_x->peak_bandwidth_estimate, expected_peak);
                ret = -1;
            }
        }
        path_x->peak_bandwidth_estimate = high_peak;
        for (int with_ce = 0; ret == 0 && with_ce < 2; with_ce++) {
            int nb_eras = 0;

            for (int i = 0; i < 4; i++) {
                (void)c4_app_limited_test_era(cnx, rate, 50000, 0, 1, &simulated_time);
            }
            /* The signal ends the era, which must be application limited too */
            path_x->last_sender_limited_time = simulated_time;
            c4_review_test_send(cnx, 16, 0);
            if (with_ce) {
                path_x->ecn_ce_total_remote += 16;
                c4_review_test_notify(cnx, picoquic_congestion_notification_ecn_ec, 0, &simulated_time);
            }
            else {
                uint64_t first_lost = cnx->pkt_ctx[picoquic_packet_context_application].send_sequence - 16;

                for (uint64_t i = 0; i < 8; i++) {
                    c4_review_test_notify(cnx, picoquic_congestion_notification_repeat, first_lost + i, &simulated_time);
                }
            }
            pacing_rate = path_x->pacing.rate;
            if (c4_review_test_state(cnx) != 1) {
                DBG_PRINTF("C4 state %" PRIu64 " after %s, expected recovery", c4_review_test_state(cnx), (with_ce) ? "CE" : "losses");
                ret = -1;
            }
            while (nb_eras < 10 && pacing_rate < (85 * high_peak) / 100) {
                nb_eras++;
                pacing_rate = c4_app_limited_test_era(cnx, rate, 50000, 0, 1, &simulated_time);
            }
            if ((with_ce) ? (nb_eras < 2 || nb_eras > 3) : (nb_eras != 0)) {
                DBG_PRINTF("After %s, peak rate used again after %d eras", (with_ce) ? "CE" : "losses", nb_eras);
                ret = -1;
            }
        }
        while (ret == 0 && nb_acks < 20 && path_x->peak_bandwidth_estimate > 0) {
            /* Capacity drop: the peak rate is forgotten, even if the application limits the sender */
            nb_acks++;
            pacing_rate = c4_app_limited_test_era(cnx, rate / 10, 150000 + 9000 * (uint64_t)nb_acks, 200000, 1, &simulated_time);
        }
        if (ret == 0 && (path_x->peak_bandwidth_estimate > 0 || pacing_rate > rate / 2)) {
            DBG_PRINTF("After %d ACKs, pacing rate %" PRIu64 ", peak %" PRIu64, nb_acks, pacing_rate, path_x->peak_bandwidth_estimate);
            ret = -1;
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

typedef enum {
    c4_spurious_loss_simple = 0,
    c4_spurious_loss_ce, /* CE marks confirm the congestion */
    c4_spurious_loss_timer /* The spurious losses were found by timer, in addition to the 8 losses */
} c4_spurious_loss_enum;

/* C4 reacts to 8 losses out of 100 packets while cruising. Then, some losses are found spurious. */
static int c4_spurious_loss_test_one(int nb_spurious, c4_spurious_loss_enum test_case, int expect_undo)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;

    if (c4_review_test_start(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        uint64_t first_lost;
        uint64_t state = 0;
        uint64_t max_rtt_before = 0;
        uint64_t max_rtt = 0;
        uint64_t rate_before = path_x->pacing.rate;
        int is_undone;

        /* End a short era, so the losses are not diluted by the packets sent before */
        c4_review_test_send(cnx, 20, 1);
        c4_review_test_notify(cnx, picoquic_congestion_notification_acknowledgement, 0, &simulated_time);
        first_lost = cnx->pkt_ctx[picoquic_packet_context_application].send_sequence;
        cnx->congestion_alg->alg_observe(path_x, &state, &max_rtt_before);
        c4_review_test_send(cnx, 100, 0);
        for (int i = 0; i < 8; i++) {
            c4_review_test_notify(cnx, picoquic_congestion_notification_repeat, first_lost + 10 * (uint64_t)i, &simulated_time);
        }
        if (c4_review_test_state(cnx) != 1 || 10 * path_x->pacing.rate > 9 * rate_before) {
            DBG_PRINTF("After losses, c4 state %" PRIu64 ", pacing rate %" PRIu64 ", was %" PRIu64, c4_review_test_state(cnx), path_x->pacing.rate, rate_before);
            ret = -1;
        }
        if (test_case == c4_spurious_loss_ce) {
            path_x->ecn_ce_total_remote += 16;
            c4_review_test_notify(cnx, picoquic_congestion_notification_ecn_ec, 0, &simulated_time);
        }
        for (int i = 0; i < nb_spurious; i++) {
            uint64_t lost_number = first_lost + 10 * (uint64_t)i;

            if (test_case == c4_spurious_loss_timer) {
                picoquic_per_ack_state_t ack_state = { 0 };

                ack_state.lost_packet_number = lost_number + 1;
                cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_timeout, &ack_state, simulated_time);
                ack_state.is_timer_loss = 1;
                cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_spurious_repeat, &ack_state, simulated_time);
            }
            else {
                c4_review_test_notify(cnx, picoquic_congestion_notification_spurious_repeat, lost_number, &simulated_time);
            }
        }
        cnx->congestion_alg->alg_observe(path_x, &state, &max_rtt);
        /* The pacing rate is still reduced in recovery, but not the nominal rate */
        is_undone = (10 * path_x->pacing.rate > 9 * rate_before && max_rtt == max_rtt_before);
        if (ret == 0 && is_undone != expect_undo) {
            DBG_PRINTF("After %d spurious losses, c4 state %" PRIu64 ", pacing rate %" PRIu64 ", was %" PRIu64, nb_spurious, state, path_x->pacing.rate, rate_before);
            ret = -1;
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* C4 reacts to 8 losses while probing. If all are spurious, the rate samples count again, unless a delay confirms the congestion. */
static int c4_spurious_loss_probe_test(int nb_spurious, int with_delay, int expect_undo)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;

    if (c4_review_test_start(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];
        uint64_t push_first;
        uint64_t max_rtt = 0;
        uint64_t rate;
        int is_undone;

        /* As in c4_push_rtt_test: cruise until C4 enters probing (3) */
        path_x->last_time_acked_data_frame_sent = simulated_time;
        path_x->last_sender_limited_time = 0;
        for (int i = 0; i < 20 && c4_review_test_state(cnx) == 2; i++) {
            c4_review_test_send(cnx, 8, 0);
            max_rtt = c4_push_rtt_test_ack(cnx, pkt_ctx->send_sequence - 5, 50000, &simulated_time);
        }
        if (c4_review_test_state(cnx) != 3) {
            DBG_PRINTF("c4 state %" PRIu64 ", expected probing (3)", c4_review_test_state(cnx));
            ret = -1;
        }
        push_first = pkt_ctx->send_sequence;
        c4_review_test_send(cnx, 100, 0);
        for (int i = 0; i < 8; i++) {
            c4_review_test_notify(cnx, picoquic_congestion_notification_repeat, push_first + 10 * (uint64_t)i, &simulated_time);
        }
        if (with_delay) {
            (void)c4_push_rtt_test_ack(cnx, push_first + 1, max_rtt + 60000, &simulated_time);
        }
        for (int i = 0; i < nb_spurious; i++) {
            c4_review_test_notify(cnx, picoquic_congestion_notification_spurious_repeat, push_first + 10 * (uint64_t)i, &simulated_time);
        }
        rate = path_x->pacing.rate;
        c4_test_rate_sample(cnx, 4 * rate, simulated_time);
        is_undone = (path_x->pacing.rate > 2 * rate);
        if (ret == 0 && (c4_review_test_state(cnx) != 1 || is_undone != expect_undo)) {
            DBG_PRINTF("Probe, %d spurious losses, delay: %d, c4 state %" PRIu64 ", pacing rate %" PRIu64 ", was %" PRIu64,
                nb_spurious, with_delay, c4_review_test_state(cnx), path_x->pacing.rate, rate);
            ret = -1;
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* C4 undoes the reaction to losses if most of the packets were only late, but not if the remaining losses exceed 2% */
int c4_spurious_loss_test(void)
{
    int ret = c4_spurious_loss_test_one(5, c4_spurious_loss_simple, 0);

    if (ret == 0) {
        ret = c4_spurious_loss_test_one(6, c4_spurious_loss_simple, 1);
    }
    if (ret == 0) {
        ret = c4_spurious_loss_test_one(8, c4_spurious_loss_ce, 0);
    }
    if (ret == 0) {
        ret = c4_spurious_loss_test_one(8, c4_spurious_loss_timer, 0);
    }
    if (ret == 0) {
        ret = c4_spurious_loss_probe_test(0, 0, 0);
    }
    if (ret == 0) {
        ret = c4_spurious_loss_probe_test(8, 0, 1);
    }
    if (ret == 0) {
        ret = c4_spurious_loss_probe_test(8, 1, 0);
    }
    return ret;
}

/* A long RTT raises the max RTT if the packet was sent at or below the nominal rate. If the packet was sent
 * in a push, it is a congestion signal, also in recovery. What matters is when the packet was sent, not acked. */
int c4_push_rtt_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;

    if (c4_review_test_start(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];
        uint64_t push_first = 0;
        uint64_t push_end = 0;
        uint64_t max_rtt = 0;
        uint64_t new_max_rtt = 0;

        /* Allow probing: the sender is not limited by the application */
        cnx->path[0]->last_time_acked_data_frame_sent = simulated_time;
        cnx->path[0]->last_sender_limited_time = 0;
        /* Cruise with half of the packets in flight at the end of each era, until C4 enters probing (3) */
        for (int i = 0; i < 20 && c4_review_test_state(cnx) == 2; i++) {
            c4_review_test_send(cnx, 8, 0);
            max_rtt = c4_push_rtt_test_ack(cnx, pkt_ctx->send_sequence - 5, 50000, &simulated_time);
        }
        push_first = pkt_ctx->send_sequence;
        c4_review_test_send(cnx, 8, 0);
        push_end = pkt_ctx->send_sequence;
        /* A long RTT for the last cruise packet is not a congestion signal */
        (void)c4_push_rtt_test_ack(cnx, push_first - 1, max_rtt + 30000, &simulated_time);
        if (c4_review_test_state(cnx) != 3) {
            DBG_PRINTF("c4 state %" PRIu64 " after ACK of cruise packets, expected probing (3)", c4_review_test_state(cnx));
            ret = -1;
        }
        else {
            /* The first probing packet ends the era: the max RTT reflects the cruise packet, not that one */
            new_max_rtt = c4_push_rtt_test_ack(cnx, push_first, max_rtt + 60000, &simulated_time);
            if (c4_review_test_state(cnx) != 1 || new_max_rtt > max_rtt + 30000) {
                DBG_PRINTF("c4 state %" PRIu64 " max RTT %" PRIu64 " after ACK of probing packet, was %" PRIu64,
                    c4_review_test_state(cnx), new_max_rtt, max_rtt);
                ret = -1;
            }
        }
        if (ret == 0) {
            /* In recovery, a long RTT of a pushed packet is a congestion signal: recovery lasts one more era */
            max_rtt = new_max_rtt;
            c4_review_test_send(cnx, 8, 0);
            (void)c4_push_rtt_test_ack(cnx, push_end - 1, max_rtt + 60000, &simulated_time);
            new_max_rtt = c4_push_rtt_test_ack(cnx, push_end, max_rtt - 10000, &simulated_time);
            if (c4_review_test_state(cnx) != 1 || new_max_rtt > max_rtt) {
                DBG_PRINTF("c4 state %" PRIu64 " max RTT %" PRIu64 " after delay signal in recovery, was %" PRIu64,
                    c4_review_test_state(cnx), new_max_rtt, max_rtt);
                ret = -1;
            }
            else {
                c4_review_test_send(cnx, 8, 0);
                new_max_rtt = c4_push_rtt_test_ack(cnx, pkt_ctx->send_sequence - 1, max_rtt - 10000, &simulated_time);
                if (c4_review_test_state(cnx) != 2 || new_max_rtt > max_rtt) {
                    DBG_PRINTF("c4 state %" PRIu64 " max RTT %" PRIu64 " after recovery, was %" PRIu64,
                        c4_review_test_state(cnx), new_max_rtt, max_rtt);
                    ret = -1;
                }
            }
        }
        if (ret == 0) {
            /* For packets sent in recovery, a long RTT raises the max RTT */
            max_rtt = new_max_rtt;
            c4_review_test_send(cnx, 8, 0);
            new_max_rtt = c4_push_rtt_test_ack(cnx, pkt_ctx->send_sequence - 1, max_rtt + 30000, &simulated_time);
            if (c4_review_test_state(cnx) == 1 || new_max_rtt != max_rtt + 30000) {
                DBG_PRINTF("c4 state %" PRIu64 " max RTT %" PRIu64 " after cruising, was %" PRIu64,
                    c4_review_test_state(cnx), new_max_rtt, max_rtt);
                ret = -1;
            }
        }
        if (ret == 0) {
            /* Probe again, this time finding a higher rate: pushing (4) starts right after recovery */
            for (int i = 0; i < 20 && c4_review_test_state(cnx) == 2; i++) {
                c4_review_test_send(cnx, 8, 0);
                (void)c4_push_rtt_test_ack(cnx, pkt_ctx->send_sequence - 5, 50000, &simulated_time);
            }
            push_first = pkt_ctx->send_sequence;
            c4_review_test_send(cnx, 8, 0);
            push_end = pkt_ctx->send_sequence;
            (void)c4_push_rtt_test_ack(cnx, push_first, 50000, &simulated_time);
            c4_review_test_send(cnx, 8, 0);
            cnx->path[0]->bandwidth_estimate = 100000000;
            max_rtt = c4_push_rtt_test_ack(cnx, push_end, 50000, &simulated_time);
            if (c4_review_test_state(cnx) != 4) {
                DBG_PRINTF("c4 state %" PRIu64 " after successful probe, expected pushing (4)", c4_review_test_state(cnx));
                ret = -1;
            }
        }
        if (ret == 0) {
            /* A long RTT for the last recovery packet is not a congestion signal */
            push_first = pkt_ctx->send_sequence;
            c4_review_test_send(cnx, 8, 0);
            push_end = pkt_ctx->send_sequence;
            (void)c4_push_rtt_test_ack(cnx, push_first - 1, max_rtt + 30000, &simulated_time);
            if (c4_review_test_state(cnx) != 4) {
                DBG_PRINTF("c4 state %" PRIu64 " after ACK of recovery packets, expected pushing (4)", c4_review_test_state(cnx));
                ret = -1;
            }
            else {
                /* It raises the max RTT at the end of the first era of the push */
                new_max_rtt = c4_push_rtt_test_ack(cnx, push_first, 50000, &simulated_time);
                if (c4_review_test_state(cnx) != 4 || new_max_rtt != max_rtt + 30000) {
                    DBG_PRINTF("c4 state %" PRIu64 " max RTT %" PRIu64 " after first push era, was %" PRIu64,
                        c4_review_test_state(cnx), new_max_rtt, max_rtt);
                    ret = -1;
                }
            }
        }
        if (ret == 0) {
            /* A long RTT for a packet of that push is a congestion signal, and does not raise the max RTT.
             * The excess is small, so beta is small and the cap of the rate is above the nominal rate. */
            uint64_t threshold = (max_rtt / 16 < 25000) ? max_rtt / 16 : 25000;
            uint64_t rate_before = 0;
            max_rtt = new_max_rtt;
            (void)c4_push_rtt_test_ack(cnx, push_first + 1, max_rtt + threshold + 3000, &simulated_time);
            rate_before = cnx->path[0]->pacing.rate;
            if (c4_review_test_state(cnx) != 1) {
                DBG_PRINTF("c4 state %" PRIu64 " after long RTT of pushed packet, expected recovery (1)", c4_review_test_state(cnx));
                ret = -1;
            }
            else {
                /* After congestion, rate samples count up to the push rate reduced by beta */
                cnx->path[0]->bandwidth_estimate = 1000000000;
                (void)c4_push_rtt_test_ack(cnx, push_first + 2, 50000, &simulated_time);
                if (c4_review_test_state(cnx) != 1 || cnx->path[0]->pacing.rate <= rate_before ||
                    cnx->path[0]->pacing.rate > rate_before + rate_before / 4) {
                    DBG_PRINTF("c4 state %" PRIu64 " pacing rate %" PRIu64 " after a high sample in recovery, was %" PRIu64,
                        c4_review_test_state(cnx), cnx->path[0]->pacing.rate, rate_before);
                    ret = -1;
                }
            }
            if (ret == 0) {
                /* A second signal makes the recovery last one more era */
                c4_review_test_send(cnx, 8, 0);
                (void)c4_push_rtt_test_ack(cnx, push_end - 1, max_rtt + 60000, &simulated_time);
                new_max_rtt = c4_push_rtt_test_ack(cnx, push_end, 50000, &simulated_time);
                c4_review_test_send(cnx, 8, 0);
                new_max_rtt = c4_push_rtt_test_ack(cnx, pkt_ctx->send_sequence - 1, 50000, &simulated_time);
                if (c4_review_test_state(cnx) == 1 || new_max_rtt > max_rtt) {
                    DBG_PRINTF("c4 state %" PRIu64 " max RTT %" PRIu64 " after second recovery, was %" PRIu64,
                        c4_review_test_state(cnx), new_max_rtt, max_rtt);
                    ret = -1;
                }
            }
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* Entering probing keeps the last cruise era in the loss window: 1 loss in 64 cruise packets plus 1 in 8 probe packets is 2.78%, above 2% */
int c4_probe_loss_window_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;

    if (c4_review_test_start(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];

        /* Allow probing: the sender is not limited by the application */
        path_x->last_time_acked_data_frame_sent = simulated_time;
        path_x->last_sender_limited_time = 0;
        /* Cruise eras of 64 packets with one loss each, until C4 enters probing (3) */
        for (int i = 0; i < 10 && c4_review_test_state(cnx) == 2; i++) {
            c4_review_test_send(cnx, 64, 0);
            c4_review_test_notify(cnx, picoquic_congestion_notification_repeat, pkt_ctx->send_sequence - 1, &simulated_time);
            c4_review_test_send(cnx, 0, 1);
            c4_review_test_notify(cnx, picoquic_congestion_notification_acknowledgement, 0, &simulated_time);
        }
        if (c4_review_test_state(cnx) != 3) {
            DBG_PRINTF("c4 state %" PRIu64 ", expected probing (3)", c4_review_test_state(cnx));
            ret = -1;
        }
        else {
            c4_review_test_send(cnx, 8, 0);
            c4_review_test_notify(cnx, picoquic_congestion_notification_repeat, pkt_ctx->send_sequence - 1, &simulated_time);
            if (c4_review_test_state(cnx) != 1) {
                DBG_PRINTF("c4 state %" PRIu64 " after a loss while probing, expected recovery (1)", c4_review_test_state(cnx));
                ret = -1;
            }
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* Feed C4 one RTT sample and one ACK every 5 ms, return the pacing rate as a percentage of the bandwidth */
static uint64_t c4_initial_growth_feed(picoquic_cnx_t* cnx, int nb_acks, uint64_t rate, uint64_t delivered, uint64_t* simulated_time)
{
    picoquic_path_t* path_x = cnx->path[0];
    picoquic_per_ack_state_t ack_state = { 0 };

    path_x->bandwidth_estimate = rate;
    ack_state.nb_bytes_acknowledged = 1000;
    ack_state.nb_bytes_delivered_since_packet_sent = delivered;
    for (int i = 0; i < nb_acks; i++) {
        *simulated_time += 5000;
        /* High delay jitter, which should not matter */
        ack_state.rtt_measurement = ((i & 1) == 0) ? 40000 : 80000;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_rtt_measurement, &ack_state, *simulated_time);
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement, &ack_state, *simulated_time);
    }
    return (100 * path_x->pacing.rate + rate / 2) / rate;
}

/* In Initial, the pacing follows the growth obtained from the push, and lack of growth ends Initial.
 * This only depends on the growth per quarter-RTT interval, not on the eras or on the RTT samples.
 */
int c4_initial_growth_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 1000000;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        uint64_t rate = 500000;
        uint64_t pacing = 0;

        picoquic_set_congestion_algorithm(cnx, c4_algorithm);
        cnx->cnx_state = picoquic_state_ready;
        path_x->smoothed_rtt = 40000;
        path_x->rtt_min = 40000;
        /* An interval lasts 3 ACKs. If the rate doubles every RTT, keep pacing at twice the nominal rate */
        for (int i = 0; ret == 0 && i < 12; i++) {
            rate += rate / 5;
            pacing = c4_initial_growth_feed(cnx, 3, rate, 10000000, &simulated_time);
            if (pacing != 200 || c4_review_test_state(cnx) != 0) {
                DBG_PRINTF("Fast growth, step %d: pacing %" PRIu64 "%%, c4 state %" PRIu64, i, pacing, c4_review_test_state(cnx));
                ret = -1;
            }
        }
        /* If it grows by about half per RTT, slow down but stay in Initial */
        for (int i = 0; ret == 0 && i < 12; i++) {
            rate += rate / 10;
            pacing = c4_initial_growth_feed(cnx, 3, rate, 10000000, &simulated_time);
            if (c4_review_test_state(cnx) != 0) {
                DBG_PRINTF("Slow growth, step %d: c4 state %" PRIu64, i, c4_review_test_state(cnx));
                ret = -1;
            }
        }
        if (ret == 0 && (pacing <= 120 || pacing >= 190)) {
            DBG_PRINTF("Slow growth: pacing %" PRIu64 "%%", pacing);
            ret = -1;
        }
        /* If the application does not send enough to prove anything, stay in Initial */
        if (ret == 0) {
            pacing = c4_initial_growth_feed(cnx, 60, rate, 1000, &simulated_time);
            if (pacing != 113 || c4_review_test_state(cnx) != 0) {
                DBG_PRINTF("App limited: pacing %" PRIu64 "%%, c4 state %" PRIu64, pacing, c4_review_test_state(cnx));
                ret = -1;
            }
        }
        /* If the push is real, exit after 4 intervals without growth, even if an era ends just before the last one */
        for (int i = 0; ret == 0 && i < 3; i++) {
            const int nb_acks[3] = { 8, 1, 1 };
            const uint64_t delivered[3] = { 10000000, 10000000, 1000 };
            uint64_t expected_state = (i == 2) ? 1 : 0;

            if (i == 1) {
                c4_review_test_send(cnx, 10, 1);
            }
            (void)c4_initial_growth_feed(cnx, nb_acks[i], rate, delivered[i], &simulated_time);
            if (c4_review_test_state(cnx) != expected_state) {
                DBG_PRINTF("No growth, step %d: c4 state %" PRIu64 ", expected %" PRIu64, i, c4_review_test_state(cnx), expected_state);
                ret = -1;
            }
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* Send ACKs, 8 per RTT, while the rate grows linearly to rate_end. Each ACK acknowledges a packet sent one RTT before.
 * Return the number of ACKs received before the state changes, nb_max if it does not. */
static int c4_push_growth_test_acks(picoquic_cnx_t* cnx, int nb_max, uint64_t rate_end, uint64_t* simulated_time)
{
    picoquic_path_t* path_x = cnx->path[0];
    picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];
    uint64_t rate_start = path_x->bandwidth_estimate;
    uint64_t state = c4_review_test_state(cnx);
    picoquic_per_ack_state_t ack_state = { 0 };
    int nb_acks = 0;

    ack_state.nb_bytes_acknowledged = 10000;
    ack_state.nb_bytes_delivered_since_packet_sent = 10000000;
    ack_state.rtt_measurement = 40000;
    while (nb_acks < nb_max && c4_review_test_state(cnx) == state) {
        *simulated_time += 5000;
        pkt_ctx->send_sequence++;
        pkt_ctx->highest_acknowledged = pkt_ctx->send_sequence - 8;
        path_x->bandwidth_estimate = rate_start + (rate_end - rate_start) * (nb_acks + 1) / nb_max;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_rtt_measurement, &ack_state, *simulated_time);
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement, &ack_state, *simulated_time);
        nb_acks += (c4_review_test_state(cnx) == state) ? 1 : 0;
    }
    return nb_acks;
}

/* Pushing lasts two RTT. If the growth follows the push, C4 moves to Initial and increases the push progressively.
 * Without growth, it slows down and stops pushing before the end of the second RTT. */
static int c4_push_growth_test_one(int is_growing)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 1000000;

    if (c4_review_test_start(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        uint64_t rate = 1000000;
        int nb_acks = 0;

        cnx->pkt_ctx[picoquic_packet_context_application].send_sequence += 8;
        path_x->smoothed_rtt = 40000;
        path_x->rtt_min = 40000;
        path_x->last_sender_limited_time = 0;
        path_x->last_time_acked_data_frame_sent = simulated_time;
        path_x->bandwidth_estimate = rate;
        /* Cruise, then probe. The rate only grows after the probe, so C4 starts pushing (4) */
        for (int i = 0; i < 20 && c4_review_test_state(cnx) != 4; i++) {
            if (c4_review_test_state(cnx) == 3) {
                rate += rate / 16;
            }
            (void)c4_push_growth_test_acks(cnx, 8, rate, &simulated_time);
        }
        if (c4_review_test_state(cnx) != 4) {
            DBG_PRINTF("c4 state %" PRIu64 ", expected pushing (4)", c4_review_test_state(cnx));
            ret = -1;
        }
        else {
            /* First RTT: no growth yet, which is not a reason to stop */
            rate = path_x->bandwidth_estimate;
            nb_acks = c4_push_growth_test_acks(cnx, 8, rate, &simulated_time);
            if (nb_acks != 8 || path_x->pacing.rate < rate + rate / 5) {
                DBG_PRINTF("Push: state %" PRIu64 " after %d acks, pacing %" PRIu64 ", rate %" PRIu64,
                    c4_review_test_state(cnx), nb_acks, path_x->pacing.rate, rate);
                ret = -1;
            }
        }
        if (ret == 0 && is_growing) {
            /* Half an RTT later, half of the growth is visible: keep pushing */
            (void)c4_push_growth_test_acks(cnx, 4, rate + rate / 8, &simulated_time);
            if (c4_review_test_state(cnx) != 4 || path_x->pacing.rate < (path_x->bandwidth_estimate * 6) / 5) {
                DBG_PRINTF("Growing: state %" PRIu64 ", pacing %" PRIu64 ", rate %" PRIu64,
                    c4_review_test_state(cnx), path_x->pacing.rate, path_x->bandwidth_estimate);
                ret = -1;
            }
            /* At the end of the RTT, move to Initial (0), without pushing at 200% immediately */
            (void)c4_push_growth_test_acks(cnx, 5, rate + rate / 4, &simulated_time);
            for (int i = 0; ret == 0 && i < 3; i++) {
                rate = path_x->bandwidth_estimate;
                if (c4_review_test_state(cnx) != 0 || path_x->pacing.rate < (rate * 6) / 5 || path_x->pacing.rate > (rate * 25) / 16) {
                    DBG_PRINTF("Initial after push: state %" PRIu64 ", pacing %" PRIu64 ", rate %" PRIu64,
                        c4_review_test_state(cnx), path_x->pacing.rate, rate);
                    ret = -1;
                }
                (void)c4_push_growth_test_acks(cnx, 1, rate + rate / 32, &simulated_time);
            }
        }
        else if (ret == 0) {
            nb_acks = c4_push_growth_test_acks(cnx, 8, rate, &simulated_time);
            if (c4_review_test_state(cnx) != 1 || nb_acks < 3 || nb_acks > 6) {
                DBG_PRINTF("No growth: state %" PRIu64 " after %d acks", c4_review_test_state(cnx), nb_acks);
                ret = -1;
            }
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

int c4_push_growth_test(void)
{
    int ret = c4_push_growth_test_one(0);

    if (ret == 0) {
        ret = c4_push_growth_test_one(1);
    }
    return ret;
}

/* An Initial entered from a push starts near the path rate: CE ends it, as losses would */
int c4_push_initial_ce_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 1000000;

    if (c4_review_test_start(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        uint64_t rate = 1000000;

        cnx->pkt_ctx[picoquic_packet_context_application].send_sequence += 8;
        path_x->smoothed_rtt = 40000;
        path_x->rtt_min = 40000;
        path_x->last_sender_limited_time = 0;
        path_x->last_time_acked_data_frame_sent = simulated_time;
        path_x->bandwidth_estimate = rate;
        /* Cruise, probe, then push (4) as in c4_push_growth_test */
        for (int i = 0; i < 20 && c4_review_test_state(cnx) != 4; i++) {
            if (c4_review_test_state(cnx) == 3) {
                rate += rate / 16;
            }
            (void)c4_push_growth_test_acks(cnx, 8, rate, &simulated_time);
        }
        /* The push grows the rate, so C4 moves to Initial (0) */
        rate = path_x->bandwidth_estimate;
        (void)c4_push_growth_test_acks(cnx, 8, rate, &simulated_time);
        (void)c4_push_growth_test_acks(cnx, 4, rate + rate / 8, &simulated_time);
        (void)c4_push_growth_test_acks(cnx, 5, rate + rate / 4, &simulated_time);
        /* Keep growing for more than C4_NB_PACKETS_BEFORE_LOSS acks */
        for (int i = 0; i < 24 && c4_review_test_state(cnx) == 0; i++) {
            rate = path_x->bandwidth_estimate;
            (void)c4_push_growth_test_acks(cnx, 1, rate + rate / 32, &simulated_time);
        }
        if (c4_review_test_state(cnx) != 0) {
            DBG_PRINTF("c4 state %" PRIu64 ", expected Initial after push (0)", c4_review_test_state(cnx));
            ret = -1;
        }
        else {
            /* One CE mark in the next ECN sample */
            c4_review_test_send(cnx, 16, 0);
            path_x->ecn_ce_total_remote += 1;
            path_x->ecn_ect0_total_remote += 15;
            c4_review_test_notify(cnx, picoquic_congestion_notification_ecn_ec, 0, &simulated_time);
            if (c4_review_test_state(cnx) != 1) {
                DBG_PRINTF("c4 state %" PRIu64 " after CE, expected recovery (1)", c4_review_test_state(cnx));
                ret = -1;
            }
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* A push that grows too little for Initial ends in Recovery. With growth, C4 pushes again (4),
 * unless CE marks arrived during that Recovery: then it cruises (2). */
static int c4_push_ce_cruise_test_one(int with_ce)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 1000000;

    if (c4_review_test_start(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        uint64_t rate = 1000000;
        uint64_t expected_state = (with_ce) ? 2 : 4;

        cnx->pkt_ctx[picoquic_packet_context_application].send_sequence += 8;
        path_x->smoothed_rtt = 40000;
        path_x->rtt_min = 40000;
        path_x->last_sender_limited_time = 0;
        path_x->last_time_acked_data_frame_sent = simulated_time;
        path_x->bandwidth_estimate = rate;
        for (int i = 0; i < 20 && c4_review_test_state(cnx) != 4; i++) {
            if (c4_review_test_state(cnx) == 3) {
                rate += rate / 16;
            }
            (void)c4_push_growth_test_acks(cnx, 8, rate, &simulated_time);
        }
        if (c4_review_test_state(cnx) != 4) {
            DBG_PRINTF("c4 state %" PRIu64 ", expected pushing (4)", c4_review_test_state(cnx));
            ret = -1;
        }
        else {
            /* First RTT without growth, then 12.5%: half the push, below the 75% needed for Initial */
            rate = path_x->bandwidth_estimate;
            (void)c4_push_growth_test_acks(cnx, 8, rate, &simulated_time);
            (void)c4_push_growth_test_acks(cnx, 8, rate + rate / 8, &simulated_time);
            if (c4_review_test_state(cnx) != 1) {
                DBG_PRINTF("Push: state %" PRIu64 ", expected recovery (1)", c4_review_test_state(cnx));
                ret = -1;
            }
        }
        if (ret == 0) {
            if (with_ce) {
                /* One sample of 16 packets, half of them CE */
                path_x->ecn_ect1_total_remote += 8;
                path_x->ecn_ce_total_remote += 8;
                cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_ecn_ec, NULL, simulated_time);
            }
            (void)c4_push_growth_test_acks(cnx, 40, path_x->bandwidth_estimate, &simulated_time);
            if (c4_review_test_state(cnx) != expected_state) {
                DBG_PRINTF("After recovery, CE %d: state %" PRIu64 ", expected %" PRIu64,
                    with_ce, c4_review_test_state(cnx), expected_state);
                ret = -1;
            }
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

int c4_push_ce_cruise_test(void)
{
    int ret = c4_push_ce_cruise_test_one(0);

    if (ret == 0) {
        ret = c4_push_ce_cruise_test_one(1);
    }
    return ret;
}

/* Exercise two prague paths that no other test reaches: the per-path sequence numbers used in
 * multipath mode (picoquic_cc_get_sequence_number's alternate branch), and an explicit reset
 * notification (e.g. sent on PMTU blackhole recovery). */
int prague_notify_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    picoquic_per_ack_state_t ack_state = { 0 };

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];

        picoquic_set_congestion_algorithm(cnx, picoquic_prague_algorithm);

        /* Multipath mode: sequence numbers come from the per-path context instead of the connection's. */
        cnx->is_multipath_enabled = 1;

        /* Explicit reset, e.g. sent on PMTU blackhole recovery. */
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_reset,
            &ack_state, simulated_time);
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* picoquic_prague_process_ack's ECN-driven congestion-avoidance path (as opposed to the
 * slow-start path covered by ordinary use) is only reached after a first congestion event moves
 * prague out of slow start. Drive three losses to trigger that (picoquic_cc_hystart_loss_test
 * needs a sustained ~15% smoothed drop rate, which three consecutive losses clears), then feed
 * repeated CE-marked eras to walk the congestion window all the way down to its floor. */
int prague_ecn_recovery_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 10000000;
    picoquic_per_ack_state_t ack_state = { 0 };

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];

        picoquic_set_congestion_algorithm(cnx, picoquic_prague_algorithm);

        for (uint64_t lost = 1; lost <= 3; lost++) {
            ack_state.lost_packet_number = lost;
            cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_repeat,
                &ack_state, simulated_time);
        }

        /* Past this point, prague is in congestion_avoidance. A new era only starts once packets
         * sent after the previous era began have been acked -- i.e. roughly one RTT -- which is
         * what next_sequence > recovery_sequence (picoquic_prague_process_ack) actually tests:
         * this is prague's "ignore repeated congestion signals within the same RTT" guard. So
         * each round below advances send_sequence (packets sent this era) and then
         * highest_acknowledged to match (those packets now acked), simulating one real RTT per
         * era; simply bumping highest_acknowledged without ever moving send_sequence forward
         * would trigger a new era on every single call, defeating that guard. Zero
         * nb_bytes_acknowledged keeps the unrelated per-packet CWND-growth term out of the way. */
        memset(&ack_state, 0, sizeof(ack_state));
        for (int i = 0; i < 15; i++) {
            pkt_ctx->send_sequence += 10;
            pkt_ctx->highest_acknowledged = pkt_ctx->send_sequence;
            path_x->ecn_ce_total_remote += 100;
            cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement,
                &ack_state, simulated_time);
        }

        if (path_x->cwin != PICOQUIC_CWIN_MINIMUM) {
            DBG_PRINTF("prague ECN-driven cwin did not reach the floor, cwin=%" PRIu64, path_x->cwin);
            ret = -1;
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* Alternative Backoff with ECN (ABE, RFC 8511) for Cubic.
 * Put Cubic in congestion avoidance with a known window, then deliver
 * either an ECN-CE notification or a series of losses, and check the
 * multiplicative decrease that was applied for each option string:
 *   NULL:  classic picoquic, 7/8 for both loss and ECN.
 *   "R":   RFC 9438, beta = 0.7 for both loss and ECN.
 *   "A":   ABE, beta_loss = 0.7, beta_ecn = 0.85.
 *   "E80": ABE, beta_loss = 0.7, beta_ecn = 0.80.
 * Also check that ABE is not applied during slow start (RFC 8511 section 4). */
typedef enum {
    cubic_abe_event_ecn = 0,
    cubic_abe_event_loss,
    cubic_abe_event_ecn_slow_start
} cubic_abe_event_t;

static int cubic_abe_test_one(char const* option_string, cubic_abe_event_t event, double expected_beta)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 10000000;
    picoquic_per_ack_state_t ack_state = { 0 };

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];
        uint64_t cwin_before;
        double beta;

        picoquic_set_congestion_algorithm_ex(cnx, picoquic_cubic_algorithm, option_string);
        if (event != cubic_abe_event_ecn_slow_start) {
            /* Seed the window, which moves Cubic to congestion avoidance
             * with W_max = cwin, so fast convergence does not kick in. */
            ack_state.nb_bytes_acknowledged = 100 * path_x->send_mtu;
            cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_seed_cwin,
                &ack_state, simulated_time);
        }
        cwin_before = path_x->cwin;
        pkt_ctx->send_sequence = 1000;
        simulated_time += 1000000;

        if (event == cubic_abe_event_loss) {
            /* Picoquic's Cubic only backs off after repeated losses */
            for (uint64_t lost = 1; lost <= 3; lost++) {
                ack_state.lost_packet_number = lost;
                cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_repeat,
                    &ack_state, simulated_time);
            }
        }
        else {
            ack_state.lost_packet_number = 1;
            cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_ecn_ec,
                &ack_state, simulated_time);
            /* A second CE mark within the same RTT must not reduce the window again. */
            ack_state.lost_packet_number = 2;
            cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_ecn_ec,
                &ack_state, simulated_time);
        }

        beta = (double)path_x->cwin / (double)cwin_before;
        if (beta < expected_beta - 0.005 || beta > expected_beta + 0.005) {
            DBG_PRINTF("Cubic option %s, event %d: cwin %" PRIu64 " -> %" PRIu64 ", beta %f instead of %f",
                (option_string == NULL) ? "NULL" : option_string, (int)event, cwin_before, path_x->cwin,
                beta, expected_beta);
            ret = -1;
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

int cubic_abe_test(void)
{
    struct {
        char const* option_string;
        cubic_abe_event_t event;
        double expected_beta;
    } abe_cases[] = {
        { NULL, cubic_abe_event_ecn, 7.0 / 8.0 },
        { NULL, cubic_abe_event_loss, 7.0 / 8.0 },
        { "R", cubic_abe_event_ecn, 0.7 },
        { "R", cubic_abe_event_loss, 0.7 },
        { "A", cubic_abe_event_ecn, 0.85 },
        { "A", cubic_abe_event_loss, 0.7 },
        { "A", cubic_abe_event_ecn_slow_start, 0.7 },
        { "E80", cubic_abe_event_ecn, 0.8 },
        { "E80", cubic_abe_event_loss, 0.7 }
    };
    int ret = 0;

    for (size_t i = 0; ret == 0 && i < sizeof(abe_cases) / sizeof(abe_cases[0]); i++) {
        ret = cubic_abe_test_one(abe_cases[i].option_string, abe_cases[i].event, abe_cases[i].expected_beta);
    }

    return ret;
}

/* BBR sends ECT(0), so CE marks count as losses (RFC 3168). An ACK reporting
 * CE on more than 2% of packets must put BBR in recovery, cutting cwin to the
 * bytes in transit; 1% must not.
 */
static int bbr_ecn_ce_loss_one(uint64_t nb_ce, int expect_cut)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 10000000;
    picoquic_per_ack_state_t ack_state = { 0 };

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        uint64_t in_transit = 20 * path_x->send_mtu;
        uint64_t cwin_before = 100 * path_x->send_mtu;

        path_x->smoothed_rtt = 20000;
        path_x->rtt_variant = 1000;
        path_x->rtt_min = 20000;
        picoquic_set_congestion_algorithm(cnx, picoquic_bbr_algorithm);
        path_x->cwin = cwin_before;
        path_x->bytes_in_transit = in_transit;
        path_x->ecn_ect0_total_remote += 100 - nb_ce;
        path_x->ecn_ce_total_remote += nb_ce;
        simulated_time += 20000;
        ack_state.nb_bytes_acknowledged = path_x->send_mtu;
        ack_state.inflight_prior = in_transit;
        ack_state.rtt_measurement = 20000;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement,
            &ack_state, simulated_time);

        if ((path_x->cwin <= in_transit + path_x->send_mtu) != expect_cut) {
            DBG_PRINTF("BBR with %" PRIu64 "%% CE, cwin %" PRIu64 " -> %" PRIu64 ", in transit %" PRIu64,
                nb_ce, cwin_before, path_x->cwin, in_transit);
            ret = -1;
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

int bbr_ecn_ce_loss_test(void)
{
    int ret = bbr_ecn_ce_loss_one(10, 1);

    if (ret == 0) {
        ret = bbr_ecn_ce_loss_one(1, 0);
    }

    return ret;
}

/* A CC reset re-initializes BBR on a path whose ECN counters keep their totals: the first ACK
 * after the reset must not count the CE marks reported before it, or BBR cuts cwin on old marks.
 */
int bbr_ecn_ce_reset_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 10000000;
    picoquic_per_ack_state_t ack_state = { 0 };

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        uint64_t in_transit = 20 * path_x->send_mtu;
        uint64_t cwin_before = 100 * path_x->send_mtu;

        path_x->smoothed_rtt = 20000;
        path_x->rtt_variant = 1000;
        path_x->rtt_min = 20000;
        picoquic_set_congestion_algorithm(cnx, picoquic_bbr_algorithm);
        /* History before the reset: 10% CE */
        path_x->ecn_ect0_total_remote += 900;
        path_x->ecn_ce_total_remote += 100;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_reset,
            &ack_state, simulated_time);
        /* First ACK after the reset, without any new CE mark */
        path_x->cwin = cwin_before;
        path_x->bytes_in_transit = in_transit;
        path_x->ecn_ect0_total_remote += 100;
        simulated_time += 20000;
        ack_state.nb_bytes_acknowledged = path_x->send_mtu;
        ack_state.inflight_prior = in_transit;
        ack_state.rtt_measurement = 20000;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement,
            &ack_state, simulated_time);

        if (path_x->cwin <= in_transit + path_x->send_mtu) {
            DBG_PRINTF("BBR cut cwin on CE marks from before the reset, cwin %" PRIu64 " -> %" PRIu64,
                cwin_before, path_x->cwin);
            ret = -1;
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* CE marks and losses add up against the 2% threshold: 2 CE + 2 lost packets cut, either one alone does not */
static int bbr_ecn_ce_mixed_one(uint64_t nb_ce, uint64_t lost_bytes, int expect_cut)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 10000000;
    picoquic_per_ack_state_t ack_state = { 0 };

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        uint64_t in_transit = 20 * path_x->send_mtu;
        uint64_t cwin_before = 100 * path_x->send_mtu;

        path_x->smoothed_rtt = 20000;
        path_x->rtt_variant = 1000;
        path_x->rtt_min = 20000;
        picoquic_set_congestion_algorithm(cnx, picoquic_bbr_algorithm);
        path_x->cwin = cwin_before;
        path_x->bytes_in_transit = in_transit;
        path_x->delivered = 100 * path_x->send_mtu;
        path_x->ecn_ect0_total_remote += 100 - nb_ce;
        path_x->ecn_ce_total_remote += nb_ce;
        simulated_time += 20000;
        ack_state.nb_bytes_acknowledged = path_x->send_mtu;
        ack_state.inflight_prior = in_transit;
        ack_state.rtt_measurement = 20000;
        ack_state.nb_bytes_lost_since_packet_sent = lost_bytes;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement,
            &ack_state, simulated_time);

        if ((path_x->cwin <= in_transit + path_x->send_mtu) != expect_cut) {
            DBG_PRINTF("BBR with %" PRIu64 " CE and %" PRIu64 " bytes lost, cwin %" PRIu64 " -> %" PRIu64 ", expected cut %d",
                nb_ce, lost_bytes, cwin_before, path_x->cwin, expect_cut);
            ret = -1;
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

int bbr_ecn_ce_mixed_test(void)
{
    int ret = bbr_ecn_ce_mixed_one(2, 2 * PICOQUIC_MAX_PACKET_SIZE, 1);

    if (ret == 0) {
        ret = bbr_ecn_ce_mixed_one(2, 0, 0);
    }
    if (ret == 0) {
        ret = bbr_ecn_ce_mixed_one(0, 2 * PICOQUIC_MAX_PACKET_SIZE, 0);
    }
    /* Expected divergence: ECN counts carry no packet size, so 4 marks count as 4 MTU even on 100-byte packets */
    if (ret == 0) {
        ret = bbr_ecn_ce_mixed_one(4, 0, 1);
    }
    if (ret == 0) {
        ret = bbr_ecn_ce_mixed_one(0, 400, 0);
    }

    return ret;
}

/* Report six CE marks within one Startup round in nb_acks ACKs, then end the round; return the BBR state */
static int bbr_ecn_ce_startup_one(uint64_t nb_acks, uint64_t* final_state)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 10000000;
    picoquic_per_ack_state_t ack_state = { 0 };

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];
        uint64_t param = 0;
        uint64_t nb_ce_per_ack = 6 / nb_acks;

        path_x->smoothed_rtt = 20000;
        path_x->rtt_variant = 1000;
        path_x->rtt_min = 20000;
        picoquic_set_congestion_algorithm(cnx, picoquic_bbr_algorithm);
        ack_state.nb_bytes_acknowledged = path_x->send_mtu;
        ack_state.inflight_prior = 100 * path_x->send_mtu;
        ack_state.rtt_measurement = 20000;
        path_x->bytes_in_transit = 100 * path_x->send_mtu;
        /* The first ACK starts a round that ends when packet 100 is acked */
        pkt_ctx->send_sequence = 100;
        pkt_ctx->highest_acknowledged = 0;
        for (uint64_t i = 0; i <= nb_acks + 1; i++) {
            if (i > 0 && i <= nb_acks) {
                /* Packets 1 to 89 are not marked, packets 90 to 95 are */
                pkt_ctx->highest_acknowledged = 89 + i * nb_ce_per_ack;
                path_x->ecn_ect0_total_remote += (i == 1) ? 89 : 0;
                path_x->ecn_ce_total_remote += nb_ce_per_ack;
            }
            else if (i > nb_acks) {
                pkt_ctx->highest_acknowledged = 100;
                path_x->ecn_ect0_total_remote += 5;
            }
            path_x->delivered += path_x->send_mtu;
            simulated_time += 1000;
            cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement,
                &ack_state, simulated_time);
        }
        cnx->congestion_alg->alg_observe(path_x, final_state, &param);
        *final_state &= 0xff;
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* Six adjacent CE marks are not six discontiguous loss ranges: BBR stays in Startup, whether one ACK or six report them */
int bbr_ecn_ce_startup_test(void)
{
    uint64_t state_one_ack = 0;
    uint64_t state_six_acks = 0;
    int ret = bbr_ecn_ce_startup_one(1, &state_one_ack);

    if (ret == 0) {
        ret = bbr_ecn_ce_startup_one(6, &state_six_acks);
    }
    if (ret == 0 && (state_one_ack != 0 || state_six_acks != 0)) {
        DBG_PRINTF("BBR state after 6 CE marks in one round: %" PRIu64 " with one ACK, %" PRIu64 " with six, expected Startup (0)",
            state_one_ack, state_six_acks);
        ret = -1;
    }

    return ret;
}

/* Run 40 ACKs of 50 packets with nb_ce CE marks each in long-RTT Startup, return the BBR state after the first and last ACK */
static int bbr_ecn_ce_long_rtt_one(uint64_t nb_ce, uint64_t* first_state, uint64_t* last_state)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 10000000;
    picoquic_per_ack_state_t ack_state = { 0 };
    const uint64_t rtt = 300000;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        uint64_t state = 0;
        uint64_t param = 0;

        path_x->smoothed_rtt = rtt;
        path_x->rtt_variant = 1000;
        path_x->rtt_min = rtt;
        picoquic_set_congestion_algorithm(cnx, picoquic_bbr_algorithm);
        ack_state.nb_bytes_acknowledged = 50 * path_x->send_mtu;
        ack_state.inflight_prior = 100 * path_x->send_mtu;
        ack_state.rtt_measurement = rtt;
        for (int i = 0; i < 40; i++) {
            path_x->bytes_in_transit = 100 * path_x->send_mtu;
            path_x->ecn_ect0_total_remote += 50 - nb_ce;
            path_x->ecn_ce_total_remote += nb_ce;
            path_x->delivered += 50 * path_x->send_mtu;
            simulated_time += 10000;
            cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement,
                &ack_state, simulated_time);
            cnx->congestion_alg->alg_observe(path_x, &state, &param);
            if (i == 0) {
                *first_state = state & 0xff;
            }
        }
        *last_state = state & 0xff;
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* In long-RTT Startup, an 18% CE rate ends Startup like an 18% loss rate does; no CE keeps it */
int bbr_ecn_ce_long_rtt_test(void)
{
    uint64_t first_clean = 0;
    uint64_t last_clean = 0;
    uint64_t first_ce = 0;
    uint64_t last_ce = 0;
    int ret = bbr_ecn_ce_long_rtt_one(0, &first_clean, &last_clean);

    if (ret == 0) {
        ret = bbr_ecn_ce_long_rtt_one(9, &first_ce, &last_ce);
    }
    if (ret == 0 && (first_clean != last_clean || last_ce == last_clean)) {
        DBG_PRINTF("BBR long RTT startup, no CE state %" PRIu64 " -> %" PRIu64 ", 18%% CE state %" PRIu64 " -> %" PRIu64,
            first_clean, last_clean, first_ce, last_ce);
        ret = -1;
    }

    return ret;
}

/* picoquic_congestion_notification_reset fires on path migration (RFC 9002): the new path's
 * characteristics are unknown, so a compliant algorithm must discard everything it learned and
 * restart as if the connection were brand new -- in particular path_x->cwin should return to
 * PICOQUIC_CWIN_INITIAL, not stay at whatever elevated value slow-start growth reached before
 * the reset. Run a short, realistic ramp-up (enough ACK/RTT-measurement rounds to grow cwin well
 * past its initial value under ordinary slow-start growth, for every algorithm), then reset, and
 * check that cwin actually came back down. */
/* Run 20 rounds of ACK/RTT-measurement notifications, simulating a short but real ramp-up. */
static void cc_algo_reset_ramp_up(picoquic_cnx_t* cnx, picoquic_path_t* path_x, uint64_t* simulated_time)
{
    for (int i = 0; i < 20; i++) {
        picoquic_per_ack_state_t ack_state = { 0 };

        *simulated_time += 20000;
        path_x->bandwidth_estimate = 10000000;
        path_x->last_time_acked_data_frame_sent = *simulated_time;
        /* Not app-limited: required for reno/cubic/prague's slow-start growth (cc_common.c's
         * picoquic_cc_slow_start_increase). */
        path_x->last_cwin_blocked_time = *simulated_time;
        ack_state.rtt_measurement = 20000;
        ack_state.nb_bytes_acknowledged = 5000;
        ack_state.nb_bytes_delivered_since_packet_sent = 5000;
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_rtt_measurement,
            &ack_state, *simulated_time);
        cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement,
            &ack_state, *simulated_time);
    }
}

static int cc_algo_reset_test_one(picoquic_congestion_algorithm_t* ccalgo)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    uint64_t cwin_fresh;
    uint64_t cwin_before_reset;
    uint64_t cwin_after_reset;

    /* Reference: what a brand new connection reaches after the same ramp-up, with no prior
     * history at all. Some algorithms (e.g. BBR) do not zero cwin synchronously inside the reset
     * notification itself -- cwin is a value they derive from other state (pacing gain, round
     * counting, full-pipe detection, ...) on the next real event, all of which the reset call
     * does clear. So the meaningful check is not "is cwin exactly PICOQUIC_CWIN_INITIAL right
     * after reset", but "does cwin converge back to what a fresh connection would reach, instead
     * of staying anchored to what the old path could sustain". */
    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_set_congestion_algorithm(cnx, ccalgo);
        cnx->cnx_state = picoquic_state_ready;
        cc_algo_reset_ramp_up(cnx, cnx->path[0], &simulated_time);
        cwin_fresh = cnx->path[0]->cwin;
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    if (ret == 0 &&
        picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else if (ret == 0) {
        picoquic_path_t* path_x = cnx->path[0];

        picoquic_set_congestion_algorithm(cnx, ccalgo);
        cnx->cnx_state = picoquic_state_ready;

        /* Run the connection for a short while, so there is real learned state to discard. */
        cc_algo_reset_ramp_up(cnx, path_x, &simulated_time);

        cwin_before_reset = path_x->cwin;
        if (cwin_before_reset <= PICOQUIC_CWIN_INITIAL) {
            DBG_PRINTF("%s: cwin did not grow before reset, cwin=%" PRIu64, ccalgo->congestion_algorithm_id, cwin_before_reset);
            ret = -1;
        }

        /* Simulate a path migration: the algorithm must forget what it learned. */
        if (ret == 0) {
            picoquic_per_ack_state_t ack_state = { 0 };
            cnx->congestion_alg->alg_notify(cnx, path_x, picoquic_congestion_notification_reset,
                &ack_state, simulated_time);

            /* Let the new path settle, exactly as for the fresh-connection reference above. */
            cc_algo_reset_ramp_up(cnx, path_x, &simulated_time);
            cwin_after_reset = path_x->cwin;

            /* cwin_after_reset should land close to cwin_fresh: a few sender-MTUs of absolute
             * slack, to allow for minor implementation-specific rounding, but nowhere near the
             * full amount that a whole extra ramp-up's worth of carried-over state would add. */
            {
                uint64_t tolerance = 4 * PICOQUIC_CWIN_INITIAL;
                uint64_t delta = (cwin_after_reset > cwin_fresh) ?
                    cwin_after_reset - cwin_fresh : cwin_fresh - cwin_after_reset;

                if (delta > tolerance) {
                    DBG_PRINTF("%s: cwin after reset+settle (%" PRIu64 ") is not close to a fresh start (%" PRIu64
                        "), pre-reset value was %" PRIu64,
                        ccalgo->congestion_algorithm_id, cwin_after_reset, cwin_fresh, cwin_before_reset);
                    ret = -1;
                }
            }
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

int cc_algo_reset_test(void)
{
    picoquic_congestion_algorithm_t* ccalgos[] = {
        picoquic_newreno_algorithm,
        picoquic_cubic_algorithm,
        picoquic_dcubic_algorithm,
        picoquic_bbr_algorithm,
        picoquic_bbr1_algorithm,
        picoquic_fastcc_algorithm,
        c4_algorithm,
        picoquic_prague_algorithm
    };
    int ret = 0;

    for (size_t i = 0; i < sizeof(ccalgos) / sizeof(picoquic_congestion_algorithm_t*); i++) {
        if (cc_algo_reset_test_one(ccalgos[i]) != 0) {
            DBG_PRINTF("CC algo reset test fails for <%s>", ccalgos[i]->congestion_algorithm_id);
            ret = -1;
        }
    }

    return ret;
}

/* picoquic_cc_slow_start_increase_ex's in_css branch (HyStart++ Consecutive Slow Start) is not
 * exercised by any current caller: cubic.c and prague.c (via _ex2) always pass in_css=0. It is
 * a live, directly reachable public function though, not dead code, so exercise it directly. */
int cc_common_slow_start_increase_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        uint64_t delta;

        /* App limited: the path was last blocked by CWIN before the acked data was sent.
         * No growth, regardless of in_css. */
        path_x->last_cwin_blocked_time = 1000;
        path_x->last_time_acked_data_frame_sent = 2000;
        delta = picoquic_cc_slow_start_increase_ex(path_x, 4000, 0);
        if (delta != 0) {
            DBG_PRINTF("App limited traditional slow start returns %" PRIu64 ", expected 0", delta);
            ret = -1;
        }
        delta = picoquic_cc_slow_start_increase_ex(path_x, 4000, 1);
        if (ret == 0 && delta != 0) {
            DBG_PRINTF("App limited HyStart++ CSS slow start returns %" PRIu64 ", expected 0", delta);
            ret = -1;
        }

        /* Not app limited: traditional slow start grows by the full delivered amount. */
        path_x->last_cwin_blocked_time = 2000;
        delta = picoquic_cc_slow_start_increase_ex(path_x, 4000, 0);
        if (ret == 0 && delta != 4000) {
            DBG_PRINTF("Traditional slow start returns %" PRIu64 ", expected 4000", delta);
            ret = -1;
        }

        /* HyStart++ CSS grows by 1/PICOQUIC_HYSTART_PP_CSS_GROWTH_DIVISOR of the delivered amount. */
        delta = picoquic_cc_slow_start_increase_ex(path_x, 4000, 1);
        if (ret == 0 && delta != 4000 / PICOQUIC_HYSTART_PP_CSS_GROWTH_DIVISOR) {
            DBG_PRINTF("HyStart++ CSS slow start returns %" PRIu64 ", expected %" PRIu64,
                delta, (uint64_t)(4000 / PICOQUIC_HYSTART_PP_CSS_GROWTH_DIVISOR));
            ret = -1;
        }
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* Issue 2337: pending ACK only packets must not arm the lost feedback timer,
 * only the oldest pending ACK eliciting packet does. */
static picoquic_packet_t* cc_lost_feedback_queue(picoquic_cnx_t* cnx, int is_ack_eliciting, uint64_t send_time)
{
    picoquic_packet_t* packet = picoquic_create_packet(cnx->quic);

    if (packet != NULL) {
        packet->ptype = picoquic_packet_1rtt_protected;
        packet->pc = picoquic_packet_context_application;
        packet->length = 40;
        packet->send_time = send_time;
        packet->send_path = cnx->path[0];
        packet->is_evaluated = 1;
        packet->is_ack_eliciting = is_ack_eliciting;
        picoquic_queue_for_retransmit(cnx, cnx->path[0], packet, packet->length, send_time);
    }
    return packet;
}

int cc_lost_feedback_ack_only_test(void)
{
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = NULL;
    uint64_t next_wake_time = UINT64_MAX;
    uint64_t current_time = 100000;
    uint64_t expected_time = 0;
    int ret = picoquic_test_set_minimal_cnx(&quic, &cnx);

    if (ret == 0) {
        picoquic_set_congestion_algorithm(cnx, picoquic_bbr_algorithm);
        cnx->is_lost_feedback_notification_required = 1;
        cnx->ack_frequency_delay_local = 1000;
        cnx->pkt_ctx[picoquic_packet_context_application].highest_acknowledged_time = 10000;
        cnx->path[0]->last_time_acked_data_frame_sent = 9000;
        for (int i = 0; ret == 0 && i < 3; i++) {
            if (cc_lost_feedback_queue(cnx, 0, 10000 + 1000 * (uint64_t)i) == NULL) {
                ret = -1;
            }
        }
    }
    /* Only ACK only packets are pending: no notification and no timer, even long after they were sent. */
    if (ret == 0 && (ret = picoquic_check_cc_feedback_timer(cnx, &next_wake_time, current_time)) == 0 &&
        (cnx->path[0]->is_lost_feedback_notified || next_wake_time != UINT64_MAX)) {
        DBG_PRINTF("ACK only packets: notified %d, wake time %" PRIu64, cnx->path[0]->is_lost_feedback_notified, next_wake_time);
        ret = -1;
    }
    /* An ACK eliciting packet queued behind them arms the timer from its own send time. */
    if (ret == 0 && cc_lost_feedback_queue(cnx, 1, current_time) == NULL) {
        ret = -1;
    }
    if (ret == 0) {
        expected_time = 10000 + (current_time - 9000) + 2 * cnx->ack_frequency_delay_local;
        if ((ret = picoquic_check_cc_feedback_timer(cnx, &next_wake_time, current_time)) == 0 &&
            (cnx->path[0]->is_lost_feedback_notified || next_wake_time != expected_time)) {
            DBG_PRINTF("ACK eliciting packet: notified %d, wake time %" PRIu64 ", expected %" PRIu64,
                cnx->path[0]->is_lost_feedback_notified, next_wake_time, expected_time);
            ret = -1;
        }
    }
    if (ret == 0) {
        next_wake_time = UINT64_MAX;
        if ((ret = picoquic_check_cc_feedback_timer(cnx, &next_wake_time, expected_time)) == 0 &&
            !cnx->path[0]->is_lost_feedback_notified) {
            DBG_PRINTF("%s", "No notification at the lost feedback time");
            ret = -1;
        }
    }

    if (cnx != NULL) {
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/* A CC reset restores initial RTT and CC state, and packets sent before it no longer count. */
int cc_reset_gate_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    picoquic_packet_t packet;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];

        picoquic_set_congestion_algorithm(cnx, picoquic_newreno_algorithm);
        path_x->smoothed_rtt = 50000;
        path_x->rtt_min = 40000;
        path_x->rtt_init_time = 1000;
        path_x->bytes_in_transit = 10000;
        path_x->cwin = 200000;
        path_x->nb_retransmit = 3;
        cnx->pkt_ctx[picoquic_packet_context_application].send_sequence = 100;

        picoquic_reset_path_congestion(cnx, path_x, simulated_time);

        if (path_x->cc_reset_pn != 100 || path_x->smoothed_rtt != PICOQUIC_INITIAL_RTT ||
            path_x->rtt_min != 0 || path_x->rtt_init_time != 0 || path_x->bytes_in_transit != 0 ||
            path_x->nb_retransmit != 0 || path_x->cwin != PICOQUIC_CWIN_INITIAL) {
            DBG_PRINTF("Reset state: pn %" PRIu64 ", srtt %" PRIu64 ", cwin %" PRIu64,
                path_x->cc_reset_pn, path_x->smoothed_rtt, path_x->cwin);
            ret = -1;
        }

        memset(&packet, 0, sizeof(packet));
        packet.send_path = path_x;
        packet.pc = picoquic_packet_context_application;
        packet.sequence_number = 99;
        if (ret == 0 && picoquic_is_packet_after_cc_reset(&packet)) {
            DBG_PRINTF("%s", "Packet sent before the reset still counts");
            ret = -1;
        }
        packet.sequence_number = 100;
        if (ret == 0 && !picoquic_is_packet_after_cc_reset(&packet)) {
            DBG_PRINTF("%s", "Packet sent after the reset does not count");
            ret = -1;
        }
        packet.pc = picoquic_packet_context_handshake;
        packet.sequence_number = 5;
        if (ret == 0 && !picoquic_is_packet_after_cc_reset(&packet)) {
            DBG_PRINTF("%s", "Handshake packet should not be gated");
            ret = -1;
        }
        packet.send_path = NULL;
        if (ret == 0 && picoquic_is_packet_after_cc_reset(&packet)) {
            DBG_PRINTF("%s", "Packet of a deleted path should not count");
            ret = -1;
        }
    }

    if (cnx != NULL) {
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

static void cc_persistent_congestion_notify(picoquic_cnx_t* cnx, picoquic_path_t* path_x,
    picoquic_congestion_notification_t notification, uint64_t lost_packet_number, uint64_t nb_bytes, uint64_t current_time)
{
    picoquic_per_ack_state_t ack_state = { 0 };

    ack_state.pc = picoquic_packet_context_application;
    ack_state.rtt_measurement = path_x->smoothed_rtt;
    ack_state.lost_packet_number = lost_packet_number;
    if (notification == picoquic_congestion_notification_acknowledgement) {
        ack_state.nb_bytes_acknowledged = nb_bytes;
        ack_state.nb_bytes_delivered_since_packet_sent = nb_bytes;
    }
    else {
        ack_state.nb_bytes_newly_lost = nb_bytes;
        ack_state.nb_bytes_lost_since_packet_sent = nb_bytes;
    }
    cnx->congestion_alg->alg_notify(cnx, path_x, notification, &ack_state, current_time);
}

#define CC_PC_MIN_WINDOW 0 /* RFC 9002: minimum window, then slow start */
#define CC_PC_RTO 1 /* draft-ietf-ccwg-bbr OnEnterRTO */
#define CC_PC_RESUME 2 /* C4: reenter Initial seeded with the nominal rate */
#define CC_PC_C4_INITIAL 0 /* c4_initial in c4_alg_state_t */
#define CC_PC_RATE 1250000ull /* 10 Mbps */

/* Persistent congestion sets the minimum window even after the losses of the same ACK entered recovery,
 * without reducing ssthresh twice, and the next slow start ends at ssthresh. */
static int cc_persistent_congestion_test_one(picoquic_congestion_algorithm_t* ccalgo, int with_losses,
    int is_slow_start_checked, int is_ssthresh_observed, int response)
{
    int is_rto_response = (response == CC_PC_RTO);
    int is_resume_response = (response == CC_PC_RESUME);
    int ret = 0;
    uint64_t simulated_time = 0;
    uint64_t current_time = 1000000;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        uint64_t cwin_before;
        uint64_t cwin_expected = PICOQUIC_CWIN_MINIMUM;
        uint64_t cc_state = 0;
        uint64_t cc_param = 0;

        picoquic_set_congestion_algorithm(cnx, ccalgo);
        cnx->cnx_state = picoquic_state_ready;
        cnx->pkt_ctx[picoquic_packet_context_application].send_sequence = 100;
        path_x->smoothed_rtt = 20000;
        path_x->rtt_min = 20000;
        /* The path is cwin limited, so slow start grows the window. */
        path_x->last_time_acked_data_frame_sent = 1000;
        path_x->last_cwin_blocked_time = 2000;
        if (is_resume_response) {
            /* Measure a nominal rate to resume from. */
            path_x->bandwidth_estimate = CC_PC_RATE;
            cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement, 0, 1200, current_time);
        }
        cwin_before = path_x->cwin;
        if (with_losses && is_rto_response) {
            /* A PTO during the outage does not start the RTO recovery. */
            cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_timeout, 11, 1200, current_time);
        }
        else if (with_losses) {
            cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_repeat, 11, 1200, current_time);
            cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_repeat, 12, 1200, current_time);
        }
        cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_persistent_congestion, 12, 0, current_time);
        ccalgo->alg_observe(path_x, &cc_state, &cc_param);
        if (is_rto_response) {
            /* draft-ietf-ccwg-bbr OnEnterRTO: cwnd = inflight + 1 packet. */
            cwin_expected = path_x->bytes_in_transit + path_x->send_mtu;
        }
        else if (is_resume_response) {
            /* The seed is the nominal rate over the nominal max RTT, which C4 reports as its parameter; the window adds the 25% push. */
            cwin_expected = PICOQUIC_BYTES_FROM_RATE(cc_param, CC_PC_RATE);
            cwin_expected += cwin_expected / 4;
        }
        if (path_x->cwin != cwin_expected ||
            (is_resume_response && (cc_state != CC_PC_C4_INITIAL || cc_param != path_x->smoothed_rtt)) ||
            (is_slow_start_checked && cc_state != 0) ||
            (is_ssthresh_observed && cc_param != cwin_before / 2)) {
            DBG_PRINTF("Losses %d: cwin %" PRIu64 ", state %" PRIu64 ", param %" PRIu64,
                with_losses, path_x->cwin, cc_state, cc_param);
            ret = -1;
        }
        if (ret == 0 && is_rto_response) {
            /* The ACK that revealed the persistent congestion acked 20: recovery must last until the next round trip. */
            cnx->pkt_ctx[picoquic_packet_context_application].highest_acknowledged = 20;
            cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement, 0, 1200, current_time);
            if (path_x->cwin >= cwin_before) {
                DBG_PRINTF("Losses %d: cwin %" PRIu64 " restored after the ACK, before %" PRIu64,
                    with_losses, path_x->cwin, cwin_before);
                ret = -1;
            }
        }
        if (ret == 0 && is_resume_response) {
            /* The next ACK keeps at least the seed: no recovery era first, the push may shrink without growth. */
            cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement, 0, 1200, current_time);
            ccalgo->alg_observe(path_x, &cc_state, &cc_param);
            if (path_x->cwin < (4 * cwin_expected) / 5 || path_x->cwin > cwin_expected || cc_state != CC_PC_C4_INITIAL) {
                DBG_PRINTF("Losses %d: after the ACK, cwin %" PRIu64 ", expected %" PRIu64 ", state %" PRIu64,
                    with_losses, path_x->cwin, cwin_expected, cc_state);
                ret = -1;
            }
        }
        for (int i = 0; ret == 0 && is_slow_start_checked && cc_state == 0 && i < 64; i++) {
            current_time += 1000;
            cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement, 0, 1200, current_time);
            ccalgo->alg_observe(path_x, &cc_state, &cc_param);
        }
        if (ret == 0 && is_slow_start_checked && (cc_state == 0 || path_x->cwin >= cwin_before)) {
            DBG_PRINTF("Losses %d: slow start ends with state %" PRIu64 ", cwin %" PRIu64 ", before %" PRIu64,
                with_losses, cc_state, path_x->cwin, cwin_before);
            ret = -1;
        }
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);
    return ret;
}

/* From a window so small that ssthresh would fall below the minimum, the next ACK must not jump to the bandwidth estimate. */
static int cc_persistent_congestion_small_window_test_one(picoquic_congestion_algorithm_t* ccalgo)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    uint64_t current_time = 1000000;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];

        picoquic_set_congestion_algorithm(cnx, ccalgo);
        cnx->cnx_state = picoquic_state_ready;
        cnx->pkt_ctx[picoquic_packet_context_application].send_sequence = 100;
        path_x->smoothed_rtt = 20000;
        path_x->rtt_min = 20000;
        path_x->last_time_acked_data_frame_sent = 1000;
        path_x->last_cwin_blocked_time = 2000;
        path_x->cwin = PICOQUIC_CWIN_MINIMUM;
        /* Half the peak bandwidth times the RTT is 100 kB. */
        path_x->peak_bandwidth_estimate = 10000000;
        cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_persistent_congestion, 12, 0, current_time);
        cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement, 0, 1200, current_time);
        if (path_x->cwin >= PICOQUIC_CWIN_INITIAL) {
            DBG_PRINTF("Small window: cwin %" PRIu64 " after the ACK", path_x->cwin);
            ret = -1;
        }
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);
    return ret;
}

/* Losses collapse a small window: ignore the old peak rate, but use the peaks measured later */
static int cubic_stale_peak_rate_test_one(picoquic_congestion_algorithm_t* ccalgo)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    uint64_t current_time = 1000000;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];

        picoquic_set_congestion_algorithm(cnx, ccalgo);
        cnx->cnx_state = picoquic_state_ready;
        cnx->pkt_ctx[picoquic_packet_context_application].send_sequence = 100;
        path_x->smoothed_rtt = 20000;
        path_x->rtt_min = 20000;
        path_x->last_time_acked_data_frame_sent = 1000;
        path_x->last_cwin_blocked_time = 2000;
        path_x->cwin = PICOQUIC_CWIN_MINIMUM;
        path_x->is_ssthresh_initialized = 1;
        path_x->peak_bandwidth_estimate = 10000000;
        /* DCubic leaves slow start on the first loss event, and collapses on the next one */
        for (uint64_t lost = 150; lost < 155 && path_x->is_ssthresh_initialized; lost++) {
            current_time += 100000;
            cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_timeout, lost, 1200, current_time);
        }
        if (path_x->is_ssthresh_initialized || path_x->cwin != PICOQUIC_CWIN_MINIMUM) {
            DBG_PRINTF("%s: no collapse, cwin %" PRIu64, ccalgo->congestion_algorithm_id, path_x->cwin);
            ret = -1;
        }
        else {
            cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement, 0, 1200, current_time);
            if (path_x->cwin >= PICOQUIC_CWIN_INITIAL) {
                DBG_PRINTF("%s: cwin %" PRIu64 " with an old peak", ccalgo->congestion_algorithm_id, path_x->cwin);
                ret = -1;
            }
            /* Half the new peak times the RTT is 20 kB */
            path_x->peak_bandwidth_estimate = 2000000;
            cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement, 0, 1200, current_time);
            if (path_x->cwin < 20000) {
                DBG_PRINTF("%s: cwin %" PRIu64 " with a new peak", ccalgo->congestion_algorithm_id, path_x->cwin);
                ret = -1;
            }
        }
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);
    return ret;
}

int cubic_stale_peak_rate_test(void)
{
    int ret = 0;

    if (cubic_stale_peak_rate_test_one(picoquic_cubic_algorithm) != 0 ||
        cubic_stale_peak_rate_test_one(picoquic_dcubic_algorithm) != 0) {
        ret = -1;
    }
    return ret;
}

/* Issue 2233: a timer-detected loss halves the fastcc window, as in Reno and Cubic.
 * It does not collapse to the minimum, and the freeze ends in eval, not initial. */
int fastcc_timeout_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    uint64_t current_time = 1000000;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        uint64_t cwin_before = 4 * PICOQUIC_CWIN_INITIAL;
        uint64_t cc_state = 0;
        uint64_t cc_param = 0;

        picoquic_set_congestion_algorithm(cnx, picoquic_fastcc_algorithm);
        cnx->cnx_state = picoquic_state_ready;
        cnx->pkt_ctx[picoquic_packet_context_application].send_sequence = 100;
        path_x->smoothed_rtt = 20000;
        path_x->rtt_min = 20000;
        path_x->cwin = cwin_before;
        cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_timeout, 12, 1200, current_time);
        if (path_x->cwin != cwin_before / 2) {
            DBG_PRINTF("Timeout: cwin %" PRIu64 ", expected %" PRIu64, path_x->cwin, cwin_before / 2);
            ret = -1;
        }
        /* The freeze ends once the packets sent before the loss are acked */
        cnx->pkt_ctx[picoquic_packet_context_application].highest_acknowledged = 100;
        current_time += 100000;
        cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement, 0, 1200, current_time);
        picoquic_fastcc_algorithm->alg_observe(path_x, &cc_state, &cc_param);
        if (ret == 0 && cc_state != 1) {
            DBG_PRINTF("Timeout: state %" PRIu64 " after the freeze, expected eval", cc_state);
            ret = -1;
        }
        /* Persistent congestion during the freeze of a timer loss still collapses cwin */
        cnx->pkt_ctx[picoquic_packet_context_application].send_sequence = 200;
        path_x->cwin = cwin_before;
        current_time += 100000;
        cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_timeout, 150, 1200, current_time);
        current_time += 1000;
        cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_persistent_congestion, 151, 1200, current_time);
        if (ret == 0 && path_x->cwin != PICOQUIC_CWIN_MINIMUM) {
            DBG_PRINTF("Persistent congestion in freeze: cwin %" PRIu64 ", expected %" PRIu64, path_x->cwin, (uint64_t)PICOQUIC_CWIN_MINIMUM);
            ret = -1;
        }
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);
    return ret;
}

/* Draft BBR1 RTO response: minimum cwnd on persistent congestion, prior cwnd restored
 * when a packet sent after the RTO is acked. */
int bbr1_rto_recovery_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    uint64_t current_time = 1000000;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        uint64_t cwin_before = 4 * PICOQUIC_CWIN_INITIAL;
        uint64_t rto_delivered = 100000;

        picoquic_set_congestion_algorithm(cnx, picoquic_bbr1_algorithm);
        cnx->cnx_state = picoquic_state_ready;
        cnx->pkt_ctx[picoquic_packet_context_application].send_sequence = 100;
        path_x->smoothed_rtt = 20000;
        path_x->rtt_min = 20000;
        path_x->cwin = cwin_before;
        path_x->delivered = rto_delivered;
        cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_persistent_congestion, 12, 0, current_time);
        if (path_x->cwin != PICOQUIC_CWIN_MINIMUM) {
            DBG_PRINTF("RTO: cwin %" PRIu64 ", expected minimum", path_x->cwin);
            ret = -1;
        }
        /* ACK of a packet sent before the RTO: still in recovery */
        path_x->delivered_last_packet = rto_delivered - 1200;
        path_x->delivered += 1200;
        cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement, 0, 1200, current_time);
        if (ret == 0 && path_x->cwin >= cwin_before) {
            DBG_PRINTF("RTO: cwin %" PRIu64 " restored too early", path_x->cwin);
            ret = -1;
        }
        /* ACK of a packet sent after the RTO: recovery ends */
        path_x->delivered_last_packet = rto_delivered + 1200;
        path_x->delivered += 1200;
        current_time += 20000;
        cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement, 0, 1200, current_time);
        if (ret == 0 && path_x->cwin < cwin_before) {
            DBG_PRINTF("RTO: cwin %" PRIu64 " not restored to %" PRIu64, path_x->cwin, cwin_before);
            ret = -1;
        }
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);
    return ret;
}

/* BBR ignores timer losses. It restores the state saved before persistent congestion if all the losses
 * were spurious, whether they were found by timer or by repeat, but not if one of them was real. */
#define BBR_RTO_FIRST_LOST 11
#define BBR_RTO_NB_LOST 4
#define BBR_RTO_RECOVERY_FLAGS (3ull << 17) /* is_in_recovery and is_rto_recovery, in the observed state */

static int bbr_rto_undo_test_one(int nb_timer_losses, int is_persistent, int nb_spurious, int is_cwin_reduced)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    uint64_t current_time = 1000000;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        uint64_t cwin_before = 4 * PICOQUIC_CWIN_INITIAL;
        uint64_t cc_state = 0;
        uint64_t cc_param = 0;
        int is_reduced = is_persistent && nb_spurious < BBR_RTO_NB_LOST;

        picoquic_set_congestion_algorithm(cnx, picoquic_bbr_algorithm);
        cnx->cnx_state = picoquic_state_ready;
        cnx->pkt_ctx[picoquic_packet_context_application].send_sequence = 100;
        path_x->smoothed_rtt = 20000;
        path_x->rtt_min = 20000;
        path_x->cwin = cwin_before;
        for (int i = 0; i < BBR_RTO_NB_LOST; i++) {
            cc_persistent_congestion_notify(cnx, path_x, (i < nb_timer_losses) ? picoquic_congestion_notification_timeout :
                picoquic_congestion_notification_repeat, BBR_RTO_FIRST_LOST + (uint64_t)i, 1200, current_time);
            if (i < nb_timer_losses && path_x->cwin != cwin_before) {
                DBG_PRINTF("Timer loss %d: cwin %" PRIu64 ", expected %" PRIu64, i, path_x->cwin, cwin_before);
                ret = -1;
            }
        }
        if (is_cwin_reduced) {
            /* The cwin may be reduced after the first losses, before entering recovery */
            path_x->cwin /= 2;
        }
        if (is_persistent) {
            cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_persistent_congestion,
                BBR_RTO_FIRST_LOST + BBR_RTO_NB_LOST - 1, 0, current_time);
            if (path_x->cwin != path_x->bytes_in_transit + path_x->send_mtu) {
                DBG_PRINTF("Persistent congestion: cwin %" PRIu64, path_x->cwin);
                ret = -1;
            }
        }
        for (int i = 0; i < nb_spurious; i++) {
            cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_spurious_repeat,
                BBR_RTO_FIRST_LOST + (uint64_t)i, 0, current_time);
        }
        picoquic_bbr_algorithm->alg_observe(path_x, &cc_state, &cc_param);
        if ((path_x->cwin < cwin_before) != is_reduced || ((cc_state & BBR_RTO_RECOVERY_FLAGS) != 0) != is_reduced) {
            DBG_PRINTF("Timer losses %d, persistent %d, spurious %d: cwin %" PRIu64 ", state 0x%" PRIx64,
                nb_timer_losses, is_persistent, nb_spurious, path_x->cwin, cc_state);
            ret = -1;
        }
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);
    return ret;
}

int bbr_rto_undo_test(void)
{
    int ret = 0;

    for (int nb_timer_losses = 0; nb_timer_losses <= BBR_RTO_NB_LOST; nb_timer_losses += BBR_RTO_NB_LOST / 2) {
        if (bbr_rto_undo_test_one(nb_timer_losses, 1, BBR_RTO_NB_LOST, 0) != 0 ||
            bbr_rto_undo_test_one(nb_timer_losses, 1, BBR_RTO_NB_LOST, 1) != 0 ||
            bbr_rto_undo_test_one(nb_timer_losses, 1, BBR_RTO_NB_LOST - 1, 0) != 0) {
            ret = -1;
        }
    }
    if (bbr_rto_undo_test_one(BBR_RTO_NB_LOST, 0, 0, 0) != 0 ||
        bbr_rto_undo_test_one(BBR_RTO_NB_LOST, 0, BBR_RTO_NB_LOST, 0) != 0) {
        ret = -1;
    }
    return ret;
}

/* BBR initial pacing rate, and ProbeRTT: samples marked app limited, timer started when the bytes in transit are low */
#define BBR_PROBE_RTT_STATE 6 /* picoquic_bbr_alg_probe_rtt */

static uint64_t bbr_probe_rtt_ack(picoquic_cnx_t* cnx, picoquic_path_t* path_x, uint64_t bytes_in_transit, uint64_t current_time)
{
    picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];
    uint64_t cc_state = 0;
    uint64_t cc_param = 0;

    /* Each ACK ends a round */
    pkt_ctx->highest_acknowledged = pkt_ctx->send_sequence;
    pkt_ctx->send_sequence += 10;
    path_x->rtt_sample = 20000;
    path_x->delivered += 1200;
    path_x->bytes_in_transit = bytes_in_transit;
    cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_acknowledgement, 0, 1200, current_time);
    picoquic_bbr_algorithm->alg_observe(path_x, &cc_state, &cc_param);
    return cc_state & 0xff;
}

int bbr_probe_rtt_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    uint64_t current_time = 1000000;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        double initial_rate = 2.77 * PICOQUIC_CWIN_INITIAL * 1000.0; /* no RTT sample: assume 1 ms */
        const uint64_t high_transit = 1000000;

        picoquic_set_congestion_algorithm_ex(cnx, picoquic_bbr_algorithm, "X");
        cnx->cnx_state = picoquic_state_ready;
        cnx->pkt_ctx[picoquic_packet_context_application].send_sequence = 100;
        cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_reset, 0, 0, current_time);
        if ((double)path_x->pacing.rate < 0.99 * initial_rate || (double)path_x->pacing.rate > 1.01 * initial_rate) {
            DBG_PRINTF("Pacing rate without RTT: %" PRIu64 ", expected %f", path_x->pacing.rate, initial_rate);
            ret = -1;
        }
        /* The first RTT sample is 20 ms */
        path_x->smoothed_rtt = 20000;
        path_x->rtt_variant = 10000;
        path_x->rtt_min = 20000;
        initial_rate /= 20;
        if (bbr_probe_rtt_ack(cnx, path_x, 0, current_time) == BBR_PROBE_RTT_STATE ||
            (double)path_x->pacing.rate < 0.99 * initial_rate || (double)path_x->pacing.rate > 1.01 * initial_rate) {
            DBG_PRINTF("Pacing rate with RTT: %" PRIu64 ", expected %f", path_x->pacing.rate, initial_rate);
            ret = -1;
        }
        /* The min RTT expires after 10 seconds */
        path_x->delivered_limited_index = 0;
        current_time += 11000000;
        if (bbr_probe_rtt_ack(cnx, path_x, high_transit, current_time) != BBR_PROBE_RTT_STATE ||
            path_x->delivered_limited_index == 0) {
            DBG_PRINTF("Not in ProbeRTT, or not app limited, limited index %" PRIu64, path_x->delivered_limited_index);
            ret = -1;
        }
        /* The timer does not start before the bytes in transit are low */
        current_time += 250000;
        if (bbr_probe_rtt_ack(cnx, path_x, high_transit, current_time) != BBR_PROBE_RTT_STATE) {
            DBG_PRINTF("%s", "Left ProbeRTT before the queue was drained");
            ret = -1;
        }
        if (bbr_probe_rtt_ack(cnx, path_x, 1200, current_time) != BBR_PROBE_RTT_STATE) {
            DBG_PRINTF("%s", "Left ProbeRTT before 200 ms");
            ret = -1;
        }
        current_time += 250000;
        if (bbr_probe_rtt_ack(cnx, path_x, 1200, current_time) == BBR_PROBE_RTT_STATE) {
            DBG_PRINTF("%s", "Still in ProbeRTT after 250 ms");
            ret = -1;
        }
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);
    return ret;
}

/* After a spurious reset restore, Prague ignores losses of packets sent before the restore, even when detected
 * more than one RTT later, but still reacts to losses of packets sent after it. */
int prague_restore_loss_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    uint64_t current_time = 1000000;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        uint64_t cwin_before = 4 * PICOQUIC_CWIN_INITIAL;

        picoquic_set_congestion_algorithm(cnx, picoquic_prague_algorithm);
        cnx->cnx_state = picoquic_state_ready;
        cnx->pkt_ctx[picoquic_packet_context_application].send_sequence = 100;
        path_x->smoothed_rtt = 20000;
        path_x->rtt_min = 20000;
        cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_reset, 0, 0, current_time);
        path_x->pre_reset.is_valid = 1;
        path_x->pre_reset.cwin = cwin_before;
        cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_spurious_reset, 0, 0, current_time);
        if (path_x->cwin != cwin_before) {
            DBG_PRINTF("Restore: cwin %" PRIu64 ", expected %" PRIu64, path_x->cwin, cwin_before);
            ret = -1;
        }
        /* Losses of packets sent before the restore, detected two RTT later */
        current_time += 2 * path_x->smoothed_rtt;
        for (uint64_t lost = 90; ret == 0 && lost < 93; lost++) {
            cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_repeat, lost, 1200, current_time);
        }
        if (ret == 0 && path_x->cwin != cwin_before) {
            DBG_PRINTF("Old losses: cwin %" PRIu64 ", expected %" PRIu64, path_x->cwin, cwin_before);
            ret = -1;
        }
        /* Losses of packets sent after the restore */
        for (uint64_t lost = 100; ret == 0 && lost < 103; lost++) {
            cc_persistent_congestion_notify(cnx, path_x, picoquic_congestion_notification_repeat, lost, 1200, current_time);
        }
        if (ret == 0 && path_x->cwin >= cwin_before) {
            DBG_PRINTF("New losses: cwin %" PRIu64 " not reduced", path_x->cwin);
            ret = -1;
        }
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);
    return ret;
}

int cc_persistent_congestion_test(void)
{
    struct {
        picoquic_congestion_algorithm_t* ccalgo;
        int is_slow_start_checked;
        int is_ssthresh_observed;
        int response;
    } cases[] = {
        { picoquic_newreno_algorithm, 1, 1, CC_PC_MIN_WINDOW },
        { picoquic_cubic_algorithm, 1, 0, CC_PC_MIN_WINDOW },
        { picoquic_dcubic_algorithm, 1, 0, CC_PC_MIN_WINDOW },
        { picoquic_prague_algorithm, 1, 1, CC_PC_MIN_WINDOW },
        { picoquic_fastcc_algorithm, 0, 0, CC_PC_MIN_WINDOW },
        { picoquic_bbr1_algorithm, 0, 0, CC_PC_MIN_WINDOW },
        { picoquic_bbr1L_algorithm, 0, 0, CC_PC_MIN_WINDOW },
        { picoquic_bbr_algorithm, 0, 0, CC_PC_RTO },
        { c4_algorithm, 0, 0, CC_PC_RESUME }
    };
    int ret = 0;

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        for (int with_losses = 0; with_losses < 2; with_losses++) {
            if (cc_persistent_congestion_test_one(cases[i].ccalgo, with_losses,
                cases[i].is_slow_start_checked, cases[i].is_ssthresh_observed, cases[i].response) != 0) {
                DBG_PRINTF("Persistent congestion test fails for <%s>, losses %d",
                    cases[i].ccalgo->congestion_algorithm_id, with_losses);
                ret = -1;
            }
        }
    }
    if (cc_persistent_congestion_small_window_test_one(picoquic_cubic_algorithm) != 0 ||
        cc_persistent_congestion_small_window_test_one(picoquic_dcubic_algorithm) != 0) {
        DBG_PRINTF("%s", "Persistent congestion small window test fails");
        ret = -1;
    }
    return ret;
}
