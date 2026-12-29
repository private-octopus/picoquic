/*
* Author: Christian Huitema
* Copyright (c) 2024, Private Octopus, Inc.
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
#include <stdint.h>
#include "h3zero.h"
#include "h3zero_common.h"
#include "picoquic.h"
#include "picoquic_internal.h"
#include "picoquic_utils.h"
#include "picosocks.h"
#include "h3zero_url_template.h"
#include "picomask.h"


typedef struct st_picomask_test_ctx_t {
    uint64_t simulated_time;
    char const* alpn;
    char const* target_sni;
    char const* proxy_sni;
    char const* path;
    char const* path_template;
    /* Three quic nodes: client(0), proxy(1), target(2) */
    picoquic_quic_t* quic[3];
    struct sockaddr_storage addr[3];
    picohttp_server_parameters_t server_context;
    picohttp_server_parameters_t target_context;
    h3zero_callback_ctx_t* client_h3_ctx;
    picomask_ctx_t* client_app_ctx;
    picomask_ctx_t* proxy_app_ctx;
    picoquic_cnx_t* cnx_to_proxy;
    picoquic_cnx_t* cnx_to_target;
    h3zero_callback_ctx_t* client_target_h3_ctx;
    /* Four links: server->client[0], client->server[1], server->target[2], target->server[3],
     */
    picoquictest_sim_link_t* link[4];
    /* all nodes run H3, client as client, proxy and target as servers */
    /* Transfer test will be by getting a test file from target to client */
    /* ECN simulation */
    uint8_t packet_ecn_default;
    uint8_t recv_ecn_client;
    uint8_t recv_ecn_server;
    /* Second client address, used after a NAT rebinding or a client migration */
    struct sockaddr_storage alt_client_addr;
    /* If set, the client NAT maps the client address to alt_client_addr */
    int is_nat_rebinding;
} picomask_test_ctx_t;


/* Process arrival of a packet from a link */
int picomask_test_packet_arrival(picomask_test_ctx_t* pt_ctx, int link_id, int * is_active)
{
    int ret = 0;
    picoquictest_sim_packet_t* packet = picoquictest_sim_link_dequeue(pt_ctx->link[link_id], pt_ctx->simulated_time);

    if (packet == NULL) {
        /* unexpected, probably bug in test program */
        ret = -1;
    }
    else {
        int node_id = -1; /* by default, go to proxy */

        switch (link_id) {
        case 0:
            node_id = 1;
            break;
        case 1:
            node_id = 0;
            break;
        case 2:
            node_id = 1;
            break;
        case 3:
            node_id = 2;
            break;
        default:
            ret = -1;
        }

        if (ret == 0 && pt_ctx->is_nat_rebinding) {
            if (link_id == 0 && picoquic_compare_addr((struct sockaddr*)&packet->addr_from, (struct sockaddr*)&pt_ctx->addr[0]) == 0) {
                picoquic_store_addr(&packet->addr_from, (struct sockaddr*)&pt_ctx->alt_client_addr);
            }
            else if (link_id == 1 && picoquic_compare_addr((struct sockaddr*)&packet->addr_to, (struct sockaddr*)&pt_ctx->alt_client_addr) == 0) {
                picoquic_store_addr(&packet->addr_to, (struct sockaddr*)&pt_ctx->addr[0]);
            }
        }

        if (ret == 0) {
            *is_active = 1;

            ret = picoquic_incoming_packet(pt_ctx->quic[node_id],
                packet->bytes, (uint32_t)packet->length,
                (struct sockaddr*)&packet->addr_from,
                (struct sockaddr*)&packet->addr_to, 0, 0,
                pt_ctx->simulated_time);
        }

        free(packet);
    }

    return ret;
}

/* Packet departure from selected node */
int picomask_test_packet_departure(picomask_test_ctx_t* pt_ctx, int node_id,
    int* is_active)
{
    int ret = 0;
    picoquictest_sim_packet_t* packet = picoquictest_sim_link_create_packet();

    if (packet == NULL) {
        /* memory error during test. Something is really wrong. */
        ret = -1;
    }
    else {
        /* check whether there is something to send */
        int if_index = 0;

        ret = picoquic_prepare_next_packet(pt_ctx->quic[node_id], pt_ctx->simulated_time,
            packet->bytes, PICOQUIC_MAX_PACKET_SIZE, &packet->length,
            &packet->addr_to, &packet->addr_from, &if_index, NULL, NULL);

        if (ret != 0)
        {
            /* useless test, but makes it easier to add a breakpoint under debugger */
            free(packet);
            ret = -1;
        }
        else if (packet->length > 0) {
            /* Find link ID from node ID and destination IP */
            int link_id = -1;

            switch (node_id) {
            case 0:
                link_id = 0;
                break;
            case 1:
                if (picoquic_compare_addr((struct sockaddr*)&packet->addr_to,
                    (struct sockaddr*)&pt_ctx->addr[0]) == 0 ||
                    (pt_ctx->alt_client_addr.ss_family != 0 && picoquic_compare_addr((struct sockaddr*)&packet->addr_to,
                        (struct sockaddr*)&pt_ctx->alt_client_addr) == 0)) {
                    link_id = 1;
                }
                else if (picoquic_compare_addr((struct sockaddr*)&packet->addr_to,
                    (struct sockaddr*)&pt_ctx->addr[2]) == 0) {
                    link_id = 3;
                }
                else {
                    free(packet);
                    ret = -1;
                }
                break;
            case 2:
                link_id = 2;
                break;
            }
            if (ret == 0) {
                /* If the source address is not set, set it */
                if (packet->addr_from.ss_family == 0) {
                    picoquic_store_addr(&packet->addr_from, (struct sockaddr*)&pt_ctx->addr[node_id]);
                }
                /* send now. */
                *is_active = 1;
                picoquictest_sim_link_submit(pt_ctx->link[link_id], packet, pt_ctx->simulated_time);
            }
        }
        else {
            free(packet);
        }
    }

    return ret;
}

/* step by step simulation
 */
int picomask_test_step(picomask_test_ctx_t* pt_ctx, int* is_active)
{
    int ret = 0;
    uint64_t next_arrival_time = UINT64_MAX;
    int arrival_index = -1;
    uint64_t next_departure_time = UINT64_MAX;
    int departure_index = -1;
    uint64_t next_time = UINT64_MAX;

    /* Check earliest packet arrival */
    for (int i = 0; i < 4; i++) {
        uint64_t arrival = picoquictest_sim_link_next_arrival(pt_ctx->link[i], next_arrival_time);
        if (arrival < next_arrival_time) {
            next_arrival_time = arrival;
            arrival_index = i;
        }
    }
    if (next_arrival_time < next_time) {
        next_time = next_arrival_time;
    }

    /* Check earliest packet departure */
    for (int i = 0; i < 3; i++) {
        uint64_t departure = picoquic_get_next_wake_time(pt_ctx->quic[i], pt_ctx->simulated_time);
        if (departure < next_departure_time) {
            next_departure_time = departure;
            departure_index = i;
        }
    }
    if (next_time > next_departure_time) {
        next_time = next_departure_time;
    }

    /* Update the time now */
    if (next_time > pt_ctx->simulated_time) {
        pt_ctx->simulated_time = next_time;
    }
    else {
        next_time = pt_ctx->simulated_time;
    }

    if (ret == 0) {
        /* Perform earliest action */
        if (next_arrival_time <= next_time) {
            /* Process next packet from simulated link */
            ret = picomask_test_packet_arrival(pt_ctx, arrival_index, is_active);
        }
        else {
            /* Prepare next packet from selected connection */
            ret = picomask_test_packet_departure(pt_ctx, departure_index, is_active);
        }
    }
    if (ret < 0) {
        DBG_PRINTF("Simulation fails at T=%" PRIu64, pt_ctx->simulated_time);
    }

    return ret;
}

/* Find the UDP context for the proxy connection. In our tests,
* we only have one control stream, so we do not differentiate
* between contexts. TODO: maybe support multiple steams.
 */
picomask_udp_ctx_t* picoquic_test_get_udp_ctx(picomask_test_ctx_t* pt_ctx)
{
    picomask_udp_ctx_t* udp_ctx = NULL;
    picomask_ctx_t* pm_ctx = pt_ctx->client_app_ctx;
    /* get the context associated with the requested IP and port */
    udp_ctx = picomask_udp_ctx_find(pm_ctx, (struct sockaddr*)&pt_ctx->addr[2]);
    return udp_ctx;
}

/* The generic test loop executes until the test function "loop_test_fn"
* returns a non zero value. That value will be positive if the test is
* successful, negative if something broke. */

typedef int(*picomask_loop_test)(picomask_test_ctx_t* pt_ctx);

/* The picomask_proxy_ready test returns 1 if the connection to the
* proxy is established properly.
 */
int picomask_proxy_ready(picomask_test_ctx_t* pt_ctx)
{
    int ret = 0;

    if (pt_ctx->cnx_to_proxy == NULL ||
        picoquic_get_cnx_state(pt_ctx->cnx_to_proxy) >= picoquic_state_ready) {
        ret = 1;
    }
    return ret;
}

int picomask_proxy_broken(picomask_test_ctx_t* pt_ctx)
{
    int ret = 0;

    if (pt_ctx->cnx_to_proxy == NULL ||
        picoquic_get_cnx_state(pt_ctx->cnx_to_proxy) > picoquic_state_ready) {
        ret = -1;
    }
    return ret;
}

/* The picomask_proxy_available test returns 1 if the connection to the
* proxy is validated by the server, -1 if something breaks before that.
 */
int picomask_proxy_available(picomask_test_ctx_t* pt_ctx)
{
    int ret = 0;

    if ((ret = picomask_proxy_broken(pt_ctx)) == 0){
        /* find the client side stream context, verify that it is upgraded */
        if (pt_ctx->client_h3_ctx == NULL) {
            ret = -1;
        }
        else {
            picomask_udp_ctx_t* udp_ctx = picoquic_test_get_udp_ctx(pt_ctx);

            if (udp_ctx != NULL) {
                h3zero_stream_ctx_t* stream_ctx = udp_ctx->h3_stream;
                if (stream_ctx != NULL && stream_ctx->is_upgraded) {
                    ret = 1;
                }
            }
        }
    }
    return ret;
}


/* The picomask_target_started test returns 1 if the first packet has been
* received by the proxy and queued.
 */
int picomask_target_broken(picomask_test_ctx_t* pt_ctx)
{
    int ret = 0;
    if (pt_ctx->cnx_to_target == NULL ||
        pt_ctx->cnx_to_target->cnx_state > picoquic_state_ready) {
        ret = -1;
    }
    return ret;
}

int picomask_target_started(picomask_test_ctx_t* pt_ctx)
{
    int ret = 0;

    if ((ret = picomask_proxy_broken(pt_ctx)) == 0 &&
        (ret = picomask_target_broken(pt_ctx)) == 0) {
        if (pt_ctx->cnx_to_target->cnx_state == picoquic_state_client_almost_ready) {
            ret = 1;
        }
    }
    return ret;
}

int picomask_target_ready(picomask_test_ctx_t* pt_ctx)
{
    int ret = 0;

    if ((ret = picomask_proxy_broken(pt_ctx)) == 0 &&
        (ret = picomask_target_broken(pt_ctx)) == 0) {
        if (pt_ctx->cnx_to_target->cnx_state == picoquic_state_ready) {
            ret = 1;
        }
    }
    return ret;
}


int picomask_target_disconnected(picomask_test_ctx_t* pt_ctx)
{
    int ret = 0;

    if ((ret = picomask_proxy_broken(pt_ctx)) == 0) {
        if (pt_ctx->cnx_to_target->cnx_state == picoquic_state_disconnected) {
            ret = 1;
        }
    }
    return ret;
}

int picomask_test_loop(picomask_test_ctx_t* pt_ctx, picomask_loop_test loop_test_fn)
{
    int ret = 0;
    int nb_trials_max = 1024;
    int nb_trials = 0;
    int nb_inactive = 0;
    int is_complete = 0;

    while (ret == 0 && nb_trials < nb_trials_max && nb_inactive < 128) {
        int is_active = 0;
        nb_trials++;

        ret = picomask_test_step(pt_ctx, &is_active);

        if ((is_complete = loop_test_fn(pt_ctx)) != 0) {
            break;
        }

        if (is_active) {
            nb_inactive = 0;
        }
        else {
            nb_inactive++;
        }
    }

    if (!is_complete || is_complete < 0) {
        ret = -1;
    }

    return ret;
}
/*
* Delete the configuration
*/

void picomask_test_release_server_ctx(picomask_test_ctx_t* pt_ctx)
{
    picohttp_server_path_item_t* path_item = (picohttp_server_path_item_t*)pt_ctx->server_context.path_table;

    if (path_item != NULL) {
        picomask_ctx_t* picomask_ctx = (picomask_ctx_t*)path_item->path_app_ctx;
        if (picomask_ctx != NULL) {
            picomask_ctx_release(picomask_ctx);
            free(picomask_ctx);
        }
        free(path_item);
    }
}

void picomask_test_delete(picomask_test_ctx_t* pt_ctx)
{
    if (pt_ctx->client_h3_ctx != NULL && pt_ctx->cnx_to_proxy != NULL) {
        h3zero_callback_delete_context(pt_ctx->cnx_to_proxy, pt_ctx->client_h3_ctx);
        pt_ctx->client_h3_ctx = NULL;
        picoquic_set_callback(pt_ctx->cnx_to_proxy, NULL, NULL);
    }

    if (pt_ctx->client_target_h3_ctx != NULL && pt_ctx->cnx_to_target != NULL) {
        h3zero_callback_delete_context(pt_ctx->cnx_to_target, pt_ctx->client_target_h3_ctx);
        pt_ctx->client_target_h3_ctx = NULL;
        picoquic_set_callback(pt_ctx->cnx_to_target, NULL, NULL);
    }

    for (int i = 0; i < 3; i++) {
        if (pt_ctx->quic[i] != NULL) {
            picoquic_free(pt_ctx->quic[i]);
            pt_ctx->quic[i] = NULL;
        }
    }
    if (pt_ctx->client_app_ctx != NULL) {
        picomask_ctx_release(pt_ctx->client_app_ctx);
        free(pt_ctx->client_app_ctx);
    }
    picomask_test_release_server_ctx(pt_ctx);

    for (int i = 0; i < 4; i++) {
        if (pt_ctx->link[i] != NULL) {
            picoquictest_sim_link_delete(pt_ctx->link[i]);
            pt_ctx->link[i] = NULL;
        }
    }
    free(pt_ctx);
}

/*
* test configuration.
*
* Build a test network with three nodes: client, proxy, target.
* - the client quic context is at quic[0]
* - the proxy context is at quic[1]
* - the target context is at quic [2]
* We also create 4 links:
* - link[0]: from client to proxy
* - link[1]: from proxy to client
* - link[2]: from target to proxy
* - link[3]: from proxy to target
*/


int picomask_test_set_server_ctx(picomask_test_ctx_t* pt_ctx)
{
    int ret = 0;
    picohttp_server_path_item_t* path_item = (picohttp_server_path_item_t*)calloc(1, sizeof(picohttp_server_path_item_t));
    picomask_ctx_t* picomask_ctx = (picomask_ctx_t*)malloc(sizeof(picomask_ctx_t));

    if (path_item == NULL || picomask_ctx == NULL ||
        picomask_ctx_init(picomask_ctx) != 0){
        ret = -1;
        if (path_item != NULL) {
            free(path_item);
            path_item = NULL;
        }
        if (picomask_ctx != NULL) {
            free(picomask_ctx);
            picomask_ctx = NULL;
        }
    } else {
        path_item->path = pt_ctx->path;
        path_item->path_length = strlen(pt_ctx->path);
        path_item->path_callback = picomask_callback;
        picomask_ctx->is_proxy_server = 1;
        path_item->path_app_ctx = (void*)picomask_ctx;
        path_item->connect_protocol = "connect-udp";
        path_item->connect_protocol_length = sizeof("connect-udp") - 1;

        pt_ctx->server_context.path_table = path_item;
        pt_ctx->server_context.path_table_nb = 1;
        pt_ctx->server_context.web_folder = NULL;
    }

    return ret;
}

picomask_test_ctx_t* picomask_test_config(void)
{
    int ret = 0;
    char test_server_cert_file[512];
    char test_server_key_file[512];
    char test_server_cert_store_file[512];
    picomask_test_ctx_t* pt_ctx = NULL;

    ret = picoquic_get_input_path(test_server_cert_file, sizeof(test_server_cert_file), picoquic_solution_dir,
        PICOQUIC_TEST_FILE_SERVER_CERT);

    if (ret == 0) {
        ret = picoquic_get_input_path(test_server_key_file, sizeof(test_server_key_file), picoquic_solution_dir,
            PICOQUIC_TEST_FILE_SERVER_KEY);
    }

    if (ret == 0) {
        ret = picoquic_get_input_path(test_server_cert_store_file, sizeof(test_server_cert_store_file), picoquic_solution_dir,
            PICOQUIC_TEST_FILE_CERT_STORE);
    }

    if (ret == 0) {
        pt_ctx = (picomask_test_ctx_t*)malloc(sizeof(picomask_test_ctx_t));
        if (pt_ctx == NULL) {
            ret = -1;
        }
        else {
            memset(pt_ctx, 0, sizeof(picomask_test_ctx_t));

            pt_ctx->alpn = "h3";
            pt_ctx->target_sni = PICOQUIC_TEST_SNI;
            pt_ctx->proxy_sni = PICOQUIC_TEST_SNI;
            pt_ctx->path = "/masque/udp";
            pt_ctx->path_template = "/masque/udp?h={target_host}&p={target_port}";

            pt_ctx->target_context.web_folder = ".";
            pt_ctx->target_context.path_table = NULL;
            pt_ctx->target_context.path_table_nb = 0;

            ret = picomask_test_set_server_ctx(pt_ctx);
        }
    }

    if (ret == 0) {
        /* Set addresses */
        for (int i = 0; i < 3; i++) {
            unsigned long h = 0xa0000001;
            struct sockaddr_in* a = (struct sockaddr_in*)&pt_ctx->addr[i];
            a->sin_family = AF_INET;
            a->sin_addr.s_addr = htonl(h + i);
            a->sin_port = htons(1234);
        }
        /* Create client context */
        pt_ctx->quic[0] = picoquic_create(8, NULL, NULL, test_server_cert_store_file, NULL,
            h3zero_callback,
            /* TODO: default client callback context */ NULL,
            NULL, NULL, NULL, pt_ctx->simulated_time,
            &pt_ctx->simulated_time,
            /* TODO -- should we store tickets? */NULL,
            NULL, 0);
        /* Create server context */
        pt_ctx->quic[1] = picoquic_create(8, test_server_cert_file, test_server_key_file, NULL, "h3",
            h3zero_callback,
            &pt_ctx->server_context,
            NULL, NULL, NULL, pt_ctx->simulated_time,
            &pt_ctx->simulated_time,
            /* TODO -- should we store tickets? */NULL,
            NULL, 0);
        /* Create target context */
        pt_ctx->quic[2] = picoquic_create(8, test_server_cert_file, test_server_key_file, NULL, "h3",
            h3zero_callback,
            &pt_ctx->target_context,
            NULL, NULL, NULL, pt_ctx->simulated_time,
            &pt_ctx->simulated_time,
            /* TODO -- should we store tickets? */NULL,
            NULL, 0);
        if (pt_ctx->quic[0] == NULL || pt_ctx->quic[1] == NULL || pt_ctx->quic[1] == NULL) {
            ret = -1;
        }
        /* Create links */
        for (int i = 0; ret == 0 && i < 4; i++) {
            if ((pt_ctx->link[i] = picoquictest_sim_link_create(0.01, 10000, NULL, 0, pt_ctx->simulated_time)) == NULL) {
                ret = -1;
            }
        }
    }

    if (ret < 0 && pt_ctx != NULL) {
        picomask_test_delete(pt_ctx);
        pt_ctx = NULL;
    }

    return pt_ctx;
}

/* Create a client connection to a specified address */
int picomask_test_cnx_create(picomask_test_ctx_t* pt_ctx, int create_udp_ctx)
{
    int ret = picomask_register_proxy_client(pt_ctx->quic[0], pt_ctx->proxy_sni,
        (struct sockaddr*)&pt_ctx->addr[1], pt_ctx->simulated_time, pt_ctx->path_template);

    if (ret == 0) {
        pt_ctx->client_app_ctx = pt_ctx->quic[0]->picomask_ctx;
        pt_ctx->cnx_to_proxy = pt_ctx->client_app_ctx->cnx;
        pt_ctx->client_h3_ctx = pt_ctx->client_app_ctx->h3_ctx;
    }
    if (ret == 0 && create_udp_ctx) {
        picomask_udp_ctx_t* udp_ctx = NULL;
        ret = picomask_connect_udp(pt_ctx->quic[0], NULL, (struct sockaddr*)&pt_ctx->addr[2], &udp_ctx);
    }
    return ret;
}

/* Create a connection from client to target. */
int picomask_test_target_cnx_create(picomask_test_ctx_t* pt_ctx)
{
    int ret = 0;
    picoquic_cnx_t* cnx = NULL;
    h3zero_callback_ctx_t* h3_ctx = NULL;

    /* use the generic H3 callback */
    /* Set the client callback context */
    if ((h3_ctx = h3zero_callback_create_context(NULL)) == NULL ||
        (cnx = picoquic_create_cnx(pt_ctx->quic[0], picoquic_null_connection_id, picoquic_null_connection_id,
            (struct sockaddr*)&pt_ctx->addr[2], pt_ctx->simulated_time, 0, pt_ctx->target_sni, pt_ctx->alpn, 1)) == NULL) {
        ret = -1;
    }
    if (ret == 0)
    {
        pt_ctx->cnx_to_target = cnx;
        pt_ctx->client_target_h3_ctx = h3_ctx;
        /* set default interface to force use of proxy */
        ret = picoquic_set_first_if_index(cnx, PICOQUIC_RESERVED_IF_INDEX);
        if (ret == 0) {
            /* TODO: Set transport parameters? */
            picoquic_set_callback(cnx, h3zero_callback, h3_ctx);
            /* Perform the initialization, settings and QPACK streams
            * TODO: should be done on "ready"
             */
            ret = h3zero_protocol_init_safe(cnx, h3_ctx);
        }
        /* TODO: Request a simple file */
        /* start */
        if (ret == 0) {
            ret = picoquic_start_client_cnx(cnx);
        }
    }
    return ret;
}

/* Test the formatting of the UDP path 
 */
typedef struct st_udp_path_test_t {
    char const* ip_address_text;
    uint16_t server_port;
    char const* path_template;
    char const* path_expansion;
} udp_path_test_t;

udp_path_test_t path_tests[] = {
    { "10.0.0.1", 443,
    "/.well-known/masque/udp/{target_host}/{target_port}/",
    "/.well-known/masque/udp/10.0.0.1/443/" },
    { "10.0.0.1", 4443,
    "/masque?h={target_host}&p={target_port}",
    "/masque?h=10.0.0.1&p=4443" },
    { "2001:db8::42", 443,
    "/masque{?target_host,target_port}",
    "/masque?target_host=2001%3Adb8%3A%3A42&target_port=443" }
};

int picomask_udp_path_test(void)
{
    int ret = 0;
    char text[256];
    size_t text_length;

    for (size_t i = 0; i < sizeof(path_tests) / sizeof(udp_path_test_t); i++) {
        struct sockaddr_storage server_address = { 0 };
        int is_name = 0;
        if ((ret = picoquic_get_server_address(path_tests[i].ip_address_text, path_tests[i].server_port, &server_address, &is_name)) == 0 && 
            (ret = picomask_expand_udp_path(text, sizeof(text), &text_length, path_tests[i].path_template,(struct sockaddr*)&server_address)) == 0){
            if (text_length != strlen(path_tests[i].path_expansion) ||
                memcmp(text, path_tests[i].path_expansion, text_length) != 0) {
                ret = -1;
            }
        }
    }
    return ret;
}

/*
* First test: verify that the UDP Connect context can be established,
* then that the connection through the proxy can be first established
* and then closed.
* 
* TODO: remove the UDP context when the connection disappears.
*/
int picomask_udp_test(void)
{
    int ret = 0;
    picomask_test_ctx_t* pt_ctx = picomask_test_config();

    if (pt_ctx == NULL) {
        ret = -1;
    }
    else {
        /* Create a client connection to the server, and a UDP context */
        ret = picomask_test_cnx_create(pt_ctx, 0);
    }

    if (ret == 0) {
        /* Establish the QUIC connection between client and proxy */
        picoquic_start_client_cnx(pt_ctx->cnx_to_proxy);
        ret = picomask_test_loop(pt_ctx, picomask_proxy_ready);
    }

    if (ret == 0) {
        /* start a connection to the target */
        ret = picomask_test_target_cnx_create(pt_ctx);
    }

    if (ret == 0) {
        /* Establish the control stream */
        ret = picomask_test_loop(pt_ctx, picomask_proxy_available);
    }

    if (ret == 0) {
        /* Queue first packet from client to target */
        ret = picomask_test_loop(pt_ctx, picomask_target_started);
    }

    if (ret == 0) {
        /* Finish establishing the client to target connection */
        ret = picomask_test_loop(pt_ctx, picomask_target_ready);
    }

    if (ret == 0) {
        /* Close the client to target connection */
        ret = picoquic_close(pt_ctx->cnx_to_target, 0);
    }

    if (ret == 0) {
        ret = picomask_test_loop(pt_ctx, picomask_target_disconnected);
    }
    

    if (pt_ctx != NULL) {
        /* Clear the context */
        picomask_test_delete(pt_ctx);
    }
    return ret;
}

/* Establish the client to proxy connection, start the client to target connection,
 * and wait until the connect-udp stream is available. */
static int picomask_test_establish(picomask_test_ctx_t* pt_ctx)
{
    int ret = picomask_test_cnx_create(pt_ctx, 0);

    if (ret == 0) {
        picoquic_start_client_cnx(pt_ctx->cnx_to_proxy);
        ret = picomask_test_loop(pt_ctx, picomask_proxy_ready);
    }
    if (ret == 0) {
        ret = picomask_test_target_cnx_create(pt_ctx);
    }
    if (ret == 0) {
        ret = picomask_test_loop(pt_ctx, picomask_proxy_available);
    }
    return ret;
}

/* Format a DATAGRAM frame for the connect-udp stream: quarter stream ID, context ID 0, then the forwarded packet */
static uint8_t* picomask_test_format_datagram(uint8_t* bytes, uint8_t* bytes_max, picomask_udp_ctx_t* udp_ctx)
{
    bytes = picoquic_frames_varint_encode(bytes, bytes_max, picoquic_frame_type_datagram);
    bytes = picoquic_frames_varint_encode(bytes, bytes_max, udp_ctx->h3_stream->stream_id / 4);
    bytes = picoquic_frames_varint_encode(bytes, bytes_max, 0);
    if (bytes != NULL && bytes + 32 <= bytes_max) {
        memset(bytes, 0x5a, 32);
        bytes += 32;
    }
    else {
        bytes = NULL;
    }
    return bytes;
}

/* Returns 1 once the proxy has a second, not yet validated tuple for the client, and sent its challenge */
static int picomask_new_tuple_pending(picomask_test_ctx_t* pt_ctx)
{
    picoquic_cnx_t* cnx_p = picoquic_get_first_cnx(pt_ctx->quic[1]);
    int ret = picomask_proxy_broken(pt_ctx);

    if (ret == 0 && cnx_p != NULL && cnx_p->path[0]->first_tuple->next_tuple != NULL &&
        cnx_p->path[0]->first_tuple->next_tuple->challenge_repeat_count > 0 &&
        !cnx_p->path[0]->first_tuple->next_tuple->challenge_verified) {
        ret = 1;
    }
    return ret;
}

/* The client NAT picks a new port while the client talks to the target through the proxy. */
int picomask_nat_test(void)
{
    int ret = 0;
    picomask_test_ctx_t* pt_ctx = picomask_test_config();

    if (pt_ctx == NULL) {
        ret = -1;
    }
    else {
        ret = picomask_test_establish(pt_ctx);
    }
    if (ret == 0) {
        picoquic_store_addr(&pt_ctx->alt_client_addr, (struct sockaddr*)&pt_ctx->addr[0]);
        ((struct sockaddr_in*)&pt_ctx->alt_client_addr)->sin_port = htons(4321);
        pt_ctx->is_nat_rebinding = 1;
        ret = picomask_test_loop(pt_ctx, picomask_target_ready);
    }
    if (ret == 0) {
        picoquic_cnx_t* cnx_p = picoquic_get_first_cnx(pt_ctx->quic[1]);

        if (cnx_p == NULL || picoquic_compare_addr((struct sockaddr*)&cnx_p->path[0]->first_tuple->peer_addr,
            (struct sockaddr*)&pt_ctx->alt_client_addr) != 0) {
            DBG_PRINTF("%s", "The proxy did not move to the new client address.\n");
            ret = -1;
        }
    }
    if (ret == 0) {
        ret = picoquic_close(pt_ctx->cnx_to_target, 0);
    }
    if (ret == 0) {
        ret = picomask_test_loop(pt_ctx, picomask_target_disconnected);
    }
    if (pt_ctx != NULL) {
        picomask_test_delete(pt_ctx);
    }
    return ret;
}

/* The client migrates, and answers the proxy challenge with a packet that carries
 * PATH_RESPONSE then a DATAGRAM. The proxy promotes the new tuple while decoding
 * the PATH_RESPONSE, then forwards the datagram on that tuple. */
int picomask_migration_datagram_test(void)
{
    int ret = 0;
    picomask_test_ctx_t* pt_ctx = picomask_test_config();

    if (pt_ctx == NULL) {
        ret = -1;
    }
    else {
        ret = picomask_test_establish(pt_ctx);
    }
    if (ret == 0) {
        picoquic_store_addr(&pt_ctx->alt_client_addr, (struct sockaddr*)&pt_ctx->addr[0]);
        ((struct sockaddr_in*)&pt_ctx->alt_client_addr)->sin_port = htons(4321);
        ret = picoquic_probe_new_path(pt_ctx->cnx_to_proxy, (struct sockaddr*)&pt_ctx->addr[1],
            (struct sockaddr*)&pt_ctx->alt_client_addr, pt_ctx->simulated_time);
    }
    if (ret == 0) {
        ret = picomask_test_loop(pt_ctx, picomask_new_tuple_pending);
    }
    if (ret == 0) {
        picoquic_cnx_t* cnx_p = picoquic_get_first_cnx(pt_ctx->quic[1]);
        picoquic_tuple_t* new_tuple = cnx_p->path[0]->first_tuple->next_tuple;
        picomask_udp_ctx_t* udp_ctx = picoquic_test_get_udp_ctx(pt_ctx);
        uint8_t frames[256];
        uint8_t* bytes = frames;
        uint8_t* bytes_max = frames + sizeof(frames);
        int more_data = 0;
        int is_pure_ack = 1;

        if (udp_ctx == NULL || udp_ctx->h3_stream == NULL) {
            DBG_PRINTF("%s", "No connect-udp stream.\n");
            ret = -1;
        }
        else {
            bytes = picoquic_format_path_response_frame(bytes, bytes_max, &more_data, &is_pure_ack, new_tuple->challenge[0]);
            bytes = picomask_test_format_datagram(bytes, bytes_max, udp_ctx);
            if (bytes == NULL) {
                ret = -1;
            }
            else {
                ret = picoquic_decode_frames(cnx_p, cnx_p->path[0], frames, (size_t)(bytes - frames), NULL, picoquic_epoch_1rtt,
                    (struct sockaddr*)&pt_ctx->alt_client_addr, (struct sockaddr*)&pt_ctx->addr[1], 0, 0, NULL, pt_ctx->simulated_time);
            }
        }
        if (ret == 0 && (cnx_p->path[0]->first_tuple != new_tuple || new_tuple->p_local_cnxid == NULL)) {
            DBG_PRINTF("%s", "The proxy path[0] has no local CID after the migration.\n");
            ret = -1;
        }
    }
    if (ret == 0) {
        ret = picomask_test_loop(pt_ctx, picomask_target_ready);
    }
    if (pt_ctx != NULL) {
        picomask_test_delete(pt_ctx);
    }
    return ret;
}

/* Find the first connect-udp stream of the client in the proxy, NULL if it was deleted */
static h3zero_stream_ctx_t* picomask_test_proxy_stream(picomask_test_ctx_t* pt_ctx)
{
    picoquic_cnx_t* cnx_p = picoquic_get_first_cnx(pt_ctx->quic[1]);
    h3zero_callback_ctx_t* h3_ctx = (cnx_p == NULL) ? NULL : (h3zero_callback_ctx_t*)picoquic_get_callback_context(cnx_p);

    return (h3_ctx == NULL) ? NULL : h3zero_find_stream(h3_ctx, 0);
}

/* Returns 1 once the proxy has released the association of the connect-udp stream */
static int picomask_proxy_released(picomask_test_ctx_t* pt_ctx)
{
    int ret = picomask_proxy_broken(pt_ctx);

    if (ret == 0) {
        h3zero_stream_ctx_t* stream_ctx = picomask_test_proxy_stream(pt_ctx);
        ret = (stream_ctx == NULL || stream_ctx->path_callback_ctx == NULL) ? 1 : 0;
    }
    return ret;
}

/* Returns 1 once the proxy has deleted the connect-udp stream */
static int picomask_proxy_stream_gone(picomask_test_ctx_t* pt_ctx)
{
    int ret = picomask_proxy_broken(pt_ctx);

    if (ret == 0 && picomask_test_proxy_stream(pt_ctx) == NULL) {
        ret = 1;
    }
    return ret;
}

/* The client closes the connect-udp stream with a reset (issue 2500) or a FIN, or asks the proxy to stop sending,
 * and datagrams still arrive for that stream. The proxy drops them and closes the stream, then the client reaches
 * the target on a new stream. */
static int picomask_close_datagram_test_one(picohttp_call_back_event_t close_event)
{
    int ret = 0;
    uint8_t frames[256];
    uint8_t* bytes = NULL;
    picomask_test_ctx_t* pt_ctx = picomask_test_config();

    if (pt_ctx == NULL) {
        ret = -1;
    }
    else {
        ret = picomask_test_establish(pt_ctx);
    }
    if (ret == 0) {
        picomask_udp_ctx_t* udp_ctx = picoquic_test_get_udp_ctx(pt_ctx);

        if (udp_ctx == NULL || udp_ctx->h3_stream == NULL || udp_ctx->h3_stream->stream_id != 0 ||
            (bytes = picomask_test_format_datagram(frames, frames + sizeof(frames), udp_ctx)) == NULL) {
            DBG_PRINTF("%s", "No connect-udp stream.\n");
            ret = -1;
        }
        else if (close_event == picohttp_callback_reset) {
            ret = h3zero_reset_stream(pt_ctx->cnx_to_proxy, udp_ctx->h3_stream, H3ZERO_REQUEST_CANCELLED);
        }
        else if (close_event == picohttp_callback_stop_sending) {
            ret = picoquic_stop_sending(pt_ctx->cnx_to_proxy, 0, H3ZERO_REQUEST_CANCELLED);
        }
        else {
            ret = picoquic_add_to_stream_with_ctx(pt_ctx->cnx_to_proxy, 0, NULL, 0, 1, udp_ctx->h3_stream);
        }
    }
    if (ret == 0) {
        ret = picomask_test_loop(pt_ctx, picomask_proxy_released);
    }
    if (ret == 0) {
        picoquic_cnx_t* cnx_p = picoquic_get_first_cnx(pt_ctx->quic[1]);
        h3zero_stream_ctx_t* stream_ctx = picomask_test_proxy_stream(pt_ctx);

        if (stream_ctx == NULL) {
            DBG_PRINTF("%s", "The stream was deleted before the datagram arrived.\n");
            ret = -1;
        }
        else {
            ret = picoquic_decode_frames(cnx_p, cnx_p->path[0], frames, (size_t)(bytes - frames), NULL, picoquic_epoch_1rtt,
                (struct sockaddr*)&pt_ctx->addr[0], (struct sockaddr*)&pt_ctx->addr[1], 0, 0, NULL, pt_ctx->simulated_time);
        }
        if (ret == 0) {
            /* Same thing if the datagram is passed directly to the callback */
            ret = picomask_callback(cnx_p, frames, (size_t)(bytes - frames), picohttp_callback_post_datagram, stream_ctx, NULL);
        }
        if (ret == 0 && h3zero_find_stream_prefix((h3zero_callback_ctx_t*)picoquic_get_callback_context(cnx_p), 0) != NULL) {
            DBG_PRINTF("%s", "The proxy still routes datagrams to the stream.\n");
            ret = -1;
        }
    }
    if (ret == 0) {
        ret = picomask_test_loop(pt_ctx, picomask_proxy_stream_gone);
    }
    if (ret == 0) {
        ret = picomask_test_loop(pt_ctx, picomask_target_ready);
    }
    if (pt_ctx != NULL) {
        picomask_test_delete(pt_ctx);
    }
    return ret;
}

int picomask_reset_datagram_test(void)
{
    return picomask_close_datagram_test_one(picohttp_callback_reset);
}

int picomask_fin_datagram_test(void)
{
    return picomask_close_datagram_test_one(picohttp_callback_post_fin);
}

/* Returns 1 once the client has released the UDP context of the first connect-udp stream */
static int picomask_client_released(picomask_test_ctx_t* pt_ctx)
{
    int ret = picomask_proxy_broken(pt_ctx);
    picomask_udp_ctx_t* udp_ctx = picoquic_test_get_udp_ctx(pt_ctx);

    if (ret == 0 && (udp_ctx == NULL || (udp_ctx->h3_stream != NULL && udp_ctx->h3_stream->stream_id != 0))) {
        ret = 1;
    }
    return ret;
}

/* The proxy asks the client to stop sending. The client closes the stream, and reaches the target on a new one. */
static int picomask_proxy_stop_sending_test_one(void)
{
    int ret = 0;
    picomask_test_ctx_t* pt_ctx = picomask_test_config();

    if (pt_ctx == NULL) {
        ret = -1;
    }
    else {
        ret = picomask_test_establish(pt_ctx);
    }
    if (ret == 0) {
        ret = picoquic_stop_sending(picoquic_get_first_cnx(pt_ctx->quic[1]), 0, H3ZERO_REQUEST_CANCELLED);
    }
    if (ret == 0) {
        ret = picomask_test_loop(pt_ctx, picomask_client_released);
    }
    if (ret == 0) {
        ret = picomask_test_loop(pt_ctx, picomask_proxy_stream_gone);
    }
    if (ret == 0) {
        ret = picomask_test_loop(pt_ctx, picomask_target_ready);
    }
    if (pt_ctx != NULL) {
        picomask_test_delete(pt_ctx);
    }
    return ret;
}

int picomask_stop_sending_test(void)
{
    int ret = picomask_close_datagram_test_one(picohttp_callback_stop_sending);

    if (ret == 0) {
        ret = picomask_proxy_stop_sending_test_one();
    }
    return ret;
}

/* Returns 1 once the proxy has refused the target */
static int picomask_target_refused(picomask_test_ctx_t* pt_ctx)
{
    int ret = picomask_proxy_broken(pt_ctx);
    picomask_udp_ctx_t* udp_ctx = picoquic_test_get_udp_ctx(pt_ctx);

    if (ret == 0 && udp_ctx != NULL && udp_ctx->is_refused) {
        ret = 1;
    }
    return ret;
}

/* Submit a packet to the target, and verify that it was dropped or that it opened the expected stream */
static int picomask_test_refused_packet(picomask_test_ctx_t* pt_ctx, uint64_t current_time, uint64_t expected_next_stream_id)
{
    uint8_t packet[64] = { 0 };
    size_t length = sizeof(packet);
    size_t msg_size = 0;
    int if_index = PICOQUIC_RESERVED_IF_INDEX;
    int ret = picomask_intercept(pt_ctx->quic[0], pt_ctx->client_app_ctx, current_time, packet, &length, &msg_size,
        &pt_ctx->addr[2], &pt_ctx->addr[0], &if_index);

    if (ret == 0 && (length != 0 ||
        picoquic_get_next_local_stream_id(pt_ctx->cnx_to_proxy, 0) != expected_next_stream_id)) {
        DBG_PRINTF("Unexpected next stream: %" PRIu64, picoquic_get_next_local_stream_id(pt_ctx->cnx_to_proxy, 0));
        ret = -1;
    }
    return ret;
}

/* The proxy refuses the target. The client drops the packets sent to that target during the
 * idle timeout, then tries again. The second refusal carries a body. It expires even if there is no idle timeout. */
int picomask_refused_test(void)
{
    int ret = 0;
    picomask_test_ctx_t* pt_ctx = picomask_test_config();

    if (pt_ctx == NULL) {
        ret = -1;
    }
    else {
        pt_ctx->path_template = "/no_such_path?h={target_host}&p={target_port}";
        ret = picomask_test_cnx_create(pt_ctx, 0);
    }
    if (ret == 0) {
        picoquic_start_client_cnx(pt_ctx->cnx_to_proxy);
        ret = picomask_test_loop(pt_ctx, picomask_proxy_ready);
    }
    if (ret == 0) {
        ret = picomask_test_target_cnx_create(pt_ctx);
    }
    if (ret == 0) {
        ret = picomask_test_loop(pt_ctx, picomask_target_refused);
    }
    if (ret == 0) {
        uint64_t retry_time = picoquic_test_get_udp_ctx(pt_ctx)->refused_time + pt_ctx->cnx_to_proxy->idle_timeout;

        if ((ret = picomask_test_refused_packet(pt_ctx, retry_time - 1, 4)) == 0) {
            ret = picomask_test_refused_packet(pt_ctx, retry_time, 8);
        }
    }
    if (ret == 0) {
        uint8_t buffer[256];
        uint8_t* bytes = h3zero_create_error_frame(&buffer[2], buffer + sizeof(buffer), "403", H3ZERO_USER_AGENT_STRING);

        if (bytes == NULL || bytes - &buffer[2] > 63 || picomask_target_refused(pt_ctx) != 0) {
            ret = -1;
        }
        else {
            buffer[0] = h3zero_frame_header;
            buffer[1] = (uint8_t)(bytes - &buffer[2]);
            *bytes++ = h3zero_frame_data;
            *bytes++ = 2;
            *bytes++ = 'n';
            *bytes++ = 'o';
            ret = h3zero_callback(pt_ctx->cnx_to_proxy, 4, buffer, (size_t)(bytes - buffer), picoquic_callback_stream_fin,
                pt_ctx->client_h3_ctx, NULL);
            if (ret == 0 && picomask_target_refused(pt_ctx) != 1) {
                ret = -1;
            }
        }
    }
    if (ret == 0) {
        uint64_t retry_time = picoquic_test_get_udp_ctx(pt_ctx)->refused_time + PICOQUIC_MICROSEC_HANDSHAKE_MAX;

        pt_ctx->cnx_to_proxy->idle_timeout = UINT64_MAX;
        if ((ret = picomask_test_refused_packet(pt_ctx, retry_time - 1, 8)) == 0) {
            ret = picomask_test_refused_packet(pt_ctx, retry_time, 12);
        }
    }
    if (pt_ctx != NULL) {
        picomask_test_delete(pt_ctx);
    }
    return ret;
}

/* If the connect request cannot be sent, there is no UDP context left, and no stream if the template is bad. */
int picomask_connect_error_test(void)
{
    int ret = 0;
    char long_text[1200];
    picomask_test_ctx_t* pt_ctx = picomask_test_config();

    memset(long_text, 'a', sizeof(long_text) - 1);
    long_text[sizeof(long_text) - 1] = 0;
    if (pt_ctx == NULL) {
        ret = -1;
    }
    else {
        ret = picomask_test_cnx_create(pt_ctx, 0);
    }
    for (int i = 0; ret == 0 && i < 2; i++) {
        /* First a path template that is too long, then an authority that is too long */
        picomask_udp_ctx_t* udp_ctx = NULL;
        uint64_t stream_id = picoquic_get_next_local_stream_id(pt_ctx->cnx_to_proxy, 0);

        pt_ctx->client_app_ctx->path_template = (i == 0) ? long_text : pt_ctx->path_template;
        if (picomask_connect_udp(pt_ctx->quic[0], (i == 0) ? NULL : long_text, (struct sockaddr*)&pt_ctx->addr[2], &udp_ctx) == 0 ||
            udp_ctx != NULL || picoquic_test_get_udp_ctx(pt_ctx) != NULL ||
            h3zero_find_stream(pt_ctx->client_h3_ctx, stream_id) != NULL ||
            h3zero_find_stream_prefix(pt_ctx->client_h3_ctx, stream_id) != NULL ||
            (i == 0 && picoquic_get_next_local_stream_id(pt_ctx->cnx_to_proxy, 0) != stream_id)) {
            DBG_PRINTF("Connect error %d not cleaned.", i);
            ret = -1;
        }
    }
    if (pt_ctx != NULL) {
        picomask_test_delete(pt_ctx);
    }
    return ret;
}

/* The client retires the proxy CID of the default tuple in a packet that arrives from a new
 * address, and that also carries a DATAGRAM. The proxy forwards it while path[0] has no local CID. */
int picomask_retire_datagram_test(void)
{
    int ret = 0;
    picomask_test_ctx_t* pt_ctx = picomask_test_config();

    if (pt_ctx == NULL) {
        ret = -1;
    }
    else {
        ret = picomask_test_establish(pt_ctx);
    }
    if (ret == 0) {
        picoquic_cnx_t* cnx_p = picoquic_get_first_cnx(pt_ctx->quic[1]);
        picoquic_local_cnxid_list_t* local_cnxid_list = picoquic_find_or_create_local_cnxid_list(cnx_p, 0, 0);
        picoquic_local_cnxid_t* l_cid = (local_cnxid_list == NULL) ? NULL : local_cnxid_list->local_cnxid_first;
        picomask_udp_ctx_t* udp_ctx = picoquic_test_get_udp_ctx(pt_ctx);
        picoquic_packet_header ph;
        picoquic_tuple_t* tuple = NULL;
        int path_id = -1;
        uint8_t frames[256];
        uint8_t* bytes = frames;
        uint8_t* bytes_max = frames + sizeof(frames);

        while (l_cid != NULL && (l_cid == cnx_p->path[0]->first_tuple->p_local_cnxid || l_cid->is_retired)) {
            l_cid = l_cid->next;
        }
        picoquic_store_addr(&pt_ctx->alt_client_addr, (struct sockaddr*)&pt_ctx->addr[0]);
        ((struct sockaddr_in*)&pt_ctx->alt_client_addr)->sin_port = htons(4321);
        if (l_cid == NULL || udp_ctx == NULL || udp_ctx->h3_stream == NULL) {
            DBG_PRINTF("%s", "No spare proxy CID, or no connect-udp stream.\n");
            ret = -1;
        }
        else {
            /* The packet arrives from a new address, on another proxy CID */
            memset(&ph, 0, sizeof(ph));
            ph.dest_cnx_id = l_cid->cnx_id;
            ret = picoquic_find_incoming_path(cnx_p, &ph, (struct sockaddr*)&pt_ctx->alt_client_addr, (struct sockaddr*)&pt_ctx->addr[1],
                0, pt_ctx->simulated_time, &path_id, &tuple);
        }
        if (ret == 0) {
            bytes = picoquic_frames_varint_encode(bytes, bytes_max, picoquic_frame_type_retire_connection_id);
            bytes = picoquic_frames_varint_encode(bytes, bytes_max, cnx_p->path[0]->first_tuple->p_local_cnxid->sequence);
            bytes = picomask_test_format_datagram(bytes, bytes_max, udp_ctx);
            if (bytes == NULL) {
                ret = -1;
            }
            else {
                ret = picoquic_decode_frames(cnx_p, cnx_p->path[0], frames, (size_t)(bytes - frames), NULL, picoquic_epoch_1rtt,
                    (struct sockaddr*)&pt_ctx->alt_client_addr, (struct sockaddr*)&pt_ctx->addr[1], 0, 0, l_cid, pt_ctx->simulated_time);
            }
        }
    }
    /* The simulation stops here: the client did not really retire that CID, so it would reject the replacement */
    if (pt_ctx != NULL) {
        picomask_test_delete(pt_ctx);
    }
    return ret;
}
