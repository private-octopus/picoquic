#include "picoquic_internal.h"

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

#include "picoquic.h"
#include "picoquic_internal.h"
#include "picoquic_utils.h"
#include "picoquic_unified_log.h"
#include "tls_api.h"
#include <stdlib.h>
#include <string.h>
#ifndef _WINDOWS
#include <sys/time.h>
#include <time.h>
#include <errno.h>
#endif
#include "picoquic_newreno.h"
#ifdef PICOQUIC_WITH_THREAD_CHECK
#ifdef _WINDOWS
#include <windows.h>
#else
#include <pthread.h>
#endif
#endif

/*
 * Supported versions. Specific versions may mandate different processing of different
 * formats.
 * The first version in the list is the preferred version.
 * The protection of clear text packets will be a function of the version negotiation.
 */

static uint8_t picoquic_cleartext_internal_test_1_salt[] = {
    0x30, 0x67, 0x16, 0xd7, 0x63, 0x75, 0xd5, 0x55,
    0x4b, 0x2f, 0x60, 0x5e, 0xef, 0x78, 0xd8, 0x33,
    0x3d, 0xc1, 0xca, 0x36
};

static uint8_t picoquic_cleartext_draft_23_salt[] = {
    0xc3, 0xee, 0xf7, 0x12, 0xc7, 0x2e, 0xbb, 0x5a,
    0x11, 0xa7, 0xd2, 0x43, 0x2b, 0xb4, 0x63, 0x65,
    0xbe, 0xf9, 0xf5, 0x02
};

uint8_t picoquic_retry_protection_key_25[32] = {
    0x65, 0x6e, 0x61, 0xe3, 0x36, 0xae, 0x94, 0x17, 0xf7, 0xf0, 0xed, 0xd8, 0xd7, 0x8d, 0x46, 0x1e,
    0x2a, 0xa7, 0x08, 0x4a, 0xba, 0x7a, 0x14, 0xc1, 0xe9, 0xf7, 0x26, 0xd5, 0x57, 0x09, 0x16, 0x9a };

static uint8_t picoquic_cleartext_draft_29_salt[] = {
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c,
    0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0,
    0x43, 0x90, 0xa8, 0x99
};

uint8_t picoquic_retry_protection_key_29[32] = {
    0x8b, 0x0d, 0x37, 0xeb, 0x85, 0x35, 0x02, 0x2e, 0xbc, 0x8d, 0x76, 0xa2, 0x07, 0xd8, 0x0d, 0xf2,
    0x26, 0x46, 0xec, 0x06, 0xdc, 0x80, 0x96, 0x42, 0xc3, 0x0a, 0x8b, 0xaa, 0x2b, 0xaa, 0xff, 0x4c };

static uint8_t picoquic_cleartext_v1_salt[] = {
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
    0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a
};

uint8_t picoquic_retry_protection_v1[32] = {
    0xd9, 0xc9, 0x94, 0x3e, 0x61, 0x01, 0xfd, 0x20, 0x00, 0x21, 0x50, 0x6b, 0xcc, 0x02, 0x81, 0x4c,
    0x73, 0x03, 0x0f, 0x25, 0xc7, 0x9d, 0x71, 0xce, 0x87, 0x6e, 0xca, 0x87, 0x6e, 0x6f, 0xca, 0x8e
};

static uint8_t picoquic_cleartext_v2_salt[] = {
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb,
    0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9
};

uint8_t picoquic_retry_protection_v2[32] = {
    0xc4, 0xdd, 0x24, 0x84, 0xd6, 0x81, 0xae, 0xfa,
    0x4f, 0xf4, 0xd6, 0x9c, 0x2c, 0x20, 0x29, 0x99,
    0x84, 0xa7, 0x65, 0xa5, 0xd3, 0xc3, 0x19, 0x82,
    0xf3, 0x8f, 0xc7, 0x41, 0x62, 0x15, 0x5e, 0x9f
};

/* In this version, we still provide support for the QUIC V2 draft, whose
 * codepoint is still declared as "provisional" in the IESG approved draft */

static uint8_t picoquic_cleartext_v2_draft_salt[] = {
    0xa7, 0x07, 0xc2, 0x03, 0xa5, 0x9b, 0x47, 0x18,
    0x4a, 0x1d, 0x62, 0xca, 0x57, 0x04, 0x06, 0xea,
    0x7a, 0xe3, 0xe5, 0xd3
};

uint8_t picoquic_retry_protection_v2_draft[32] = {
    0x34, 0x25, 0xc2, 0x0c, 0xf8, 0x87, 0x79, 0xdf,
    0x2f, 0xf7, 0x1e, 0x8a, 0xbf, 0xa7, 0x82, 0x49,
    0x89, 0x1e, 0x76, 0x3b, 0xbe, 0xd2, 0xf1, 0x3c,
    0x04, 0x83, 0x43, 0xd3, 0x48, 0xc0, 0x60, 0xe2
};

/* The update from field is populated with a zero terminated
 * array of version numbers from which update to the specified
 * version is allowed.
 */

uint32_t picoquic_version_upgrade_from_v1[] = { PICOQUIC_V1_VERSION, 0 };

/* The table of supported version is used for version negotiation,
 * and for documenting version specific parameters.
 */

const picoquic_version_parameters_t picoquic_supported_versions[] = {
    { PICOQUIC_V1_VERSION,
        sizeof(picoquic_cleartext_v1_salt),
        picoquic_cleartext_v1_salt,
        sizeof(picoquic_retry_protection_v1),
        picoquic_retry_protection_v1,
        PICOQUIC_LABEL_QUIC_V1_KEY_BASE,
        PICOQUIC_LABEL_V1_TRAFFIC_UPDATE,
        PICOQUIC_V1_VERSION,
        NULL },
    { PICOQUIC_V2_VERSION,
        sizeof(picoquic_cleartext_v2_salt),
        picoquic_cleartext_v2_salt,
        sizeof(picoquic_retry_protection_v2),
        picoquic_retry_protection_v2,
        PICOQUIC_LABEL_QUIC_V2_KEY_BASE,
        PICOQUIC_LABEL_V2_TRAFFIC_UPDATE,
        PICOQUIC_V2_VERSION,
        picoquic_version_upgrade_from_v1 },
    { PICOQUIC_V2_VERSION_DRAFT,
        sizeof(picoquic_cleartext_v2_draft_salt),
        picoquic_cleartext_v2_draft_salt,
        sizeof(picoquic_retry_protection_v2_draft),
        picoquic_retry_protection_v2_draft,
        PICOQUIC_LABEL_QUIC_V2_KEY_BASE,
        PICOQUIC_LABEL_V2_TRAFFIC_UPDATE,
        PICOQUIC_V2_VERSION,
        picoquic_version_upgrade_from_v1 },
    { PICOQUIC_POST_IESG_VERSION,
        sizeof(picoquic_cleartext_v1_salt),
        picoquic_cleartext_v1_salt,
        sizeof(picoquic_retry_protection_v1),
        picoquic_retry_protection_v1,
        PICOQUIC_LABEL_QUIC_V1_KEY_BASE,
        PICOQUIC_LABEL_V1_TRAFFIC_UPDATE,
        PICOQUIC_V1_VERSION,
        NULL },
    { PICOQUIC_TWENTYFIRST_INTEROP_VERSION,
        sizeof(picoquic_cleartext_v1_salt),
        picoquic_cleartext_v1_salt,
        sizeof(picoquic_retry_protection_v1),
        picoquic_retry_protection_v1,
        PICOQUIC_LABEL_QUIC_V1_KEY_BASE,
        PICOQUIC_LABEL_V1_TRAFFIC_UPDATE,
        PICOQUIC_V1_VERSION,
        NULL },
    { PICOQUIC_TWENTIETH_INTEROP_VERSION,
        sizeof(picoquic_cleartext_draft_29_salt),
        picoquic_cleartext_draft_29_salt,
        sizeof(picoquic_retry_protection_key_29),
        picoquic_retry_protection_key_29,
        PICOQUIC_LABEL_QUIC_V1_KEY_BASE,
        PICOQUIC_LABEL_V1_TRAFFIC_UPDATE,
        PICOQUIC_V1_VERSION,
        NULL },
    { PICOQUIC_TWENTIETH_PRE_INTEROP_VERSION,
        sizeof(picoquic_cleartext_draft_29_salt),
        picoquic_cleartext_draft_29_salt,
        sizeof(picoquic_retry_protection_key_29),
        picoquic_retry_protection_key_29,
        PICOQUIC_LABEL_QUIC_V1_KEY_BASE,
        PICOQUIC_LABEL_V1_TRAFFIC_UPDATE,
        PICOQUIC_V1_VERSION,
        NULL },
    { PICOQUIC_NINETEENTH_INTEROP_VERSION,
        sizeof(picoquic_cleartext_draft_29_salt),
        picoquic_cleartext_draft_29_salt,
        sizeof(picoquic_retry_protection_key_29),
        picoquic_retry_protection_key_29,
        PICOQUIC_LABEL_QUIC_V1_KEY_BASE,
        PICOQUIC_LABEL_V1_TRAFFIC_UPDATE,
        PICOQUIC_V1_VERSION,
        NULL },
    { PICOQUIC_NINETEENTH_BIS_INTEROP_VERSION,
        sizeof(picoquic_cleartext_draft_29_salt),
        picoquic_cleartext_draft_29_salt,
        sizeof(picoquic_retry_protection_key_29),
        picoquic_retry_protection_key_29,
        PICOQUIC_LABEL_QUIC_V1_KEY_BASE,
        PICOQUIC_LABEL_V1_TRAFFIC_UPDATE,
        PICOQUIC_V1_VERSION,
        NULL },
    { PICOQUIC_EIGHTEENTH_INTEROP_VERSION,
        sizeof(picoquic_cleartext_draft_23_salt),
        picoquic_cleartext_draft_23_salt,
        sizeof(picoquic_retry_protection_key_25),
        picoquic_retry_protection_key_25,
        PICOQUIC_LABEL_QUIC_V1_KEY_BASE,
        PICOQUIC_LABEL_V1_TRAFFIC_UPDATE,
        PICOQUIC_V1_VERSION,
        NULL },
    { PICOQUIC_SEVENTEENTH_INTEROP_VERSION,
        sizeof(picoquic_cleartext_draft_23_salt),
        picoquic_cleartext_draft_23_salt,
        sizeof(picoquic_retry_protection_key_25),
        picoquic_retry_protection_key_25,
        PICOQUIC_LABEL_QUIC_V1_KEY_BASE,
        PICOQUIC_LABEL_V1_TRAFFIC_UPDATE,
        PICOQUIC_V1_VERSION,
        NULL },
    { PICOQUIC_INTERNAL_TEST_VERSION_2,
        sizeof(picoquic_cleartext_internal_test_1_salt),
        picoquic_cleartext_internal_test_1_salt,
        sizeof(picoquic_retry_protection_key_25),
        picoquic_retry_protection_key_25,
        PICOQUIC_LABEL_QUIC_V1_KEY_BASE,
        PICOQUIC_LABEL_V1_TRAFFIC_UPDATE,
        PICOQUIC_V1_VERSION,
        NULL },
    { PICOQUIC_INTERNAL_TEST_VERSION_1,
        sizeof(picoquic_cleartext_internal_test_1_salt),
        picoquic_cleartext_internal_test_1_salt,
        sizeof(picoquic_retry_protection_key_25),
        picoquic_retry_protection_key_25,
        PICOQUIC_LABEL_QUIC_V1_KEY_BASE,
        PICOQUIC_LABEL_V1_TRAFFIC_UPDATE,
        PICOQUIC_V1_VERSION,
        NULL },
};

const size_t picoquic_nb_supported_versions = sizeof(picoquic_supported_versions) / sizeof(picoquic_version_parameters_t);

/*
* Structures used in the hash table of connections
*/

typedef struct st_picoquic_net_id_key_t {
    struct sockaddr_storage saddr;
    picoquic_cnx_t* cnx;
    picoquic_path_t* path;
    struct st_picoquic_net_id_key_t* next_net_id;
} picoquic_net_id_key_t;

typedef struct st_picoquic_net_secret_key_t {
    struct sockaddr_storage saddr;
    uint8_t reset_secret[PICOQUIC_RESET_SECRET_SIZE];
    picoquic_cnx_t* cnx;
} picoquic_net_secret_key_t;

/* Hash and compare for CNX hash tables */
static uint64_t picoquic_local_cnxid_hash(const void* key, const uint8_t * hash_seed)
{
    const picoquic_local_cnxid_t* l_cid = (const picoquic_local_cnxid_t*)key;
    return picoquic_connection_id_hash(&l_cid->cnx_id, hash_seed);
}

static int picoquic_local_cnxid_compare(const void* key1, const void* key2)
{
    const picoquic_local_cnxid_t* l_cid1 = (const picoquic_local_cnxid_t*)key1;
    const picoquic_local_cnxid_t* l_cid2 = (const picoquic_local_cnxid_t*)key2;

    return picoquic_compare_connection_id(&l_cid1->cnx_id, &l_cid2->cnx_id);
}

static picohash_item * picoquic_local_cnxid_to_item(const void* key)
{
    picoquic_local_cnxid_t* l_cid = (picoquic_local_cnxid_t*)key;

    return &l_cid->hash_item;
}

static uint64_t picoquic_net_id_hash(const void* key, const uint8_t* hash_seed)
{
    const picoquic_path_t* path_x = (const picoquic_path_t*)key;
    
    /* Using siphash, because secret and IP address are chosen by third parties*/
    return picoquic_hash_addr((struct sockaddr*) & path_x->registered_peer_addr, hash_seed);
}

static picohash_item * picoquic_local_netid_to_item(const void* key)
{
    picoquic_path_t* path_x = (picoquic_path_t*)key;

    return &path_x->net_id_hash_item;
}


static int picoquic_net_id_compare(const void* key1, const void* key2)
{
    const picoquic_path_t* path_x1 = (const picoquic_path_t*)key1;
    const picoquic_path_t* path_x2 = (const picoquic_path_t*)key2;

    return picoquic_compare_addr((struct sockaddr*) & path_x1->registered_peer_addr, (struct sockaddr*) & path_x2->registered_peer_addr);
}

static uint64_t picoquic_net_icid_hash(const void* key, const uint8_t* hash_seed)
{
    uint64_t h;
    uint8_t bytes[18 + PICOQUIC_CONNECTION_ID_MAX_SIZE];
    const picoquic_cnx_t* cnx = (const picoquic_cnx_t*)key;
    size_t l = picoquic_hash_addr_bytes((struct sockaddr*)&cnx->registered_icid_addr, bytes);
    memcpy(bytes + l, cnx->initial_cnxid.id, cnx->initial_cnxid.id_len);
    l += cnx->initial_cnxid.id_len;
    /* Using siphash, because CNX ID and IP address are chosen by third parties*/
    h = picohash_siphash(bytes, (uint32_t)l, hash_seed);
    return h;
}

static int picoquic_net_icid_compare(const void* key1, const void* key2)
{
    const picoquic_cnx_t* cnx1 = (const picoquic_cnx_t*)key1;
    const picoquic_cnx_t* cnx2 = (const picoquic_cnx_t*)key2;
    int ret = picoquic_compare_addr((struct sockaddr*) & cnx1->registered_icid_addr, (struct sockaddr*) & cnx2->registered_icid_addr);
    if (ret == 0) {
        ret = picoquic_compare_connection_id(&cnx1->initial_cnxid, &cnx2->initial_cnxid);
    }

    return ret;
}

static picohash_item * picoquic_net_icid_to_item(const void* key)
{
    picoquic_cnx_t* cnx = (picoquic_cnx_t*)key;

    return &cnx->registered_icid_item;
}

static uint64_t picoquic_net_secret_hash(const void* key, const uint8_t* hash_seed)
{
    uint64_t h;
    uint8_t bytes[18 + PICOQUIC_RESET_SECRET_SIZE];
    const picoquic_cnx_t* cnx = (const picoquic_cnx_t*)key;
    size_t l = picoquic_hash_addr_bytes((struct sockaddr*)&cnx->registered_secret_addr, bytes);
    memcpy(bytes + l, cnx->registered_reset_secret, PICOQUIC_RESET_SECRET_SIZE);
    l += PICOQUIC_RESET_SECRET_SIZE;
    /* Using siphash, because secret and IP address are chosen by third parties*/
    h = picohash_siphash(bytes, (uint32_t)l, hash_seed);
    return h;
}

static int picoquic_net_secret_compare(const void* key1, const void* key2)
{
    const picoquic_cnx_t* cnx1 = (const picoquic_cnx_t*)key1;
    const picoquic_cnx_t* cnx2 = (const picoquic_cnx_t*)key2;
    int ret = picoquic_compare_addr((struct sockaddr*) & cnx1->registered_secret_addr, (struct sockaddr*) & cnx2->registered_secret_addr);

    if (ret == 0) {
#ifdef PICOQUIC_USE_CONSTANT_TIME_MEMCMP
        ret = picoquic_constant_time_memcmp(cnx1->registered_reset_secret, cnx2->registered_reset_secret, PICOQUIC_RESET_SECRET_SIZE);
#else
        ret = memcmp(cnx1->registered_reset_secret, cnx2->registered_reset_secret, PICOQUIC_RESET_SECRET_SIZE);
#endif
    }
    return ret;
}

static picohash_item * picoquic_net_secret_to_item(const void* key)
{
    picoquic_cnx_t* cnx = (picoquic_cnx_t*)key;

    return &cnx->registered_reset_secret_item;
}

picoquic_packet_context_enum picoquic_context_from_epoch(int epoch)
{
    static picoquic_packet_context_enum const pc[4] = {
        picoquic_packet_context_initial,
        picoquic_packet_context_application,
        picoquic_packet_context_handshake,
        picoquic_packet_context_application
    };

    return (epoch >= 0 && epoch < 4) ? pc[epoch] : 0;
}

/* Management of issued tickets.
 * For each issued ticket, we create a ticket key:
 * - ticket id
 * - properties
 * The tickets are accessible through a hash table, keyed by ticket ID.
 * They are also organized as an LRU list, with a max number set by default
 * to the number of connections.
 */

static uint64_t picoquic_issued_ticket_hash(const void* key, const uint8_t* UNUSED(hash_seed))
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(hash_seed);
#endif
    const picoquic_issued_ticket_t* ticket_key = (const picoquic_issued_ticket_t*)key;

    return ticket_key->ticket_id;
}

static int picoquic_issued_ticket_compare(const void* key1, const void* key2)
{
    const picoquic_issued_ticket_t* ticket_key1 = (const picoquic_issued_ticket_t*)key1;
    const picoquic_issued_ticket_t* ticket_key2 = (const picoquic_issued_ticket_t*)key2;
    int ret = (ticket_key1->ticket_id == ticket_key2->ticket_id)?0:1;

    return ret;
}

picohash_item* picoquic_issued_ticket_key_to_item(const void* key)
{
    picoquic_issued_ticket_t* ticket_key = (picoquic_issued_ticket_t*)key;

    return &ticket_key->hash_item;
}

picoquic_issued_ticket_t* picoquic_retrieve_issued_ticket(picoquic_quic_t* quic,
    uint64_t ticket_id)
{
    picoquic_issued_ticket_t* ret = NULL;
    picohash_item* item;
    picoquic_issued_ticket_t key;

    memset(&key, 0, sizeof(key));
    key.ticket_id = ticket_id;

    item = picohash_retrieve(quic->table_issued_tickets, &key);

    if (item != NULL) {
        ret = (picoquic_issued_ticket_t*)item->key;
    }
    return ret;
}

static void picoquic_update_issued_ticket(
    picoquic_issued_ticket_t* ticket,
    uint64_t rtt,
    uint64_t cwin,
    const uint8_t* ip_addr,
    uint8_t ip_addr_length)
{
    /* Update in place */
    if (ip_addr_length > PICOQUIC_STORED_IP_MAX) {
        ip_addr_length = PICOQUIC_STORED_IP_MAX;
    }
    ticket->ip_addr_length = ip_addr_length;
    if (ip_addr_length > 0) {
        memcpy(ticket->ip_addr, ip_addr, ip_addr_length);
    }
    ticket->rtt = rtt;
    ticket->cwin = cwin;
}

static void picoquic_delete_issued_ticket(picoquic_quic_t* quic, picoquic_issued_ticket_t* ticket)
{
    /* Update the linked list */
    if (ticket->next_ticket == NULL) {
        quic->table_issued_tickets_last = ticket->previous_ticket;
    }
    else {
        ticket->next_ticket->previous_ticket = ticket->previous_ticket;
    }

    if (ticket->previous_ticket == NULL) {
        quic->table_issued_tickets_first = ticket->next_ticket;
    }
    else {
        ticket->previous_ticket->next_ticket = ticket->next_ticket;
    }

    picohash_delete_key(quic->table_issued_tickets, ticket, 1);

    if (quic->table_issued_tickets_nb > 0) {
        quic->table_issued_tickets_nb--;
    }
}

int picoquic_remember_issued_ticket(picoquic_quic_t* quic,
    uint64_t ticket_id,
    uint64_t rtt,
    uint64_t cwin,
    const uint8_t* ip_addr,
    uint8_t ip_addr_length)
{
    int ret = 0;

    picoquic_issued_ticket_t* ticket = picoquic_retrieve_issued_ticket(quic,
        ticket_id);
    if (ticket != NULL) {
        picoquic_update_issued_ticket(ticket, rtt, cwin, ip_addr, ip_addr_length);
    }
    else {
        while (quic->table_issued_tickets_nb > quic->max_number_connections) {
            picoquic_delete_issued_ticket(quic, quic->table_issued_tickets_last);
        }
        ticket = (picoquic_issued_ticket_t*)malloc(sizeof(picoquic_issued_ticket_t));
        if (ticket != NULL) {
            memset(ticket, 0, sizeof(picoquic_issued_ticket_t));
            ticket->ticket_id = ticket_id;
            picoquic_update_issued_ticket(ticket, rtt, cwin, ip_addr, ip_addr_length);
            ticket->next_ticket = quic->table_issued_tickets_first;
            quic->table_issued_tickets_first = ticket;
            if (ticket->next_ticket == NULL) {
                quic->table_issued_tickets_last = ticket;
            }
            else {
                ticket->next_ticket->previous_ticket = ticket;
            }
            picohash_insert(quic->table_issued_tickets, ticket);
            quic->table_issued_tickets_nb++;
        }
        else {
            ret = PICOQUIC_ERROR_MEMORY;
        }
    }

    return ret;
}

/* Token reuse management */

static int64_t picoquic_registered_token_compare(void* l, void* r)
{
    /* STream values are from 0 to 2^62-1, which means we are not worried with rollover */
    picoquic_registered_token_t* rt_l = (picoquic_registered_token_t*)l;
    picoquic_registered_token_t* rt_r = (picoquic_registered_token_t*)r;
    int64_t ret = 0;
    if (rt_l->token_time == rt_r->token_time) {
        if (rt_l->token_hash > rt_r->token_hash) {
            ret = 1;
        }
        else if (rt_l->token_hash < rt_r->token_hash) {
            ret = -1;
        }
    }
    else if (rt_l->token_time > rt_r->token_time) {
        ret = 1;
    }
    else {
        ret = -1;
    }
    return ret;
}

static picosplay_node_t* picoquic_registered_token_create(void* value)
{
    return &((picoquic_registered_token_t*)value)->registered_token_node;
}


static void* picoquic_registered_token_value(picosplay_node_t* node)
{
    return (void*)((node == NULL)?NULL:((char*)node - offsetof(struct st_picoquic_registered_token_t, registered_token_node)));
}

static void picoquic_registered_token_delete(void* UNUSED(tree), picosplay_node_t* node)
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(tree);
#endif
    picoquic_registered_token_t* rt = (picoquic_registered_token_t*)picoquic_registered_token_value(node);
    free(rt);
}

int picoquic_registered_token_check_reuse(picoquic_quic_t * quic,
    const uint8_t * token, size_t token_length, uint64_t expiry_time)
{
    int ret = -1;
    if (token_length >= 8) {
        picoquic_registered_token_t* rt = (picoquic_registered_token_t*)malloc(sizeof(picoquic_registered_token_t));
        if (rt != NULL) {
            picosplay_node_t* rt_n = NULL;
            memset(rt, 0, sizeof(picoquic_registered_token_t));
            rt->token_time = expiry_time;
            rt->token_hash = PICOPARSE_64(token + token_length - 8);
            rt->count = 1;
            rt_n = picosplay_find(&quic->token_reuse_tree, rt);
            if (rt_n != NULL) {
                free(rt);
                rt = (picoquic_registered_token_t*)picoquic_registered_token_value(rt_n);
                rt->count++;
                DBG_PRINTF("Token reuse detected, count=%d", rt->count);
            }
            else {
                /* Set an arbitrary limit to size of token tree to avoid infinite growth. */
                if ((size_t)quic->token_reuse_tree.size < quic->max_number_connections*32) {
                    (void)picosplay_insert(&quic->token_reuse_tree, rt);
                    ret = 0;
                }
                else {
                    /* If the reuse store is full, consider the token as invalid. */
                    free(rt);
                }
            }
        }
    }

    return ret;
}

void picoquic_registered_token_clear(picoquic_quic_t* quic, uint64_t expiry_time_max)
{
    int end_reached = 0;
    do {
        picoquic_registered_token_t* rt_first = (picoquic_registered_token_t*)
            picoquic_registered_token_value(picosplay_first(&quic->token_reuse_tree));
        if (rt_first == NULL || rt_first->token_time >= expiry_time_max) {
            end_reached = 1;
        }
        else {
            picosplay_delete_hint(&quic->token_reuse_tree, &rt_first->registered_token_node);
        }
    } while (!end_reached);
}

int picoquic_adjust_max_connections(picoquic_quic_t * quic, uint32_t max_nb_connections)
{
    PICOQUIC_THREAD_CHECK(quic);

    if (max_nb_connections <= quic->max_number_connections) {
        quic->tentative_max_number_connections = max_nb_connections;
        return 0;
    }

    return -1;
}

uint32_t picoquic_current_number_connections(picoquic_quic_t * quic)
{
    PICOQUIC_THREAD_CHECK(quic);
    return quic->current_number_connections;
}

/* Forward reference */
static void picoquic_wake_list_init(picoquic_quic_t* quic);

/* Callback used when none is specified: any event is treated as an error */
static int null_callback_function(picoquic_cnx_t* cnx,
    uint64_t UNUSED(stream_id), uint8_t* UNUSED(bytes), size_t UNUSED(length),
    picoquic_call_back_event_t fin_or_event, void* UNUSED(callback_ctx), void* UNUSED(stream_ctx))
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(stream_id);
    UNREFERENCED_PARAMETER(bytes);
    UNREFERENCED_PARAMETER(length);
    UNREFERENCED_PARAMETER(callback_ctx);
    UNREFERENCED_PARAMETER(stream_ctx);
#endif
    picoquic_log_app_message(cnx, "No application callback, event %d rejected", (int)fin_or_event);
    return -1;
}

/* QUIC context create and dispose */
picoquic_quic_t* picoquic_create(uint32_t max_nb_connections,
    char const* cert_file_name,
    char const* key_file_name, 
    char const * cert_root_file_name,
    char const* default_alpn,
    picoquic_stream_data_cb_fn default_callback_fn,
    void* default_callback_ctx,
    picoquic_connection_id_cb_fn cnx_id_callback,
    void* cnx_id_callback_ctx,
    uint8_t reset_seed[PICOQUIC_RESET_SECRET_SIZE],
    uint64_t current_time,
    uint64_t* p_simulated_time,
    char const* ticket_file_name,
    const uint8_t* ticket_encryption_key,
    size_t ticket_encryption_key_length)
{
    picoquic_quic_t* quic = (picoquic_quic_t*)malloc(sizeof(picoquic_quic_t));
    int ret = 0;

    if (quic != NULL) {
        /* TODO: winsock init */
        /* TODO: open UDP sockets - maybe */
        memset(quic, 0, sizeof(picoquic_quic_t));

        quic->default_callback_fn = (default_callback_fn == NULL)? null_callback_function: default_callback_fn;
        quic->default_callback_ctx = default_callback_ctx;
        quic->default_congestion_alg = PICOQUIC_DEFAULT_CONGESTION_ALGORITHM;
        quic->default_alpn = picoquic_string_duplicate(default_alpn);
        quic->tls_cert_root_file_name = picoquic_string_duplicate(cert_root_file_name);
        quic->cnx_id_callback_fn = cnx_id_callback;
        quic->cnx_id_callback_ctx = cnx_id_callback_ctx;
        quic->p_simulated_time = p_simulated_time;
        quic->local_cnxid_length = 8; /* TODO: should be lower on clients-only implementation */
        quic->padding_multiple_default = 0; /* TODO: consider default = 128 */
        quic->padding_minsize_default = PICOQUIC_RESET_PACKET_MIN_SIZE;
        quic->crypto_epoch_length_max = 0;
        quic->max_simultaneous_logs = PICOQUIC_DEFAULT_SIMULTANEOUS_LOGS;
        quic->max_half_open_before_retry = PICOQUIC_DEFAULT_HALF_OPEN_RETRY_THRESHOLD;
        quic->default_lossbit_policy = 0; /* For compatibility with old behavior. Consider 0 */
        quic->local_cnxid_ttl = UINT64_MAX;
        quic->stateless_reset_next_time = current_time;
        quic->stateless_reset_min_interval = PICOQUIC_MICROSEC_STATELESS_RESET_INTERVAL_DEFAULT;
        quic->default_stream_priority = PICOQUIC_DEFAULT_STREAM_PRIORITY;
        quic->default_datagram_priority = PICOQUIC_DEFAULT_STREAM_PRIORITY;
        quic->cwin_max = UINT64_MAX;
        quic->sequence_hole_pseudo_period = PICOQUIC_DEFAULT_HOLE_PERIOD;

        picoquic_init_transport_parameters(&quic->default_tp);

        quic->random_initial = 1;
        picoquic_wake_list_init(quic);

        if (cnx_id_callback != NULL) {
            quic->unconditional_cnx_id = 1;
        }
        if (ticket_file_name != NULL) {
            quic->ticket_file_name = ticket_file_name;
        }

        if (ret == 0) {
            size_t max_cnx4 = 0;
            size_t max_cnx_by_id = 0;
            if (max_nb_connections == 0) {
                max_nb_connections = 1;
            }

            quic->tentative_max_number_connections = max_nb_connections;
            quic->max_number_connections = max_nb_connections;
            /* use a factor 4 to reduce risk of hash collisions. */
            max_cnx4 = 4 * (size_t)max_nb_connections;
            /* Each connection can hold up to PICOQUIC_NB_TUPLE_TARGET local CIDs */
            max_cnx_by_id = max_cnx4 * PICOQUIC_NB_TUPLE_TARGET;

            if (max_cnx4 < (size_t)max_nb_connections ||
                max_cnx_by_id < max_cnx4 ||
                (quic->table_cnx_by_id = picohash_create_ex(max_cnx_by_id,
                picoquic_local_cnxid_hash, picoquic_local_cnxid_compare, picoquic_local_cnxid_to_item, quic->hash_seed)) == NULL ||
                (quic->table_cnx_by_net = picohash_create_ex((size_t)max_nb_connections * 4,
                    picoquic_net_id_hash, picoquic_net_id_compare, picoquic_local_netid_to_item, quic->hash_seed)) == NULL ||
                (quic->table_cnx_by_icid = picohash_create_ex((size_t)max_nb_connections,
                    picoquic_net_icid_hash, picoquic_net_icid_compare, picoquic_net_icid_to_item, quic->hash_seed)) == NULL ||
                (quic->table_cnx_by_secret = picohash_create_ex((size_t)max_nb_connections * 4,
                    picoquic_net_secret_hash, picoquic_net_secret_compare, picoquic_net_secret_to_item, quic->hash_seed)) == NULL ||
                (quic->table_issued_tickets = picohash_create_ex((size_t)max_nb_connections,
                    picoquic_issued_ticket_hash, picoquic_issued_ticket_compare, picoquic_issued_ticket_key_to_item, quic->hash_seed)) == NULL) {
                ret = -1;
                DBG_PRINTF("%s", "Cannot initialize hash tables\n");
            }
            else {
                picosplay_init_tree(&quic->token_reuse_tree, picoquic_registered_token_compare,
                    picoquic_registered_token_create, picoquic_registered_token_delete, picoquic_registered_token_value);
                if (picoquic_master_tlscontext(quic, cert_file_name, key_file_name, cert_root_file_name, ticket_encryption_key, ticket_encryption_key_length) != 0) {
                    ret = -1;
                    DBG_PRINTF("%s", "Cannot create TLS context \n");
                }
                else {
                    /* In the absence of certificate or key, we assume that this is a client only context */
                    quic->enforce_client_only = (cert_file_name == NULL || key_file_name == NULL);
                    /* the random generator was initialized as part of the TLS context.
                     * Use it to create the seed for generating the per context stateless
                     * resets and the retry tokens */

                    if (!reset_seed)
                        picoquic_crypto_random(quic, quic->reset_seed, sizeof(quic->reset_seed));
                    else
                        memcpy(quic->reset_seed, reset_seed, sizeof(quic->reset_seed));

                    picoquic_crypto_random(quic, quic->retry_seed, sizeof(quic->retry_seed));
                    picoquic_crypto_random(quic, quic->hash_seed, sizeof(quic->hash_seed));

                    /* If there is no root certificate context specified, use a null certifier. */
                    /* Load tickets */
                    if (quic->ticket_file_name != NULL) {
                        ret = picoquic_load_tickets(quic, ticket_file_name);

                        if (ret == PICOQUIC_ERROR_NO_SUCH_FILE) {
                            DBG_PRINTF("Ticket file <%s> not created yet.\n", ticket_file_name);
                            ret = 0;
                        }
                        else if (ret != 0) {
                            DBG_PRINTF("Cannot load tickets from <%s>\n", ticket_file_name);
                            ret = 0;
                        }
                    }
                }
            }
        }

        if (ret != 0) {
            picoquic_free(quic);
            quic = NULL;
        }
    }

    return quic;
}

int picoquic_load_token_file(picoquic_quic_t* quic, char const * token_file_name)
{
    int ret;
    PICOQUIC_THREAD_CHECK(quic);
    ret = picoquic_load_tokens(quic, token_file_name);

    if (ret == PICOQUIC_ERROR_NO_SUCH_FILE) {
        DBG_PRINTF("Ticket file <%s> not created yet.\n", token_file_name);
        ret = 0;
    }
    else if (ret != 0) {
        DBG_PRINTF("Cannot load tickets from <%s>\n", token_file_name);
    }

    if (ret == 0) {
        quic->token_file_name = token_file_name;
    }

    return ret;
}

int picoquic_set_default_tp(picoquic_quic_t* quic, picoquic_tp_t * tp)
{
    int ret = 0;
    PICOQUIC_THREAD_CHECK(quic);

    if (tp == NULL) {
        picoquic_init_transport_parameters(&quic->default_tp);
    }
    else {
        memcpy(&quic->default_tp, tp, sizeof(picoquic_tp_t));
    }

    return ret;
}

picoquic_tp_t const* picoquic_get_default_tp(picoquic_quic_t* quic)
{
    PICOQUIC_THREAD_CHECK(quic);
    return &quic->default_tp;
}

static int picoquic_set_tp_value_by_type(picoquic_tp_t* tp, uint64_t tp_type, uint64_t tp_value)
{
    int ret = 0;
    switch (tp_type) {
    case picoquic_tp_idle_timeout:
        tp->max_idle_timeout = tp_value;
        break;
    case picoquic_tp_max_packet_size:
        tp->max_packet_size = (uint32_t)tp_value;
        break;
    case picoquic_tp_initial_max_data:
        tp->initial_max_data = tp_value;
        break;
    case picoquic_tp_initial_max_stream_data_bidi_local:
        tp->initial_max_stream_data_bidi_local = tp_value;
        break;
    case picoquic_tp_initial_max_stream_data_bidi_remote:
        tp->initial_max_stream_data_bidi_remote = tp_value;
        break;
    case picoquic_tp_initial_max_stream_data_uni:
        tp->initial_max_stream_data_uni = tp_value;
        break;
    case picoquic_tp_initial_max_streams_bidi:
        tp->initial_max_streams_bidi = tp_value;
        break;
    case picoquic_tp_initial_max_streams_uni:
        tp->initial_max_streams_uni = tp_value;
        break;
    case picoquic_tp_ack_delay_exponent:
        tp->ack_delay_exponent = (uint8_t)tp_value;
        break;
    case picoquic_tp_max_ack_delay:
        tp->max_ack_delay = (uint32_t)tp_value;
        break;
    case picoquic_tp_disable_migration:
        tp->migration_disabled = (tp_value != 0);
        break;
    case picoquic_tp_active_connection_id_limit:
        tp->active_connection_id_limit = (uint32_t)tp_value;
        break;
    case picoquic_tp_max_datagram_frame_size:
        tp->max_datagram_frame_size = (uint32_t)tp_value;
        break;
    case picoquic_tp_enable_loss_bit:
        tp->enable_loss_bit = (tp_value != 0);
        break;
    case picoquic_tp_min_ack_delay:
        tp->min_ack_delay = tp_value;
        break;
    case picoquic_tp_enable_time_stamp:
        tp->enable_time_stamp = (int)tp_value;
        break;
    case picoquic_tp_grease_quic_bit:
        tp->max_idle_timeout = (tp_value != 0);
        break;
    case picoquic_tp_enable_bdp_frame:
        tp->enable_bdp_frame = (tp_value != 0);
        break;
    case picoquic_tp_initial_max_path_id:
        tp->initial_max_path_id = tp_value;
        break;
    case picoquic_tp_address_discovery:
        tp->max_idle_timeout = (int)tp_value;
        break;
    case picoquic_tp_reset_stream_at_old:
    case picoquic_tp_reset_stream_at:
        tp->is_reset_stream_at_enabled = (tp_value != 0);
        break;
    default:
        ret = -1;
        break;
    }
    return ret;
}

int picoquic_set_default_tp_value(picoquic_quic_t* quic, uint64_t tp_type, uint64_t tp_value)
{
    PICOQUIC_THREAD_CHECK(quic);
    return picoquic_set_tp_value_by_type(&quic->default_tp, tp_type, tp_value);
}

void picoquic_set_default_padding(picoquic_quic_t* quic, uint32_t padding_multiple, uint32_t padding_minsize)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->padding_minsize_default = padding_minsize;
    quic->padding_multiple_default = padding_multiple;
}

int picoquic_set_default_spinbit_policy(picoquic_quic_t * quic, picoquic_spinbit_version_enum default_spinbit_policy)
{
    int ret = 0;
    PICOQUIC_THREAD_CHECK(quic);

    if (default_spinbit_policy <= picoquic_spinbit_on) {
        quic->default_spin_policy = default_spinbit_policy;
    }
    else {
        ret = -1;
    }
    return ret;
}

int picoquic_set_spinbit_policy(picoquic_cnx_t* cnx, picoquic_spinbit_version_enum spinbit_policy)
{
    int ret = 0;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    if (spinbit_policy < picoquic_spinbit_on) {
        cnx->spin_policy = spinbit_policy;
    }
    else
    {
        ret = -1;
    }
    return ret;
}

void picoquic_set_default_lossbit_policy(picoquic_quic_t* quic, picoquic_lossbit_version_enum default_lossbit_policy)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->default_lossbit_policy = default_lossbit_policy;
    quic->default_tp.enable_loss_bit = (int)default_lossbit_policy;
}

void picoquic_set_default_multipath_option(picoquic_quic_t* quic, int multipath_option)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->default_multipath_option = multipath_option;

    if (multipath_option & 1) {
        quic->default_tp.initial_max_path_id = 2;
    }
}

void picoquic_set_default_address_discovery_mode(picoquic_quic_t* quic, int mode)
{
    PICOQUIC_THREAD_CHECK(quic);
    if (mode > 0 && mode <= 3) {
        quic->default_tp.address_discovery_mode = mode;
    }
    else
    {
        quic->default_tp.address_discovery_mode = 0;
    }
}

void picoquic_set_cwin_max(picoquic_quic_t* quic, uint64_t cwin_max)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->cwin_max = (cwin_max == 0) ? UINT64_MAX : cwin_max;
}

void picoquic_set_max_data_control(picoquic_quic_t* quic, uint64_t max_data)
{
    picoquic_cnx_t* cnx;
    PICOQUIC_THREAD_CHECK(quic);
    cnx = quic->cnx_list;
    quic->max_data_limit = max_data;

    quic->default_tp.initial_max_data = max_data;

    while (cnx != NULL) {
        /* If the connection is not yet initialized, reset the maxdata parameter */
        if (cnx->client_mode &&
            cnx->cnx_state == picoquic_state_client_init &&
            cnx->tls_stream[0].sent_offset == 0 &&
            cnx->tls_stream[0].send_queue == NULL){
            cnx->local_parameters.initial_max_data = max_data;
            cnx->maxdata_local = max_data;
        }
        cnx = cnx->next_in_table;
    }
}

void picoquic_set_default_idle_timeout(picoquic_quic_t* quic, uint64_t idle_timeout_ms)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->default_tp.max_idle_timeout = idle_timeout_ms;
}

void picoquic_set_default_handshake_timeout(picoquic_quic_t* quic, uint64_t handshake_timeout_us)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->default_handshake_timeout = handshake_timeout_us;
}

void picoquic_set_default_crypto_epoch_length(picoquic_quic_t* quic, uint64_t crypto_epoch_length_max)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->crypto_epoch_length_max = (crypto_epoch_length_max == 0) ?
        PICOQUIC_DEFAULT_CRYPTO_EPOCH_LENGTH : crypto_epoch_length_max;
}

uint64_t picoquic_get_default_crypto_epoch_length(picoquic_quic_t* quic)
{
    PICOQUIC_THREAD_CHECK(quic);
    return quic->crypto_epoch_length_max;
}

void picoquic_set_crypto_epoch_length(picoquic_cnx_t* cnx, uint64_t crypto_epoch_length_max)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    cnx->crypto_epoch_length_max = (crypto_epoch_length_max == 0) ?
        PICOQUIC_DEFAULT_CRYPTO_EPOCH_LENGTH : crypto_epoch_length_max;
}

uint64_t picoquic_get_crypto_epoch_length(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return cnx->crypto_epoch_length_max;
}


uint8_t picoquic_get_local_cid_length(picoquic_quic_t* quic)
{
    PICOQUIC_THREAD_CHECK(quic);
    return quic->local_cnxid_length;
}

int picoquic_is_local_cid(picoquic_quic_t* quic, picoquic_connection_id_t* cid)
{
    PICOQUIC_THREAD_CHECK(quic);
    return (cid->id_len == quic->local_cnxid_length &&
        picoquic_cnx_by_id(quic, *cid, NULL) != NULL);
}

void picoquic_set_max_simultaneous_logs(picoquic_quic_t* quic, uint32_t max_simultaneous_logs)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->max_simultaneous_logs = max_simultaneous_logs;
}

uint32_t picoquic_get_max_simultaneous_logs(picoquic_quic_t* quic)
{
    PICOQUIC_THREAD_CHECK(quic);
    return quic->max_simultaneous_logs;
}

void picoquic_set_default_bdp_frame_option(picoquic_quic_t* quic, int bdp_option)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->default_send_receive_bdp_frame = bdp_option;
}

void picoquic_free(picoquic_quic_t* quic)
{
    if (quic != NULL) {
        PICOQUIC_THREAD_DISABLE_CHECK(quic);

        /* delete all the connection contexts -- do this before any other
         * action, as deleting connections may add packets to queues or
         * change connection lists */
        while (quic->cnx_list != NULL) {
            picoquic_delete_cnx(quic->cnx_list);
        }

        /* Delete ECH context if it was created */
        picoquic_release_quic_ech_ctx(quic);

        /* Delete TLS and AEAD cntexts */
        picoquic_delete_retry_protection_contexts(quic);

        for (int i = 0; i < 2; i++) {
            picoquic_dispose_ticket_key_state(&quic->ticket_key_state[i]);
        }

        if (quic->default_alpn != NULL) {
            free((void*)quic->default_alpn);
            quic->default_alpn = NULL;
        }

        /* delete the stored tickets */
        picoquic_free_tickets(&quic->p_first_ticket);

        /* Delete the stored tokens */
        picoquic_free_tokens(&quic->p_first_token);

        /* Deelete the reused tokens tree */
        picosplay_empty_tree(&quic->token_reuse_tree);

        /* delete packets in pool */
        while (quic->p_first_packet != NULL) {
            picoquic_packet_t * p = quic->p_first_packet->packet_previous;
            free(quic->p_first_packet);
            quic->p_first_packet = p;
            quic->nb_packets_allocated--;
            quic->nb_packets_in_pool--;
        }

        /* delete data nodes in pool */
        while (quic->p_first_data_node != NULL) {
            picoquic_stream_data_node_t* p = quic->p_first_data_node->next_stream_data;
            free(quic->p_first_data_node);
            quic->p_first_data_node = p;
            quic->nb_data_nodes_allocated--;
            quic->nb_data_nodes_in_pool--;
        }

        /* delete all pending stateless packets */
        while (quic->pending_stateless_packet != NULL) {
            picoquic_stateless_packet_t* to_delete = quic->pending_stateless_packet;
            quic->pending_stateless_packet = to_delete->next_packet;
            free(to_delete);
        }

        if (quic->table_cnx_by_id != NULL) {
            picohash_delete(quic->table_cnx_by_id, 0);
        }

        if (quic->table_cnx_by_net != NULL) {
            picohash_delete(quic->table_cnx_by_net, 0);
        }

        if (quic->table_cnx_by_icid != NULL) {
            picohash_delete(quic->table_cnx_by_icid, 0);
        }

        if (quic->table_issued_tickets != NULL) {
            picohash_delete(quic->table_issued_tickets, 1);
        }

        if (quic->table_cnx_by_secret != NULL) {
            picohash_delete(quic->table_cnx_by_secret, 0);
        }

        if (quic->verify_certificate_callback != NULL) {
            picoquic_dispose_verify_certificate_callback(quic);
        }

        /* Delete the picotls context */
        if (quic->tls_master_ctx != NULL) {
            picoquic_master_tlscontext_free(quic);
        }

        /* Close the logs */
        picoquic_log_close_logs(quic);

        quic->tls_cert_root_file_name = picoquic_string_free(quic->tls_cert_root_file_name);

        if (quic->perflog_fn != NULL) {
            (void)(quic->perflog_fn)(quic, NULL, 1);
        }

        free(quic);
    }
}

int picoquic_set_low_memory_mode(picoquic_quic_t* UNUSED(quic), int UNUSED(low_memory_mode))
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(quic);
    UNREFERENCED_PARAMETER(low_memory_mode);
#endif
    return 0;
}

void picoquic_set_null_verifier(picoquic_quic_t* quic) {
    PICOQUIC_THREAD_CHECK(quic);
    picoquic_dispose_verify_certificate_callback(quic);
    /* Explicit opt-in to no verification, even if a root file failed to load */
    quic->is_cert_root_file_failed = 0;
}

void picoquic_set_client_cert_verification_policy(picoquic_quic_t* quic, int is_strict) {
    PICOQUIC_THREAD_CHECK(quic);
    quic->is_cert_verification_strict = (is_strict != 0);
}

void picoquic_set_cookie_mode(picoquic_quic_t* quic, int cookie_mode)
{
    PICOQUIC_THREAD_CHECK(quic);
    if (cookie_mode&1) {
        quic->force_check_token = 1;
    } else {
        quic->force_check_token = 0;
    }

    if (cookie_mode & 2) {
        quic->provide_token = 1;
    }
    else {
        quic->provide_token = 0;
    }

    quic->check_token = (quic->force_check_token || quic->max_half_open_before_retry <= quic->current_number_half_open);
}

void picoquic_set_max_half_open_retry_threshold(picoquic_quic_t* quic,  uint32_t max_half_open_before_retry)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->max_half_open_before_retry = max_half_open_before_retry;
}

uint32_t picoquic_get_max_half_open_retry_threshold(picoquic_quic_t* UNUSED(quic))
{
    PICOQUIC_THREAD_CHECK(quic);
    return quic->max_half_open_before_retry;
}

picoquic_stateless_packet_t* picoquic_create_stateless_packet(picoquic_quic_t* UNUSED(quic))
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(quic);
#endif
    return (picoquic_stateless_packet_t*)malloc(sizeof(picoquic_stateless_packet_t));
}

void picoquic_delete_stateless_packet(picoquic_stateless_packet_t* sp)
{
    free(sp);
}

void picoquic_queue_stateless_packet(picoquic_quic_t* quic, picoquic_stateless_packet_t* sp)
{
    int nb_pending = 0;
    picoquic_stateless_packet_t** pnext = &quic->pending_stateless_packet;

    while ((*pnext) != NULL) {
        nb_pending++;
        pnext = &(*pnext)->next_packet;
    }

    if (nb_pending >= PICOQUIC_MAX_PENDING_STATELESS_PACKETS) {
        /* A peer triggering stateless packets (version negotiation, unexpected CID, retry,
         * busy, immediate close) faster than the queue drains must not grow it unbounded. */
        picoquic_delete_stateless_packet(sp);
    }
    else {
        *pnext = sp;
        sp->next_packet = NULL;
    }
}

picoquic_stateless_packet_t* picoquic_dequeue_stateless_packet(picoquic_quic_t* quic)
{
    picoquic_stateless_packet_t* sp = quic->pending_stateless_packet;

    if (sp != NULL) {
        quic->pending_stateless_packet = sp->next_packet;
        sp->next_packet = NULL;
        picoquic_log_quic_pdu(quic, 0, picoquic_get_quic_time(quic), sp->cnxid_log64,
            (struct sockaddr*) & sp->addr_to, (struct sockaddr*) & sp->addr_local, sp->length);
    }

    return sp;
}

int picoquic_cnx_is_still_logging(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return (cnx->nb_packets_logged < PICOQUIC_LOG_PACKET_MAX_SEQUENCE || cnx->quic->use_long_log);
}

/* Connection context creation and registration */
int picoquic_register_cnx_id(picoquic_quic_t* quic, picoquic_cnx_t* cnx, picoquic_local_cnxid_t* l_cid)
{
    int ret = 0;
    picohash_item* item;

    item = picohash_retrieve(quic->table_cnx_by_id, l_cid);
    if (item != NULL) {
        ret = -1;
    } else {
        l_cid->registered_cnx = cnx;
        ret = picohash_insert(quic->table_cnx_by_id, l_cid);
    }

    return ret;
}

void picoquic_unregister_net_id(picoquic_cnx_t* cnx, picoquic_path_t* path_x)
{
    if (path_x->net_id_hash_item.key != NULL) {
        picohash_item* item = picohash_retrieve(cnx->quic->table_cnx_by_net, path_x);
        if (item != NULL) {
            picohash_delete_item(cnx->quic->table_cnx_by_net, item, 0);
        }
        memset(&path_x->registered_peer_addr, 0, sizeof(struct sockaddr_storage));
        memset(&path_x->net_id_hash_item, 0, sizeof(path_x->net_id_hash_item));
    }
}

int picoquic_register_net_id(picoquic_quic_t* quic, picoquic_cnx_t* cnx, picoquic_path_t * path_x)
{
    int ret = 0;
    picohash_item* item;

    /* If registration was present, remove it */
    picoquic_unregister_net_id(cnx, path_x);
    /* Try registering the new address */
    picoquic_store_addr(&path_x->registered_peer_addr, (struct sockaddr *)&path_x->first_tuple->peer_addr);
    item = picohash_retrieve(quic->table_cnx_by_net, path_x);

    if (item != NULL) {
        ret = -1;
    } else {
        ret = picohash_insert(quic->table_cnx_by_net, path_x);
    }

    return ret;
}

/* The initial CID and the reset secret are tracked in specific tables:
 *
 * - quic->table_cnx_by_icid: keyed by client address and initial CID. Created
 *   when the connection for the specified initial CID and address is created
 *   by the server (or the peer receiving the connection in P2P cases)
 * - quic->table_cnx_by_secret: keyed by peer address and reset secret for
 *   the default path of the connection (cnx->path[0]).
 *
 * In both cases, the address is that associated to the default path. The
 * path can be updated after migration, either by an address change or by
 * a change of CID and secret while keeping the address constant.
 *
 * If either the default address or the default reset secret changes, the
 * old table entry is updated to track the new address and secret. The
 * entry is kept up to date until the connection closes.
 *
 * Migration can only happen after a connection is established, but
 * packets could still arrive after that, maybe due to network delays.
 * In order to keep the design simple, the ICID entry is created once, and
 * kept for the duration of the connection.
 *
 * To facilitate management, the hash table keys are remembered in the
 * connection context as:
 *
 * - cnx->reset_secret_key
 * - cnx->net_icid_key
 */

int picoquic_register_net_icid(picoquic_cnx_t* cnx)
{
    int ret = 0;
    picohash_item* item;
    picoquic_store_addr(&cnx->registered_icid_addr, (struct sockaddr*)&cnx->path[0]->first_tuple->peer_addr);
    item = picohash_retrieve(cnx->quic->table_cnx_by_icid, cnx);

    if (item != NULL) {
        ret = -1;
    }
    else {
        ret = picohash_insert(cnx->quic->table_cnx_by_icid, cnx);
    }
    return ret;
}

void picoquic_unregister_net_icid(picoquic_cnx_t* cnx)
{
    if (cnx->registered_icid_item.key != 0) {
        picohash_delete_item(cnx->quic->table_cnx_by_icid, &cnx->registered_icid_item, 0);
        memset(&cnx->registered_icid_addr, 0, sizeof(struct sockaddr_storage));
        memset(&cnx->registered_icid_item, 0, sizeof(picohash_item));
    }
}

void picoquic_unregister_net_secret(picoquic_cnx_t* cnx)
{
    if (cnx->registered_secret_addr.ss_family != 0) {
        picohash_delete_key(cnx->quic->table_cnx_by_secret, cnx, 0);
        memset(&cnx->registered_secret_addr, 0, sizeof(struct sockaddr_storage));
        memset(&cnx->registered_reset_secret, 0, PICOQUIC_RESET_SECRET_SIZE);
    }
}

int picoquic_register_net_secret(picoquic_cnx_t* cnx)
{
    int ret = 0;

    if (cnx->path[0]->first_tuple->peer_addr.ss_family != 0) {
        picohash_item* item;
        picoquic_unregister_net_secret(cnx);
        picoquic_store_addr(&cnx->registered_secret_addr, (struct sockaddr *)&cnx->path[0]->first_tuple->peer_addr);
        memcpy(&cnx->registered_reset_secret, cnx->path[0]->first_tuple->p_remote_cnxid->reset_secret, PICOQUIC_RESET_SECRET_SIZE);

        item = picohash_retrieve(cnx->quic->table_cnx_by_secret, cnx);
        if (item != NULL) {
            ret = -1;
        } 
        else {
            ret = picohash_insert(cnx->quic->table_cnx_by_secret, cnx);
        }
    }
    return ret;
}

void picoquic_init_transport_parameters(picoquic_tp_t* tp)
{
    memset(tp, 0, sizeof(picoquic_tp_t));
    tp->initial_max_stream_data_bidi_local = 0x200000;
    tp->initial_max_stream_data_bidi_remote = 65635;
    tp->initial_max_stream_data_uni = 65535;
    tp->initial_max_data = PICOQUIC_INITIAL_FLOW_CONTROL_MAX;
    tp->initial_max_streams_bidi = 512;
    tp->initial_max_streams_uni = 512;
    tp->max_idle_timeout = PICOQUIC_MICROSEC_HANDSHAKE_MAX/1000;
    tp->max_packet_size = PICOQUIC_PRACTICAL_MAX_MTU;
    tp->max_datagram_frame_size = 0;
    tp->ack_delay_exponent = 3;
    tp->active_connection_id_limit = PICOQUIC_NB_TUPLE_TARGET;
    tp->max_ack_delay = PICOQUIC_ACK_DELAY_MAX;
    tp->enable_loss_bit = 2;
    tp->min_ack_delay = PICOQUIC_ACK_DELAY_MIN;
    tp->enable_time_stamp = 0;
    tp->enable_bdp_frame = 0;
}


/* management of the list of connections in context */

picoquic_quic_t* picoquic_get_quic_ctx(picoquic_cnx_t* cnx)
{
    return (cnx == NULL)?NULL:cnx->quic;
}

picoquic_cnx_t* picoquic_get_first_cnx(picoquic_quic_t* quic)
{
    PICOQUIC_THREAD_CHECK(quic);
    return quic->cnx_list;
}

picoquic_cnx_t* picoquic_get_next_cnx(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return cnx->next_in_table;
}

static void picoquic_insert_cnx_in_list(picoquic_quic_t* quic, picoquic_cnx_t* cnx)
{
    if (quic->cnx_list != NULL) {
        quic->cnx_list->previous_in_table = cnx;
        cnx->next_in_table = quic->cnx_list;
    } else {
        quic->cnx_last = cnx;
        cnx->next_in_table = NULL;
    }
    quic->cnx_list = cnx;
    cnx->previous_in_table = NULL;
    quic->current_number_connections++;
}

static void picoquic_remove_cnx_from_list(picoquic_cnx_t* cnx)
{
    if (cnx->next_in_table == NULL) {
        cnx->quic->cnx_last = cnx->previous_in_table;
    } else {
        cnx->next_in_table->previous_in_table = cnx->previous_in_table;
    }

    if (cnx->previous_in_table == NULL) {
        cnx->quic->cnx_list = cnx->next_in_table;
    }
    else {
        cnx->previous_in_table->next_in_table = cnx->next_in_table;
    }

    picoquic_unregister_net_icid(cnx);
    picoquic_unregister_net_secret(cnx);

    cnx->quic->current_number_connections--;
}

/* Management of the list of connections, sorted by wake time */

static picoquic_cnx_t* picoquic_wake_tree_first(picoquic_quic_t* quic)
{
    picorbtree_node_t* node = picorbtree_first(&quic->cnx_wake_tree);
    return node == NULL ? NULL : (picoquic_cnx_t*)((char*)node - offsetof(picoquic_cnx_t, cnx_wake_links.tree_node));
}

static void picoquic_wake_list_init(picoquic_quic_t* quic)
{
    picorbtree_init(&quic->cnx_wake_tree,
        offsetof(picoquic_cnx_t, next_wake_time), offsetof(picoquic_cnx_t, cnx_wake_links.tree_node));
}

static void picoquic_insert_cnx_in_wake_ready_list(picoquic_quic_t* quic, picoquic_cnx_t* cnx)
{
    cnx->cnx_wake_links.ready.previous = quic->cnx_wake_ready_last;
    cnx->cnx_wake_links.ready.next = NULL;

    if (quic->cnx_wake_ready_last != NULL) {
        quic->cnx_wake_ready_last->cnx_wake_links.ready.next = cnx;
    }
    else {
        quic->cnx_wake_ready_first = cnx;
    }
    quic->cnx_wake_ready_last = cnx;
    cnx->is_wake_ready = 1;
}

static void picoquic_remove_cnx_from_wake_ready_list(picoquic_cnx_t* cnx)
{
    picoquic_cnx_t* previous = cnx->cnx_wake_links.ready.previous;
    picoquic_cnx_t* next = cnx->cnx_wake_links.ready.next;

    if (previous != NULL) {
        previous->cnx_wake_links.ready.next = next;
    }
    else {
        cnx->quic->cnx_wake_ready_first = next;
    }

    if (next != NULL) {
        next->cnx_wake_links.ready.previous = previous;
    }
    else {
        cnx->quic->cnx_wake_ready_last = previous;
    }

    cnx->cnx_wake_links.ready.next = NULL;
    cnx->cnx_wake_links.ready.previous = NULL;
    cnx->is_wake_ready = 0;
}

static void picoquic_remove_cnx_from_wake_list(picoquic_cnx_t* cnx)
{
    if (cnx->is_wake_ready) {
        picoquic_remove_cnx_from_wake_ready_list(cnx);
    }
    else if (cnx->is_wake_tree) {
        cnx->is_wake_tree = 0;
        picorbtree_delete_hint(&cnx->quic->cnx_wake_tree, &cnx->cnx_wake_links.tree_node);
    }
}

static void picoquic_insert_cnx_in_wake_tree(picoquic_quic_t* quic, picoquic_cnx_t* cnx)
{
    picorbtree_insert(&quic->cnx_wake_tree, cnx);
    cnx->is_wake_tree = 1;
}

static void picoquic_insert_cnx_by_wake_time(picoquic_quic_t* quic, picoquic_cnx_t* cnx)
{
    if (cnx->next_wake_time <= picoquic_get_quic_time(quic)) {
        picoquic_insert_cnx_in_wake_ready_list(quic, cnx);
    }
    else {
        picoquic_insert_cnx_in_wake_tree(quic, cnx);
    }
}

void picoquic_reinsert_by_wake_time(picoquic_quic_t* quic, picoquic_cnx_t* cnx, uint64_t next_time)
{
    if (cnx->is_wake_ready && cnx == quic->cnx_wake_ready_last && next_time <= picoquic_get_quic_time(quic)) {
        /* Already at the tail of the ready list: no change needed. */
        cnx->next_wake_time = next_time;
    }
    else {
        picoquic_remove_cnx_from_wake_list(cnx);
        cnx->next_wake_time = next_time;
        picoquic_insert_cnx_by_wake_time(quic, cnx);
    }
}

static picoquic_cnx_t* picoquic_wake_list_promote_ready(picoquic_quic_t* quic, uint64_t max_wake_time)
{
    uint64_t due_time = (max_wake_time == 0) ? picoquic_get_quic_time(quic) : max_wake_time;

    for (;;) {
        picoquic_cnx_t* cnx = picoquic_wake_tree_first(quic);
        if (cnx == NULL || cnx->next_wake_time > due_time) {
            return cnx;
        }
        cnx->is_wake_tree = 0;
        picorbtree_delete_hint(&quic->cnx_wake_tree, &cnx->cnx_wake_links.tree_node);
        picoquic_insert_cnx_in_wake_ready_list(quic, cnx);
    }
}

picoquic_cnx_t* picoquic_get_earliest_cnx_to_wake(picoquic_quic_t* quic, uint64_t max_wake_time)
{
    picoquic_cnx_t* next_future = picoquic_wake_list_promote_ready(quic, max_wake_time);
    picoquic_cnx_t* cnx = quic->cnx_wake_ready_first;

    while (cnx != NULL && max_wake_time != 0 && cnx->next_wake_time > max_wake_time) {
        cnx = cnx->cnx_wake_links.ready.next;
    }
    if (cnx == NULL && max_wake_time == 0) {
        cnx = next_future;
    }

    return cnx;
}

uint64_t picoquic_get_next_wake_time(picoquic_quic_t* quic, uint64_t current_time)
{
    uint64_t wake_time = UINT64_MAX;
    PICOQUIC_THREAD_CHECK(quic);

    if (quic->pending_stateless_packet != NULL) {
        wake_time = current_time;
    }
    else if (quic->cnx_wake_ready_first != NULL) {
        wake_time = quic->cnx_wake_ready_first->next_wake_time;
    }
    else {
        picoquic_cnx_t* cnx_wake_first = picoquic_wake_tree_first(quic);

        if (cnx_wake_first != NULL) {
            wake_time = cnx_wake_first->next_wake_time;
        }
    }

    return wake_time;
}

int64_t picoquic_get_next_wake_delay(picoquic_quic_t* quic,
    uint64_t current_time, int64_t delay_max)
{
    /* We assume that "current time" is no more than 100,000 years in the
     * future, which implies the time in microseconds is less than 2^62.
     * The delay MAX is lower than INT64_MAX, i.e., 2^63.
     * The next wake time is often set to UINT64_MAX, and might sometime
     * be just under that value, so we make sure to avoid integer
     * overflow in the computation.
     */
    uint64_t next_wake_time = picoquic_get_next_wake_time(quic, current_time);
    int64_t wake_delay = 0;

    if (next_wake_time > current_time) {
        uint64_t delta_m = current_time + delay_max;

        if (next_wake_time >= delta_m) {
            wake_delay = delay_max;
        }
        else {
            wake_delay = (int64_t)(next_wake_time - current_time);
        }
    }
    return wake_delay;
}

static uint64_t picoquic_get_wake_time(picoquic_cnx_t* cnx, uint64_t current_time)
{
    uint64_t wake_time = UINT64_MAX;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    if (cnx->quic->pending_stateless_packet != NULL) {
        wake_time = current_time;
    } else {
        wake_time = cnx->next_wake_time;
    }

    return wake_time;
}

int64_t picoquic_get_wake_delay(picoquic_cnx_t* cnx,
    uint64_t current_time, int64_t delay_max)
{
    /* See get_next_wake_delay for reasoning about integer overflow */
    uint64_t next_wake_time = picoquic_get_wake_time(cnx, current_time);
    int64_t wake_delay = 0;

    if (next_wake_time > current_time) {
        uint64_t delta_m = current_time + delay_max;

        if (next_wake_time >= delta_m) {
            wake_delay = delay_max;
        }
        else {
            wake_delay = (int64_t)(next_wake_time - current_time);
        }
    }

    return wake_delay;
}

/* Other context management functions */

int picoquic_get_version_index(uint32_t proposed_version)
{
    int ret = -1;

    for (size_t i = 0; i < picoquic_nb_supported_versions; i++) {
        if (picoquic_supported_versions[i].version == proposed_version) {
            ret = (int)i;
            break;
        }
    }

    return ret;
}

static void picoquic_create_random_cnx_id(picoquic_quic_t* quic, picoquic_connection_id_t * cnx_id, uint8_t id_length)
{
    if (id_length > 0) {
        picoquic_crypto_random(quic, cnx_id->id, id_length);
    }
    if (id_length < sizeof(cnx_id->id)) {
        memset(cnx_id->id + id_length, 0, sizeof(cnx_id->id) - id_length);
    }
    cnx_id->id_len = id_length;
}

void picoquic_create_local_cnx_id(picoquic_quic_t* quic, picoquic_connection_id_t* cnx_id, picoquic_connection_id_t cnx_id_remote)
{
    /* First call fills the CID with a random value */
    picoquic_create_random_cnx_id(quic, cnx_id, quic->local_cnxid_length);
    /* if required for application, call to function update that definition */
    if (quic->cnx_id_callback_fn) {
        quic->cnx_id_callback_fn(quic, *cnx_id, cnx_id_remote, quic->cnx_id_callback_ctx, cnx_id);
    }
}

/* First path ID at or after unique_path_id_next that has a local CID list and no path, or UINT64_MAX */
static uint64_t picoquic_next_unique_path_id(picoquic_cnx_t* cnx)
{
    uint64_t unique_path_id = UINT64_MAX;
    uint64_t candidate_id = cnx->unique_path_id_next;

    while (unique_path_id == UINT64_MAX &&
        candidate_id <= cnx->max_path_id_remote &&
        candidate_id <= cnx->max_path_id_local &&
        candidate_id <= cnx->max_path_id_in_cnxid_lists) {
        if (picoquic_find_or_create_local_cnxid_list(cnx, candidate_id, 0) != NULL &&
            picoquic_find_path_by_unique_id(cnx, candidate_id) < 0) {
            unique_path_id = candidate_id;
        }
        candidate_id++;
    }
    return unique_path_id;
}

uint64_t picoquic_find_avalaible_unique_path_id(picoquic_cnx_t* cnx, uint64_t requested_id)
{
    uint64_t unique_path_id = requested_id;

    if (!cnx->is_multipath_enabled) {
        if (requested_id != 0 && requested_id != UINT64_MAX) {
            unique_path_id = UINT64_MAX;
        }
        else {
            unique_path_id = 0;
        }
    }
    else {
        /* Unique path ID are allocated in sequence on the client. The server should
         * always use the number proposed by the client in incoming packets */
        if (requested_id == UINT64_MAX && (cnx->client_mode || cnx->nb_paths == 0)) {
            /* Never return an ID that is in use or has no local CID list */
            unique_path_id = picoquic_next_unique_path_id(cnx);
            if (unique_path_id != UINT64_MAX) {
                cnx->unique_path_id_next = unique_path_id + 1;
            }
        }
    }
    return unique_path_id;
}

/* Shortcuts to packet numbers, last ack, last ack time.
 */
uint64_t picoquic_get_sequence_number(picoquic_cnx_t* cnx, picoquic_path_t* path_x, picoquic_packet_context_enum pc)
{
    return (cnx->is_multipath_enabled && pc == picoquic_packet_context_application) ? path_x->pkt_ctx.send_sequence:
        cnx->pkt_ctx[pc].send_sequence;
}

uint64_t picoquic_get_ack_number(picoquic_cnx_t* cnx, picoquic_path_t* path_x, picoquic_packet_context_enum pc)
{
    return (cnx->is_multipath_enabled && pc == picoquic_packet_context_application) ? path_x->pkt_ctx.highest_acknowledged :
        cnx->pkt_ctx[pc].highest_acknowledged;
}

picoquic_packet_t* picoquic_get_last_packet(picoquic_cnx_t* cnx, picoquic_path_t* path_x, picoquic_packet_context_enum pc)
{
    return (cnx->is_multipath_enabled && pc == picoquic_packet_context_application) ? path_x->pkt_ctx.pending_last :
        cnx->pkt_ctx[pc].pending_last;
}

/* Tuple management
* Create tuple: add a new tuple structure at the last position in the path.
 */
picoquic_tuple_t* picoquic_create_tuple(picoquic_path_t* path_x, const struct sockaddr* local_addr, const struct sockaddr* peer_addr, int if_index)
{
    picoquic_tuple_t* tuple = (picoquic_tuple_t*)malloc(sizeof(picoquic_tuple_t));
    if (tuple != NULL) {
        memset(tuple, 0, sizeof(picoquic_tuple_t));
        /* Add the tuple to the path */
        if (path_x->first_tuple == 0) {
            path_x->first_tuple = tuple;
        }
        else {
            picoquic_tuple_t* next = path_x->first_tuple;
            while (next->next_tuple != NULL) {
                next = next->next_tuple;
            }
            next->next_tuple = tuple;
        }
        /* Set the addresses */
        tuple->if_index = if_index;
        picoquic_store_addr(&tuple->peer_addr, peer_addr);
        picoquic_store_addr(&tuple->local_addr, local_addr);
    }
    return tuple;
}

void picoquic_unchain_tuple(picoquic_path_t* path_x, picoquic_tuple_t* tuple)
{
    picoquic_tuple_t* next = path_x->first_tuple;


    if (next == tuple) {
        path_x->first_tuple = next->next_tuple;
    }
    else {
        while (next->next_tuple != NULL) {
            picoquic_tuple_t* previous = next;
            next = next->next_tuple;
            if (next == tuple) {
                previous->next_tuple = next->next_tuple;
                break;
            }
        }
    }
}

void picoquic_delete_tuple(picoquic_path_t* path_x, picoquic_tuple_t* tuple, int is_deleting_path)
{
    /* TODO: dereference local CID, retire remote CID ??? */
    /* Dereference the remote CID */
    if (tuple->p_remote_cnxid != NULL) {
        picoquic_dereference_stashed_cnxid_tuple(path_x->cnx, path_x, tuple, is_deleting_path);
    }
    /* Remove from chain to the path */
    picoquic_unchain_tuple(path_x, tuple);
    /* And finally free */
    free(tuple);
}

void picoquic_set_first_tuple(picoquic_path_t* path_x, picoquic_tuple_t* tuple)
{
    picoquic_tuple_t* old_first = path_x->first_tuple;
    picoquic_unchain_tuple(path_x, tuple);
    path_x->first_tuple = tuple;
    tuple->next_tuple = old_first;
}

/* Set default interface -- to call just after creating a connection context */
int picoquic_set_first_if_index(picoquic_cnx_t* cnx, unsigned long if_index)
{
    int ret = 0;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    if (cnx->cnx_state == picoquic_state_client_init) {
        cnx->path[0]->first_tuple->if_index = if_index;
    }
    return ret;
}

/* Path management -- returns the index of the path that was created. */
int picoquic_create_path(picoquic_cnx_t* cnx, uint64_t start_time, const struct sockaddr* local_addr,
    const struct sockaddr* peer_addr, int if_index, uint64_t requested_id)
{
    int ret = -1;

    if (cnx->nb_paths >= cnx->nb_path_alloc)
    {
        int new_alloc = (cnx->nb_path_alloc == 0) ? 1 : 2 * cnx->nb_path_alloc;
        picoquic_path_t ** new_path = (picoquic_path_t **)malloc(new_alloc * sizeof(picoquic_path_t *));

        if (new_path != NULL)
        {
            if (cnx->path != NULL)
            {
                memset (new_path, 0, new_alloc * sizeof(picoquic_path_t*));
                if (cnx->nb_paths > 0)
                {
                    memcpy(new_path, cnx->path, cnx->nb_paths * sizeof(picoquic_path_t *));
                }
                free(cnx->path);
            }
            cnx->path = new_path;
            cnx->nb_path_alloc = new_alloc;
        }
    }

    if (cnx->nb_paths < cnx->nb_path_alloc)
    {
        uint64_t unique_path_id = picoquic_find_avalaible_unique_path_id(cnx, requested_id);
        picoquic_path_t* path_x = (unique_path_id == UINT64_MAX) ? NULL :
            (picoquic_path_t*)malloc(sizeof(picoquic_path_t));

        if (path_x != NULL)
        {
            memset(path_x, 0, sizeof(picoquic_path_t));
            /* Register the sequence number */
            path_x->unique_path_id = unique_path_id;
            path_x->cnx = cnx;
            picoquic_tuple_t* tuple = picoquic_create_tuple(path_x, local_addr, peer_addr, if_index);

            if (tuple != NULL) {
                /* Initialize per path time measurement */
                picoquic_init_path_rtt(path_x);

                /* Initialize per path congestion control state */
                path_x->cwin = PICOQUIC_CWIN_INITIAL;
                path_x->bytes_in_transit = 0;
                path_x->congestion_alg_state = NULL;

                /* Initialize per path pacing state */
                picoquic_pacing_init(&path_x->pacing, start_time);

                /* Initialize the MTU */
                path_x->send_mtu = (peer_addr == NULL || peer_addr->sa_family == AF_INET) ? PICOQUIC_INITIAL_MTU_IPV4 : PICOQUIC_INITIAL_MTU_IPV6;

                /* initialize the quality reporting thresholds */
                path_x->rtt_update_delta = cnx->rtt_update_delta;
                path_x->pacing_rate_update_delta = cnx->pacing_rate_update_delta;
                picoquic_refresh_path_quality_thresholds(path_x);

                /* In case of unique path_id multipath, initialize the context. We do that systematically,
                 * because path 0 is created before multipath options are negotiated.
                 */
                picoquic_init_ack_ctx(cnx, &path_x->ack_ctx);
                picoquic_init_packet_ctx(cnx, &path_x->pkt_ctx, picoquic_packet_context_application);
                /* Record the path */
                cnx->path[cnx->nb_paths] = path_x;
                ret = cnx->nb_paths++;

                /* Set the challenge used for this path */
                picoquic_set_path_challenge(cnx, cnx->nb_paths - 1, start_time);
            }
            else {
                /* Tuple creation failed: path_x was never recorded in cnx->path, so it must be freed here. */
                free(path_x);
            }
        }
    }

    return ret;
}

/*
 * Register the path in the hash tables.
 * This only registers the address associated with the path.
 */
void picoquic_register_path(picoquic_cnx_t* cnx, picoquic_path_t * path_x)
{
    if (path_x->first_tuple->peer_addr.ss_family != 0 && cnx->quic->local_cnxid_length == 0) {
        (void)picoquic_register_net_id(cnx->quic, cnx, path_x);
    }
}

/* To delete a path, we need to delete the data allocated to the path: search items in
 * the hash tables, and congestion algorithm context. Then delete the path data itself,
 * and finally remove the path reference from the table of paths in the connection
 * context.
 */

static void picoquic_clear_path_data(picoquic_cnx_t* cnx, picoquic_path_t * path_x) 
{
    picoquic_unregister_net_id(cnx, path_x);
    /* Remove the congestion data */
    if (cnx->congestion_alg != NULL) {
        cnx->congestion_alg->alg_delete(path_x);
    }
    /* Remove the list of tuples */
    while (path_x->first_tuple != NULL) {
        picoquic_delete_tuple(path_x, path_x->first_tuple, 1);
    }

    /* Free the record */
    free(path_x);
}

void picoquic_delete_path(picoquic_cnx_t* cnx, int path_index)
{
    picoquic_path_t * path_x = cnx->path[path_index];
    uint64_t unique_path_id = path_x->unique_path_id;
    picoquic_packet_t* p = NULL;
    picoquic_stream_head_t* stream = NULL;

    picoquic_reset_packet_context(cnx, &path_x->pkt_ctx);
    picoquic_reset_ack_context(&path_x->ack_ctx);

    picoquic_log_flush(cnx);

    /* if there are references to path in streams, remove them */
    stream = picoquic_first_stream(cnx);
    while (stream != NULL) {
        if (stream->affinity_path == path_x) {
            stream->affinity_path = NULL;
        }
        stream = picoquic_next_stream(stream);
    }

    /* Signal to the application */
    if (cnx->are_path_callbacks_enabled &&
        cnx->callback_fn(cnx, path_x->unique_path_id, NULL, 0, picoquic_callback_path_deleted,
        cnx->callback_ctx, path_x->app_path_ctx) != 0) {
        picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_INTERNAL_ERROR, 0, "Path deleted callback failed.");
    }
    /* Remove old path data from retransmitted queue */
    /* TODO: what if using multiple number spaces? */
    for (picoquic_packet_context_enum pc = 0; pc < picoquic_nb_packet_context; pc++)
    {
        p = cnx->pkt_ctx[pc].retransmitted_newest;
        while (p != NULL) {
            if (p->send_path == path_x) {
                DBG_PRINTF("Erase path for old packet pc: %d, seq:%" PRIu64 "\n", pc, p->sequence_number);
                p->send_path = NULL;
            }
            p = p->packet_next;
        }
    }
    /* Remove old path data from the packets waiting for data repeat */
    for (picosplay_node_t* node = picosplay_first(&cnx->queue_data_repeat_tree); node != NULL; node = picosplay_next(node)) {
        p = (picoquic_packet_t*)picoquic_queue_data_repeat_node_value(node);
        if (p->send_path == path_x) {
            p->send_path = NULL;
        }
    }

    if (cnx->is_multipath_enabled) {
        /* delete the local CID context used by the path */
        picoquic_local_cnxid_list_t* local_cnxid_list = picoquic_find_or_create_local_cnxid_list(cnx, path_x->unique_path_id, 0);
        if (local_cnxid_list != NULL) {
            picoquic_delete_local_cnxid_list(cnx, local_cnxid_list);
        }
    }

    /* Free the data and free the path context. */
    picoquic_clear_path_data(cnx, path_x);

    if (cnx->is_multipath_enabled) {
        /* Delete the peer CID stash of the path, unless another path entry still uses the same path ID */
        int is_id_shared = 0;
        for (int i = 0; i < cnx->nb_paths; i++) {
            if (i != path_index && cnx->path[i]->unique_path_id == unique_path_id) {
                is_id_shared = 1;
            }
        }
        if (!is_id_shared) {
            picoquic_remote_cnxid_stash_t* remote_cnxid_stash = picoquic_find_or_create_remote_cnxid_stash(cnx, unique_path_id, 0);
            if (remote_cnxid_stash != NULL) {
                picoquic_delete_remote_cnxid_stash(cnx, remote_cnxid_stash);
            }
        }
    }

    /* Compact the path table  */
    for (int i = path_index + 1; i < cnx->nb_paths; i++) {
        cnx->path[i-1] = cnx->path[i];
    }

    cnx->nb_paths--;
    cnx->path[cnx->nb_paths] = NULL;
}

/*
 * Path challenges may be abandoned if they are tried too many times without success. 
 */

void picoquic_delete_abandoned_paths(picoquic_cnx_t* cnx, uint64_t current_time, uint64_t * next_wake_time)
{
    int path_index_good = 1;
    int path_index_current = 1;
    unsigned int is_demotion_in_progress = 0;

    if (cnx->is_multipath_enabled && cnx->nb_paths > 1) {
        path_index_good = 0;
        path_index_current = 0;
    }

    while (path_index_current < cnx->nb_paths) {
        /* Demote the path if marked for demotion */
        if (!cnx->path[path_index_current]->path_is_demoted){
            if (cnx->path[path_index_current]->first_tuple->challenge_failed ||
                (path_index_current > 0 && cnx->path[path_index_current]->first_tuple->challenge_verified &&
                    current_time - cnx->path[path_index_current]->latest_sent_time >= cnx->idle_timeout &&
                    current_time - cnx->path[path_index_current]->last_packet_received_at >= cnx->idle_timeout)) {
                picoquic_demote_path(cnx, path_index_current, current_time, 0);
            }
        }
        if (cnx->path[path_index_current]->path_is_demoted &&
            current_time >= cnx->path[path_index_current]->demotion_time) {
            /* Waited enough,should now delete this path. */
            path_index_current++;
            is_demotion_in_progress |= 1;
        } else {
            /* Need to keep this path a bit longer */
            /* First set the wake up timer so we don't miss the coming demotion */
            if (cnx->path[path_index_current]->path_is_demoted &&
                current_time < cnx->path[path_index_current]->demotion_time){
                is_demotion_in_progress |= 1;
                if (*next_wake_time > cnx->path[path_index_current]->demotion_time) {
                    *next_wake_time = cnx->path[path_index_current]->demotion_time;
                    SET_LAST_WAKE(cnx->quic, PICOQUIC_QUICCTX);
                }
            }
            /* Then pack the list of paths */
            if (path_index_current > path_index_good) {
                /* swap the path indexed good with current */
                picoquic_path_t * path_x = cnx->path[path_index_current];
                cnx->path[path_index_current] = cnx->path[path_index_good];
                cnx->path[path_index_good] = path_x;
            }
            /* increment both indices */
            path_index_current++;
            path_index_good++;
        }
    }

    if (cnx->nb_paths > path_index_good) {
        /* The path deleted callback may create new paths, added at the end of the list: do not delete them */
        for (int d_path = cnx->nb_paths - 1; d_path >= path_index_good; d_path--) {
            picoquic_retransmit_demoted_path(cnx, cnx->path[d_path], current_time);
            picoquic_dereference_stashed_cnxid(cnx, cnx->path[d_path], 0);
            picoquic_delete_path(cnx, d_path);
        }
        /* If paths have been deleted, it may become possible to create new ones. */
        picoquic_test_and_signal_new_path_allowed(cnx);
    }

    /* TODO: what if there are no paths left? */
    cnx->path_demotion_needed = is_demotion_in_progress;
    int path_left = -1;
    int path_backup = -1;
    if (is_demotion_in_progress && cnx->is_multipath_enabled) {
        /* Verify that if one path is demoted, the other
         * becomes available */
        for (int i = 0; i < cnx->nb_paths; i++) {
            /* A path that waits for a peer CID cannot replace the demoted path */
            if (cnx->path[i]->path_is_demoted || cnx->path[i]->first_tuple->p_remote_cnxid == NULL) {
                continue;
            }
            if (cnx->path[i]->path_is_backup && path_backup < 0) {
                path_backup = i;
            }
            else {
                path_left = i;
                break;
            }
        }
        if (path_left < 0 && path_backup >= 0) {
            cnx->path[path_backup]->path_is_backup = 0;
            (void)picoquic_queue_path_available_or_backup_frame(cnx, cnx->path[path_backup], picoquic_path_status_available);
        }
    }
}

/*
 * Demote path, compute the effective time for demotion.
 *
 * If multipath is enabled and path_index is 0, first look for another path
 * that still holds a valid remote CID and swap it into slot 0, so path[0]
 * stays usable. If no such path exists, path 0 cannot be demoted without
 * leaving the connection with no usable path while it still believes
 * itself ready to send: close the connection instead of marking it
 * demoted with a CID that would later be found valid, but stuck behind a
 * demoted-and-CID-less path that has yet to be physically deleted.
 */
void picoquic_demote_path(picoquic_cnx_t* cnx, int path_index, uint64_t current_time, uint64_t reason)
{
    if (!cnx->path[path_index]->path_is_demoted) {
        int can_demote = 1;

        if (cnx->is_multipath_enabled && path_index == 0) {
            int alt_path0 = 0;
            for (int i = 1; i < cnx->nb_paths; i++) {
                if (cnx->path[i]->first_tuple->p_remote_cnxid != NULL) {
                    alt_path0 = i;
                    break;
                }
            }
            if (alt_path0 != 0) {
                picoquic_path_t* path_x = cnx->path[0];
                cnx->path[0] = cnx->path[alt_path0];
                cnx->path[alt_path0] = path_x;
                path_index = alt_path0;
            }
            else {
                can_demote = 0;
            }
        }

        if (!can_demote) {
            picoquic_log_app_message(cnx, "Cannot demote path index 0, unique_id %" PRIu64", was reason % " PRIu64,
                cnx->path[0]->unique_path_id, reason);
            picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_APPLICATION_ABANDON,
                picoquic_frame_type_path_abandon, "no path left to replace demoted path 0");
        }
        else {
            uint64_t demote_timer = cnx->path[path_index]->retransmit_timer;

            if (demote_timer < PICOQUIC_INITIAL_MAX_RETRANSMIT_TIMER &&
                !cnx->is_multipath_enabled) {
                demote_timer = PICOQUIC_INITIAL_MAX_RETRANSMIT_TIMER;
            }

            cnx->path[path_index]->path_is_demoted = 1;
            cnx->path[path_index]->demotion_time = current_time + 3 * demote_timer;
            cnx->path_demotion_needed = 1;

            /* TODO: add suspended callback */
            if (cnx->is_multipath_enabled && !cnx->path[path_index]->path_abandon_sent) {
                uint64_t path_id = cnx->path[path_index]->unique_path_id;
                if (picoquic_queue_path_abandon_frame(cnx, path_id, reason) == 0){
                    picoquic_remote_cnxid_stash_t* remote_cnxid_stash =
                        picoquic_find_or_create_remote_cnxid_stash(cnx,
                            cnx->path[path_index]->unique_path_id, 0);
                    if (remote_cnxid_stash != NULL) {
                        /* Every tuple of the path may point to a CID in the stash */
                        picoquic_tuple_t* tuple = cnx->path[path_index]->first_tuple;
                        while (tuple != NULL) {
                            tuple->p_remote_cnxid = NULL;
                            tuple = tuple->next_tuple;
                        }
                        picoquic_delete_remote_cnxid_stash(cnx, remote_cnxid_stash);
                    }
                    picoquic_log_app_message(cnx, "Abandon path, unique_id %" PRIu64", reason % " PRIu64,
                        cnx->path[path_index]->unique_path_id, reason);
                    cnx->path[path_index]->path_abandon_sent = 1;
                } else {
                    picoquic_log_app_message(cnx, "Cannot queue abandon path [%" PRIu64 "]",
                        cnx->path[path_index]->unique_path_id);
                }
            }
        }
    }
}

/* set the challenge used for a tuple */
void picoquic_set_tuple_challenge(picoquic_tuple_t * tuple, uint64_t current_time, int use_constant_challenges)
{

    /* Reset the tuple challenge */
    tuple->challenge_time_first = current_time;
    for (int ichal = 0; ichal < PICOQUIC_CHALLENGE_REPEAT_MAX; ichal++) {
        if (use_constant_challenges) {
            tuple->challenge[ichal] = current_time * (0xdeadbeefull + ichal);
        }
        else {
            tuple->challenge[ichal] = picoquic_public_random_64();
        }
    }
    tuple->challenge_time = current_time;
    tuple->challenge_repeat_count = 0;
    /* A new round of challenges starts with the normal timing and reserve */
    tuple->is_server_rearmed = 0;
}

/* Set or renew challenge for a path */
void picoquic_set_path_challenge(picoquic_cnx_t* cnx, int path_id, uint64_t current_time)
{
    if (!cnx->path[path_id]->first_tuple->challenge_required || cnx->path[path_id]->first_tuple->challenge_verified) {
        /* Reset the path challenge */
        cnx->path[path_id]->first_tuple->challenge_required = 1;
        picoquic_set_tuple_challenge(cnx->path[path_id]->first_tuple, current_time, cnx->quic->use_constant_challenges);
        if (cnx->path[path_id]->first_tuple->challenge_verified && cnx->are_path_callbacks_enabled) {
            if (cnx->callback_fn(cnx, cnx->path[path_id]->unique_path_id, NULL, 0, picoquic_callback_path_suspended,
                cnx->callback_ctx, cnx->path[path_id]->app_path_ctx) != 0) {
                picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_INTERNAL_ERROR, picoquic_frame_type_path_challenge);
            }
        }
        cnx->path[path_id]->first_tuple->challenge_verified = 0;
    }
}

/* Find path by address pair, ignoring demoted paths, which may share their addresses with a new path */
int picoquic_find_path_by_address(picoquic_cnx_t* cnx, const struct sockaddr* addr_local, 
    const struct sockaddr* addr_peer, int * partial_match)
{
    int path_id = -1;
    int is_null_from = 0;
    struct sockaddr_storage null_addr;

    *partial_match = -1;

    if (addr_peer != NULL || addr_local != NULL) {
        if (addr_peer == NULL || addr_local == NULL) {
            memset(&null_addr, 0, sizeof(struct sockaddr_storage));
            if (addr_peer == NULL) {
                addr_peer = (struct sockaddr*) & null_addr;
            }
            else {
                addr_local = (struct sockaddr*) & null_addr;
            }
            is_null_from = 1;
        }
        else if (addr_local->sa_family == 0) {
            is_null_from = 1;
        }

        /* Find whether an existing path, not demoted, matches the pair of addresses */
        for (int i = 0; i < cnx->nb_paths; i++) {
            if (!cnx->path[i]->path_is_demoted &&
                picoquic_compare_addr((struct sockaddr*) & cnx->path[i]->first_tuple->peer_addr, addr_peer) == 0) {
                if (cnx->path[i]->first_tuple->local_addr.ss_family == 0) {
                    *partial_match = i;
                }
                else if (picoquic_compare_addr((struct sockaddr*) & cnx->path[i]->first_tuple->local_addr,
                    addr_local) == 0) {
                    path_id = i;
                    break;
                }
            }

            if (path_id < 0 && is_null_from) {
                path_id = *partial_match;
                *partial_match = -1;
            }
        }
    }

    return path_id;
}

int picoquic_find_path_by_unique_id(picoquic_cnx_t* cnx, uint64_t unique_path_id)
{
    int path_index = -1;
    
    for (int i = 0; i < cnx->nb_paths; i++) {
        if (cnx->path[i]->unique_path_id == unique_path_id) {
            path_index = i;
            break;
        }
    }

    return path_index;
}

/* Process a destination unreachable notification. */
void picoquic_notify_destination_unreachable(picoquic_cnx_t* cnx, uint64_t current_time,
    struct sockaddr* addr_peer, struct sockaddr* addr_local, int if_index, int socket_err)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);

    if (cnx != NULL && addr_peer != NULL) {
        int partial_match = 0;
        int path_id = picoquic_find_path_by_address(cnx, addr_local, addr_peer, &partial_match);

        /* A socket error may be temporary or come from a forged ICMP message, so verify the path
         * with a path challenge instead of demoting it. A broken path then fails the challenge. */
        if (path_id >= 0 && cnx->cnx_state == picoquic_state_ready) {
            picoquic_tuple_t* tuple = cnx->path[path_id]->first_tuple;
            if (!tuple->challenge_required || tuple->challenge_verified) {
                picoquic_log_app_message(cnx, "Verifying path %d after socket error %d, if %d", path_id, socket_err, if_index);
            }
            picoquic_set_path_challenge(cnx, path_id, current_time);
        }
    }
}

void picoquic_notify_destination_unreachable_by_cnxid(picoquic_quic_t * quic, picoquic_connection_id_t* cnxid,
    uint64_t current_time, struct sockaddr* addr_peer, struct sockaddr* addr_local, int if_index, int socket_err)
{
    picoquic_cnx_t* cnx = NULL;
    PICOQUIC_THREAD_CHECK(quic);

    if (quic->local_cnxid_length == 0 || cnxid->id_len == 0) {
        cnx = picoquic_cnx_by_net(quic, addr_peer);
    }
    else if (cnxid->id_len == quic->local_cnxid_length) {
        cnx = picoquic_cnx_by_id(quic, *cnxid, NULL);
    }

    if (cnx != NULL) {
        picoquic_notify_destination_unreachable(cnx, current_time, addr_peer, addr_local, if_index, socket_err);
    }
}

/* Assign CID to tuple */
int picoquic_assign_peer_cnxid_to_tuple(picoquic_cnx_t* cnx, picoquic_path_t * path_x, picoquic_tuple_t * tuple)
{
    int ret = -1;
    picoquic_remote_cnxid_stash_t* stash = picoquic_find_or_create_remote_cnxid_stash(cnx, path_x->unique_path_id, 0);

    if (stash != NULL) {
        picoquic_remote_cnxid_t* available_cnxid = picoquic_get_cnxid_from_stash(stash);

        if (available_cnxid != NULL) {
            tuple->p_remote_cnxid = available_cnxid;
            available_cnxid->nb_path_references++;
            stash->is_in_use = 1;
            ret = 0;
        }
    }

    return ret;
}

/* Let the tuple share the peer CID of the first tuple of the path, keeping a reference count */
int picoquic_share_peer_cnxid_with_tuple(picoquic_path_t* path_x, picoquic_tuple_t* tuple)
{
    int ret = -1;

    if (path_x->first_tuple != NULL && path_x->first_tuple != tuple && path_x->first_tuple->p_remote_cnxid != NULL) {
        tuple->p_remote_cnxid = path_x->first_tuple->p_remote_cnxid;
        tuple->p_remote_cnxid->nb_path_references++;
        ret = 0;
    }

    return ret;
}

int picoquic_check_cid_for_new_tuple(picoquic_cnx_t* cnx, uint64_t unique_path_id)
{
    int ret = 0;
    /* testing availability of connection ID is sufficient. */
    if (picoquic_obtain_stashed_cnxid(cnx, unique_path_id) == NULL) {
        if (cnx->unique_path_id_next > cnx->max_path_id_remote) {
            ret = PICOQUIC_ERROR_PATH_ID_BLOCKED;
        }
        else
        {
            ret = PICOQUIC_ERROR_PATH_CID_BLOCKED;
        }
    }
    return ret;
}

/* Check whether the connection state, number of paths, path ID and
* available CID will allow creation of a new path
*/
int picoquic_check_new_path_allowed(picoquic_cnx_t* cnx, int to_preferred_address)
{
    int ret = 0;

    if ((cnx->remote_parameters.migration_disabled && !to_preferred_address) ||
        cnx->local_parameters.migration_disabled) {
        /* Do not create new paths if migration is disabled */
        DBG_PRINTF("Tried to create probe with migration disabled = %d", cnx->remote_parameters.migration_disabled);
        ret = PICOQUIC_ERROR_MIGRATION_DISABLED;
    }
    else if (cnx->cnx_state < picoquic_state_client_almost_ready) {
        ret = PICOQUIC_ERROR_PATH_NOT_READY;
    }
    else if (cnx->nb_paths >= PICOQUIC_NB_PATH_TARGET) {
        /* Too many paths created already */
        ret = PICOQUIC_ERROR_PATH_LIMIT_EXCEEDED;
    }
    else {
        /* testing availability of connection ID is sufficient.
         * If multipath is enabled, connection IDs will
         * only be received if both peers have negotiated a sufficient path ID.
         * In any case, connection IDs can only be received if the connection
         * is almost ready.
         */
        uint64_t unique_path_id = 0;
        if (cnx->is_multipath_enabled) {
            /* Check the ID that picoquic_create_path would actually use */
            unique_path_id = picoquic_next_unique_path_id(cnx);
        }
        if (unique_path_id == UINT64_MAX || picoquic_obtain_stashed_cnxid(cnx, unique_path_id) == NULL) {
            if (cnx->unique_path_id_next > cnx->max_path_id_remote) {
                ret = PICOQUIC_ERROR_PATH_ID_BLOCKED;
            }
            else
            {
                ret = PICOQUIC_ERROR_PATH_CID_BLOCKED;
            }
        }
    }
    return ret;
}

int picoquic_subscribe_new_path_allowed(picoquic_cnx_t* cnx, int * is_already_allowed)
{
    int ret;
    PICOQUIC_THREAD_CHECK(cnx->quic);
        
    ret = picoquic_check_new_path_allowed(cnx, 0);

    *is_already_allowed = 0;
    if (ret == 0) {
        /* is allowed. Just say so -- get return code. */
        *is_already_allowed = 1;
        cnx->is_subscribed_to_path_allowed = 0;
        cnx->is_notified_that_path_is_allowed = 0;
    }
    else if (ret == PICOQUIC_ERROR_PATH_NOT_READY ||
        ret == PICOQUIC_ERROR_PATH_LIMIT_EXCEEDED ||
        ret == PICOQUIC_ERROR_PATH_ID_BLOCKED ||
        ret == PICOQUIC_ERROR_PATH_CID_BLOCKED) {
        /* transient error. Subscribe to the event and return 0 */
        cnx->is_subscribed_to_path_allowed = 1;
        cnx->is_notified_that_path_is_allowed = 0;
        ret = 0;
    }
    return ret;
}

/* Internal only API, notify that next path is now allowed. */
void picoquic_test_and_signal_new_path_allowed(picoquic_cnx_t* cnx)
{
    if (cnx->is_subscribed_to_path_allowed &&
        !cnx->is_notified_that_path_is_allowed)
    {
        if (picoquic_check_new_path_allowed(cnx, 0) == 0) {
            cnx->is_notified_that_path_is_allowed = 1;
            (void)cnx->callback_fn(cnx, 0, NULL, 0, picoquic_callback_next_path_allowed, cnx->callback_ctx, NULL);
        }
    }
}

int picoquic_verify_proposed_tuple(picoquic_cnx_t* cnx, struct sockaddr const** p_addr_peer,
    struct sockaddr const** p_addr_local, int* p_if_index)
{
    int ret = 0;
    struct sockaddr const* addr_peer = *p_addr_peer;
    struct sockaddr const* addr_local = *p_addr_local;
    int if_index = *p_if_index;

    /* verify that the peer and local addresses are correctly set */
    if (addr_peer == NULL || addr_peer->sa_family == 0) {
        if (addr_local == NULL || addr_local->sa_family == 0) {
            ret = PICOQUIC_ERROR_UNEXPECTED_ERROR;
        }
        else {
            /* Find the peer address from existing paths */
            for (int i = 0; i < cnx->nb_paths; i++) {
                if (cnx->path[i]->first_tuple->peer_addr.ss_family == addr_local->sa_family) {
                    addr_peer = (struct sockaddr*)&cnx->path[i]->first_tuple->peer_addr;
                    if_index = cnx->path[i]->first_tuple->if_index;
                    break;
                }
            }
            if (addr_peer == NULL || addr_peer->sa_family == 0) {
                ret = PICOQUIC_ERROR_UNEXPECTED_ERROR;
            }
        }
    }
    else if (addr_local == NULL || addr_local->sa_family == 0) {
        /* Find the local address from existing paths */
        for (int i = 0; i < cnx->nb_paths; i++) {
            if (cnx->path[i]->first_tuple->local_addr.ss_family == addr_peer->sa_family) {
                addr_local = (struct sockaddr*)&cnx->path[i]->first_tuple->local_addr;
                if_index = cnx->path[i]->first_tuple->if_index;
                break;
            }
        }
        if (addr_peer == NULL) {
            ret = PICOQUIC_ERROR_UNEXPECTED_ERROR;
        }
    }
    else if (addr_peer->sa_family != addr_local->sa_family) {
        ret = PICOQUIC_ERROR_PATH_ADDRESS_FAMILY;
    }

    if (ret == 0) {
        *p_addr_peer = addr_peer;
        *p_addr_local = addr_local;
        *p_if_index = if_index;
    }
    return ret;
}

int picoquic_probe_new_tuple(picoquic_cnx_t* cnx, picoquic_path_t* path_x, struct sockaddr const* addr_peer,
    struct sockaddr const* addr_local, int if_index, uint64_t current_time, int to_preferred_address)
{
    int ret;
    picoquic_tuple_t* existing = NULL;
    PICOQUIC_THREAD_CHECK(cnx->quic);
    ret = picoquic_verify_proposed_tuple(cnx, &addr_peer, &addr_local, &if_index);

    if (ret == 0) {
        existing = path_x->first_tuple;
        /* The local address is NULL if the caller gave none, and no path has an address of that family */
        while (existing != NULL && (picoquic_compare_addr(addr_peer, (struct sockaddr*)&existing->peer_addr) != 0 ||
            ((addr_local == NULL) ? existing->local_addr.ss_family != 0 :
                picoquic_compare_addr(addr_local, (struct sockaddr*)&existing->local_addr) != 0))) {
            existing = existing->next_tuple;
        }
    }

    if (existing == path_x->first_tuple && existing != NULL) {
        /* Probing the addresses of the first tuple restarts the path challenge, unless one is in progress */
        picoquic_set_path_challenge(cnx, picoquic_find_path_by_unique_id(cnx, path_x->unique_path_id), current_time);
    }
    else if (existing != NULL) {
        /* Probing the addresses of another tuple restarts its challenge, unless one is in progress */
        if (!existing->challenge_required || existing->challenge_verified || existing->challenge_failed) {
            picoquic_set_tuple_challenge(existing, current_time, cnx->quic->use_constant_challenges);
            existing->challenge_required = 1;
            existing->challenge_verified = 0;
            existing->challenge_failed = 0;
        }
        existing->to_preferred_address |= to_preferred_address;
    }
    else if (ret == 0) {
        /* Verify that a CID is available */
        ret = picoquic_check_cid_for_new_tuple(cnx, path_x->unique_path_id);
    }

    if (ret == 0 && existing == NULL) {
        picoquic_tuple_t * tuple = picoquic_create_tuple(path_x, addr_local, addr_peer, if_index);
        if (tuple == NULL) {
            ret = PICOQUIC_ERROR_MEMORY;
        }
        else {
            ret = picoquic_assign_peer_cnxid_to_tuple(cnx, path_x, tuple);
            if (ret == 0) {
                /* There was no NAT ongoing NAT rebinding, we created one, we need to initiate path challenges. */
                picoquic_set_tuple_challenge(tuple, current_time, cnx->quic->use_constant_challenges);
                tuple->challenge_required = 1;
                tuple->to_preferred_address = to_preferred_address;
            }
        }
    }

    return ret;
}

int picoquic_probe_new_path_ex(picoquic_cnx_t* cnx, const struct sockaddr* addr_peer,
    const struct sockaddr* addr_local, int if_index, uint64_t current_time, int to_preferred_address)
{
    int path_id = -1;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    if (!cnx->is_multipath_enabled || to_preferred_address) {
        return picoquic_probe_new_tuple(cnx, cnx->path[0], addr_peer, addr_local, if_index, current_time, to_preferred_address);
    }

    int ret = picoquic_check_new_path_allowed(cnx, to_preferred_address);

    if (ret == 0) {
        /* verify that the peer and local addresses are correctly set */
        ret = picoquic_verify_proposed_tuple(cnx, &addr_peer, &addr_local, &if_index);
    }

    if (ret == 0) {
        if (picoquic_create_path(cnx, current_time, addr_local, addr_peer, if_index, UINT64_MAX) > 0) {
            path_id = cnx->nb_paths - 1;
            picoquic_path_t* path_x = cnx->path[path_id];
            ret = picoquic_assign_peer_cnxid_to_tuple(cnx, path_x, path_x->first_tuple);

            if (ret != 0) {
                /* delete the path that was just created! */
                picoquic_delete_path(cnx, path_id);
            }
            else {
                path_x->path_is_published = 1;
                picoquic_register_path(cnx, path_x);
                picoquic_set_path_challenge(cnx, path_id, current_time);
                path_x->is_nat_challenge = 0;
                // path_x->first_tuple->if_index = if_index;
            }
        }
        else {
            ret = PICOQUIC_ERROR_MEMORY;
        }
    }

    return ret;
}



void picoquic_enable_path_callbacks(picoquic_cnx_t* cnx, int are_enabled)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    cnx->are_path_callbacks_enabled = are_enabled;
}

void picoquic_enable_path_callbacks_default(picoquic_quic_t* quic, int are_enabled)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->are_path_callbacks_enabled = are_enabled;
}

int picoquic_get_path_id_from_unique(picoquic_cnx_t* cnx, uint64_t unique_path_id)
{
    int ret = -1;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    for (int i = 0; i < cnx->nb_paths; i++) {
        if (cnx->path[i]->unique_path_id == unique_path_id) {
            ret = i;
            break;
        }
    }

    return ret;
}

int picoquic_set_app_path_ctx(picoquic_cnx_t* cnx, uint64_t unique_path_id, void* app_path_ctx)
{
    int ret = 0;
    int path_id = picoquic_get_path_id_from_unique(cnx, unique_path_id);
    if (path_id >= 0) {
        cnx->path[path_id]->app_path_ctx = app_path_ctx;
    } else {
        ret = -1;
    }
    return ret;
}

int picoquic_probe_new_path(picoquic_cnx_t* cnx, const struct sockaddr* addr_peer,
    const struct sockaddr* addr_local, uint64_t current_time)
{
    return picoquic_probe_new_path_ex(cnx, addr_peer, addr_local, 0, current_time, 0);
}

int picoquic_demote_local_cnxid_list(picoquic_cnx_t* cnx, uint64_t unique_path_id,
    uint64_t reason)
{
    int ret = 0;
    picoquic_local_cnxid_list_t* local_cnxid_list =
        picoquic_find_or_create_local_cnxid_list(cnx, unique_path_id, 0);

    if (local_cnxid_list != NULL &&
        !local_cnxid_list->is_demoted) {
        if ((ret = picoquic_queue_path_abandon_frame(cnx, unique_path_id, reason)) == 0) {
            picoquic_remote_cnxid_stash_t* remote_cnxid_stash =
                picoquic_find_or_create_remote_cnxid_stash(cnx, unique_path_id, 0);
            if (remote_cnxid_stash != NULL) {
                picoquic_delete_remote_cnxid_stash(cnx, remote_cnxid_stash);
            }
            local_cnxid_list->is_demoted = 1;
        }
        else {
            DBG_PRINTF("Cannot abandon path %" PRIu64, unique_path_id);
        }
    }
    return ret;
}


/* Check whether a path is the last one that can carry the connection. The other paths
 * do not count if they are demoted, about to be demoted, or still wait for a peer CID.
 * A demoted path is still counted in cnx->nb_paths until its demotion timer expires and
 * picoquic_delete_abandoned_paths() removes it, so cnx->nb_paths cannot be used here.
 */
int picoquic_is_last_usable_path(picoquic_cnx_t* cnx, int path_index)
{
    int is_last = (cnx->path[path_index]->first_tuple->p_remote_cnxid != NULL);

    for (int i = 0; is_last && i < cnx->nb_paths; i++) {
        if (i != path_index && !cnx->path[i]->path_is_demoted && !cnx->path[i]->is_abandon_requested &&
            cnx->path[i]->first_tuple->p_remote_cnxid != NULL) {
            is_last = 0;
        }
    }

    return is_last;
}

/* Demote the paths abandoned by the application since the last packet was prepared. */
void picoquic_demote_requested_paths(picoquic_cnx_t* cnx, uint64_t current_time)
{
    int path_index = 0;

    cnx->is_path_abandon_requested = 0;
    while (path_index < cnx->nb_paths) {
        if (cnx->path[path_index]->is_abandon_requested) {
            cnx->path[path_index]->is_abandon_requested = 0;
            /* Demoting path 0 swaps it with another path, so the same index is checked again */
            picoquic_demote_path(cnx, path_index, current_time, cnx->path[path_index]->abandon_reason);
        }
        else {
            path_index++;
        }
    }
}

int picoquic_abandon_path_ex(picoquic_cnx_t* cnx, uint64_t unique_path_id,
    uint64_t reason, uint64_t current_time, int is_immediate)
{
    int ret = 0;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    if (!cnx->is_multipath_enabled) {
        ret = -1;
    }
    else if (unique_path_id > cnx->max_path_id_remote ||
        unique_path_id > cnx->max_path_id_local) {
        /* that path has not been created yet */
        ret = -1;
    }
    else {
        /* Check whether there is a path by that ID */
        int path_index = picoquic_get_path_id_from_unique(cnx, unique_path_id);

        if (path_index >= 0) {
            if (!cnx->path[path_index]->path_is_demoted) {
                if (picoquic_is_last_usable_path(cnx, path_index)) {
                    /* That would mean leaving no path available. Don't do
                     * that: the application should close the connection
                     * instead, or probe a new path before abandoning this one.
                     */
                    ret = PICOQUIC_ERROR_PATH_LAST_REMAINING;
                }
                else if (is_immediate) {
                    /* Demote the path, and if it can be properly identified,
                     * post a path abandon frame.
                     */
                    picoquic_demote_path(cnx, path_index, current_time, reason);
                }
                else if (!cnx->path[path_index]->is_abandon_requested) {
                    /* The path may be in use if this is called from a callback: demote it at the next prepare */
                    cnx->path[path_index]->is_abandon_requested = 1;
                    cnx->path[path_index]->abandon_reason = reason;
                    cnx->is_path_abandon_requested = 1;
                    picoquic_reinsert_by_wake_time(cnx->quic, cnx, current_time);
                    SET_LAST_WAKE(cnx->quic, PICOQUIC_QUICCTX);
                }
            }
        }
        else {
            /* The path ID is not in use yet, but local cid have been allocated.
             * We need to send an abandon if not sent yet, mark the local CID
             * as demoted, and delete the stash. The stash has to remain deleted
             * even if we receive new CID for that path.
             */
            ret = picoquic_demote_local_cnxid_list(cnx, unique_path_id,
                reason);
        }
    }

    return ret;
}

int picoquic_abandon_path(picoquic_cnx_t* cnx, uint64_t unique_path_id,
    uint64_t reason, uint64_t current_time)
{
    return picoquic_abandon_path_ex(cnx, unique_path_id, reason, current_time, 0);
}

/* Management of "path_quality" feedback.
 */
/* High thresholds saturate, so a delta of UINT64_MAX disables the update */
static uint64_t picoquic_quality_threshold_high(uint64_t value, uint64_t delta)
{
    return (value > UINT64_MAX - delta) ? UINT64_MAX : value + delta;
}

void picoquic_refresh_path_quality_thresholds(picoquic_path_t* path_x)
{
    if (path_x->rtt_update_delta > 0) {
        if (path_x->smoothed_rtt > path_x->rtt_update_delta) {
            path_x->rtt_threshold_low = path_x->smoothed_rtt - path_x->rtt_update_delta;
        }
        else {
            path_x->rtt_threshold_low = 0;
        }
        path_x->rtt_threshold_high = picoquic_quality_threshold_high(path_x->smoothed_rtt, path_x->rtt_update_delta);
    }

    if (path_x->pacing_rate_update_delta > 0) {
        if (path_x->pacing.rate > path_x->pacing_rate_update_delta) {
            path_x->pacing_rate_threshold_low = path_x->pacing.rate - path_x->pacing_rate_update_delta;
        }
        else {
            path_x->pacing_rate_threshold_low = 0;
        }
        path_x->pacing_rate_threshold_high = picoquic_quality_threshold_high(path_x->pacing.rate, path_x->pacing_rate_update_delta);
        if (path_x->receive_rate_estimate > path_x->pacing_rate_update_delta) {
            path_x->receive_rate_threshold_low = path_x->receive_rate_estimate - path_x->pacing_rate_update_delta;
        }
        else {
            path_x->receive_rate_threshold_low = 0;
        }
        path_x->receive_rate_threshold_high = picoquic_quality_threshold_high(path_x->receive_rate_estimate, path_x->pacing_rate_update_delta);
    }
}

/* Thresholds are only valid if the path was subscribed */
static int picoquic_is_path_quality_outside_thresholds(picoquic_path_t* path_x)
{
    return ((path_x->rtt_update_delta > 0 && (
        path_x->smoothed_rtt < path_x->rtt_threshold_low ||
        path_x->smoothed_rtt > path_x->rtt_threshold_high)) ||
        (path_x->pacing_rate_update_delta > 0 && (
            path_x->pacing.rate < path_x->pacing_rate_threshold_low ||
            path_x->pacing.rate > path_x->pacing_rate_threshold_high ||
            path_x->receive_rate_estimate < path_x->receive_rate_threshold_low ||
            path_x->receive_rate_estimate > path_x->receive_rate_threshold_high)));
}

/* Note that the RTT or the data rate crossed a threshold */
void picoquic_check_path_quality(picoquic_cnx_t* cnx, picoquic_path_t* path_x)
{
    if (picoquic_is_path_quality_outside_thresholds(path_x)) {
        path_x->is_quality_changed = 1;
        cnx->is_quality_signal_needed = 1;
    }
}

/* Whether the pacing rate moved past the increase or decrease threshold since the last signal */
int picoquic_is_pacing_change_significant(picoquic_cnx_t* cnx, uint64_t rate)
{
    return ((rate > cnx->pacing_rate_signalled &&
        (rate - cnx->pacing_rate_signalled >= cnx->pacing_increase_threshold)) ||
        (rate < cnx->pacing_rate_signalled &&
            (cnx->pacing_rate_signalled - rate > cnx->pacing_decrease_threshold)));
}

/* All changes of nb_retransmit go through this function, so timeouts are only checked after a change */
void picoquic_set_path_nb_retransmit(picoquic_path_t* path_x, uint64_t nb_retransmit)
{
    if (path_x->nb_retransmit != nb_retransmit) {
        path_x->nb_retransmit = nb_retransmit;
        path_x->cnx->is_quality_signal_needed = 1;
    }
}

/* Tell the application that the pacing rate, the quality of a path or its number of timeouts changed. Never call this
 * while a packet is being prepared or parsed, because the application may abandon the path. Makes at most one call, since
 * the callback may change the list of paths: the flag stays set for the next time. Values are checked again, since they
 * may have moved back within the thresholds. Returns 1 if the application was called. */
int picoquic_signal_quality_changes(picoquic_cnx_t* cnx)
{
    int is_signalled = 0;

    if (cnx->cnx_state <= picoquic_state_ready &&
        cnx->cnx_state != picoquic_state_handshake_failure &&
        cnx->cnx_state != picoquic_state_handshake_failure_resend) {
        if (cnx->is_pacing_signal_needed) {
            cnx->is_pacing_signal_needed = 0;
            if (picoquic_is_pacing_change_significant(cnx, cnx->path[0]->pacing.rate)) {
                cnx->pacing_rate_signalled = cnx->path[0]->pacing.rate;
                (void)cnx->callback_fn(cnx, cnx->pacing_rate_signalled, NULL, 0, picoquic_callback_pacing_changed, cnx->callback_ctx, NULL);
                is_signalled = 1;
            }
        }
        for (int i = 0; i < cnx->nb_paths && !is_signalled; i++) {
            picoquic_path_t* path_x = cnx->path[i];

            if ((path_x->is_quality_changed || path_x->nb_retransmit != path_x->nb_retransmit_signalled) && !path_x->path_is_demoted) {
                int is_timeout_changed = (path_x->nb_retransmit != path_x->nb_retransmit_signalled);

                path_x->is_quality_changed = 0;
                path_x->nb_retransmit_signalled = path_x->nb_retransmit;
                if ((path_x->rtt_update_delta > 0 || path_x->pacing_rate_update_delta > 0) &&
                    (is_timeout_changed || picoquic_is_path_quality_outside_thresholds(path_x))) {
                    picoquic_refresh_path_quality_thresholds(path_x);
                    (void)cnx->callback_fn(cnx, path_x->unique_path_id, NULL, 0, picoquic_callback_path_quality_changed,
                        cnx->callback_ctx, path_x->app_path_ctx);
                    is_signalled = 1;
                }
            }
        }
        cnx->is_quality_signal_needed = is_signalled;
    }
    return is_signalled;
}

static void picoquic_get_path_quality_from_context(picoquic_path_t* path_x, picoquic_path_quality_t* quality)
{
    picoquic_refresh_path_quality_thresholds(path_x);
    quality->cwin = path_x->cwin;
    quality->rtt = path_x->smoothed_rtt;
    quality->rtt_sample = path_x->rtt_sample;
    quality->rtt_min = path_x->rtt_min;
    quality->rtt_max = path_x->rtt_max;
    quality->rtt_variant = path_x->rtt_variant;
    quality->pacing_rate = path_x->pacing.rate;
    quality->receive_rate_estimate = path_x->receive_rate_estimate;
    quality->sent = picoquic_get_sequence_number(path_x->cnx, path_x, picoquic_packet_context_application);
    quality->lost = path_x->nb_losses_found;
    quality->timer_losses = path_x->nb_timer_losses;
    quality->spurious_losses = path_x->nb_spurious;
    quality->max_spurious_rtt = path_x->max_spurious_rtt;
    quality->max_reorder_delay = path_x->max_reorder_delay;
    quality->max_reorder_gap = path_x->max_reorder_gap;
    quality->bytes_in_transit = path_x->bytes_in_transit;
    quality->bytes_sent = path_x->bytes_sent;
    quality->bytes_received = path_x->received;
    quality->nb_timeouts = path_x->nb_retransmit;
}

int picoquic_get_path_quality(picoquic_cnx_t* cnx, uint64_t unique_path_id, picoquic_path_quality_t* quality)
{
    int ret = -1;
    int path_id;
    PICOQUIC_THREAD_CHECK(cnx->quic);
    path_id = picoquic_get_path_id_from_unique(cnx, unique_path_id);
    if (path_id >= 0) {
        picoquic_path_t* path_x = cnx->path[path_id];
        picoquic_get_path_quality_from_context(path_x, quality);
        ret = 0;
    }
    return ret;
}

void picoquic_get_default_path_quality(picoquic_cnx_t* cnx, picoquic_path_quality_t* quality)
{
    picoquic_path_t* path_x = cnx->path[0];
    picoquic_get_path_quality_from_context(path_x, quality);
}

void picoquic_subscribe_to_quality_update_per_path_context(picoquic_path_t * path_x,
    uint64_t pacing_rate_delta, uint64_t rtt_delta)
{
    path_x->pacing_rate_update_delta = pacing_rate_delta;
    path_x->rtt_update_delta = rtt_delta;
    picoquic_refresh_path_quality_thresholds(path_x);
}

int picoquic_subscribe_to_quality_update_per_path(picoquic_cnx_t* cnx, uint64_t unique_path_id,
    uint64_t pacing_rate_delta, uint64_t rtt_delta)
{
    int ret = 0;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    cnx->is_path_quality_update_requested = 1;

    int path_id = picoquic_get_path_id_from_unique(cnx, unique_path_id);
    if (path_id >= 0) {
        picoquic_subscribe_to_quality_update_per_path_context(cnx->path[path_id],
            pacing_rate_delta, rtt_delta);
    }
    else {
        ret = -1;
    }

    return ret;
}

void picoquic_subscribe_to_quality_update(picoquic_cnx_t* cnx, uint64_t pacing_rate_delta, uint64_t rtt_delta)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    cnx->pacing_rate_update_delta = pacing_rate_delta;
    cnx->rtt_update_delta = rtt_delta;
    cnx->is_path_quality_update_requested = 1;

    for (int i = 0; i < cnx->nb_paths; i++) {
        picoquic_subscribe_to_quality_update_per_path_context(cnx->path[i],
            pacing_rate_delta, rtt_delta);
    }
}

void picoquic_default_quality_update(picoquic_quic_t* quic, uint64_t pacing_rate_delta, uint64_t rtt_delta)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->pacing_rate_update_delta = pacing_rate_delta;
    quic->rtt_update_delta = rtt_delta;
}

#if 0
/* Setting the socket creation function */

int picoquic_set_socket_fn(picoquic_quic_t* quic, picoquic_create_socket_fn socket_fn, void* create_socket_ctx)
{
    return 0;
}
#endif

/* management of path */

int picoquic_refresh_path_connection_id(picoquic_cnx_t* cnx, uint64_t unique_path_id)
{
    int ret = -1;
    int path_id = picoquic_get_path_id_from_unique(cnx, unique_path_id);
    if (path_id >= 0) {
        ret = picoquic_renew_path_connection_id(cnx, cnx->path[path_id]);
    }
    return ret;
}

int picoquic_set_stream_path_affinity(picoquic_cnx_t* cnx, uint64_t stream_id, uint64_t unique_path_id)
{
    int ret = 0;
    picoquic_stream_head_t* stream = picoquic_find_stream(cnx, stream_id);

    if (stream == NULL) {
        ret = -1;
    } else if (unique_path_id == UINT64_MAX) {
        stream->affinity_path = NULL;
    }
    else {
        int path_id = picoquic_get_path_id_from_unique(cnx, unique_path_id);
        if (path_id >= 0) {
            stream->affinity_path = cnx->path[path_id];
        }
        else {
            ret = -1;
        }
    }
    return ret;
}

int picoquic_set_path_status(picoquic_cnx_t* cnx, uint64_t unique_path_id, picoquic_path_status_enum status)
{
    int ret = 0;
    int path_id = picoquic_get_path_id_from_unique(cnx, unique_path_id);
    if (path_id >= 0) {
        cnx->path[path_id]->path_is_backup = (status != picoquic_path_status_available);
        ret = picoquic_queue_path_available_or_backup_frame(cnx, cnx->path[path_id], status);
    }
    return ret;
}

int picoquic_get_path_addr(picoquic_cnx_t* cnx, uint64_t unique_path_id, int local, struct sockaddr_storage* addr)
{
    int ret = 0;
    int path_id = picoquic_get_path_id_from_unique(cnx, unique_path_id);
    if (path_id >= 0) {
        struct sockaddr_storage* local_addr = NULL;
        switch (local) {
        case 1:
            local_addr = &cnx->path[path_id]->first_tuple->local_addr;
            break;
        case 2:
            local_addr = &cnx->path[path_id]->first_tuple->peer_addr;
            break;
        case 3:
            local_addr = &cnx->path[path_id]->first_tuple->observed_addr;
            break;
        default:
            break;
        }
        if (local_addr == NULL) {
            ret = -1;
        }
        else {
            picoquic_store_addr(addr, (struct sockaddr*)local_addr);
        }
    }

    return ret;
}

void picoquic_update_peer_addr(picoquic_path_t* path_x, const struct sockaddr* peer_addr)
{
    /* Set the addresses */
    picoquic_store_addr(&path_x->first_tuple->peer_addr, peer_addr);
    /* Keep track of the update */
    path_x->observed_addr_acked = 0;
    path_x->first_tuple->nb_observed_repeat = 0;
}

/* Reset the path MTU, for example if too many packet losses are detected */
void picoquic_reset_path_mtu(picoquic_path_t* path_x)
{
    /* Re-initialize the MTU */
    path_x->send_mtu = (path_x->first_tuple->peer_addr.ss_family == 0 || path_x->first_tuple->peer_addr.ss_family == AF_INET) ?
        PICOQUIC_INITIAL_MTU_IPV4 : PICOQUIC_INITIAL_MTU_IPV6;
    /* Reset the MTU discovery context */
    path_x->send_mtu_max_tried = 0;
    path_x->mtu_probe_sent = 0;
}

/* Set the path RTT estimator to its initial values */
void picoquic_init_path_rtt(picoquic_path_t* path_x)
{
    path_x->smoothed_rtt = PICOQUIC_INITIAL_RTT;
    path_x->rtt_variant = 0;
    path_x->retransmit_timer = PICOQUIC_INITIAL_RETRANSMIT_TIMER;
    path_x->rtt_min = 0;
    path_x->rtt_max = 0;
    path_x->rtt_sample = 0;
    path_x->rtt_init_time = 0;
    path_x->one_way_delay_sample = 0;
    path_x->rtt_packet_previous_period = 0;
    path_x->rtt_time_previous_period = 0;
    path_x->nb_rtt_estimate_in_period = 0;
    path_x->sum_rtt_estimate_in_period = 0;
    path_x->max_rtt_estimate_in_period = 0;
    path_x->min_rtt_estimate_in_period = 0;
    path_x->max_spurious_rtt = 0;
    path_x->max_reorder_delay = 0;
    path_x->max_reorder_gap = 0;
}

/* Restart from new packets only: packets in transit no longer count for CC, RTT or bandwidth */
static void picoquic_restart_path_counters(picoquic_cnx_t* cnx, picoquic_path_t* path_x, uint64_t current_time)
{
    picoquic_packet_context_t* pkt_ctx = (cnx->is_multipath_enabled) ?
        &path_x->pkt_ctx : &cnx->pkt_ctx[picoquic_packet_context_application];

    path_x->cc_reset_pn = pkt_ctx->send_sequence;
    picoquic_set_path_nb_retransmit(path_x, 0);
    path_x->bytes_in_transit = 0;
    path_x->bandwidth_estimate = 0;
    path_x->bandwidth_estimate_max = 0;
    path_x->peak_bandwidth_estimate = 0;
    path_x->max_sample_acked_time = 0;
    path_x->max_sample_sent_time = 0;
    path_x->max_sample_delivered = 0;
    path_x->cwin = PICOQUIC_CWIN_INITIAL;
    picoquic_pacing_init(&path_x->pacing, current_time);
}

static void picoquic_notify_path_reset(picoquic_cnx_t* cnx, picoquic_path_t* path_x, uint64_t current_time,
    picoquic_congestion_notification_t notification)
{
    if (cnx->congestion_alg != NULL) {
        picoquic_per_ack_state_t ack_state = { 0 };
        cnx->congestion_alg->alg_notify(cnx, path_x, notification, &ack_state, current_time);
    }
}

/* Reset congestion control and RTT after migrating to a new address (RFC 9000, section 9.4) */
void picoquic_reset_path_congestion(picoquic_cnx_t* cnx, picoquic_path_t* path_x, uint64_t current_time)
{
    uint64_t highest_acknowledged = (cnx->is_multipath_enabled) ? path_x->pkt_ctx.highest_acknowledged :
        cnx->pkt_ctx[picoquic_packet_context_application].highest_acknowledged;

    /* Snapshot only after an ACK of a packet sent since the last restart, so repeated rebindings cannot keep the CC blind */
    path_x->pre_reset.is_valid = 0;
    if (path_x->rtt_init_time > 0 && highest_acknowledged != UINT64_MAX && highest_acknowledged >= path_x->cc_reset_pn) {
        path_x->pre_reset.smoothed_rtt = path_x->smoothed_rtt;
        path_x->pre_reset.rtt_variant = path_x->rtt_variant;
        path_x->pre_reset.retransmit_timer = path_x->retransmit_timer;
        path_x->pre_reset.rtt_min = path_x->rtt_min;
        path_x->pre_reset.rtt_max = path_x->rtt_max;
        path_x->pre_reset.max_spurious_rtt = path_x->max_spurious_rtt;
        path_x->pre_reset.max_reorder_delay = path_x->max_reorder_delay;
        path_x->pre_reset.max_reorder_gap = path_x->max_reorder_gap;
        path_x->pre_reset.rtt_init_time = path_x->rtt_init_time;
        path_x->pre_reset.send_mtu = path_x->send_mtu;
        path_x->pre_reset.send_mtu_max_tried = path_x->send_mtu_max_tried;
        path_x->pre_reset.cwin = path_x->cwin;
        path_x->pre_reset.is_valid = 1;
    }
    picoquic_init_path_rtt(path_x);
    picoquic_restart_path_counters(cnx, path_x, current_time);
    picoquic_notify_path_reset(cnx, path_x, current_time, picoquic_congestion_notification_reset);
    picoquic_log_app_message(cnx, "Reset congestion control on path %" PRIu64 " after migration, from packet %" PRIu64,
        path_x->unique_path_id, path_x->cc_reset_pn);
}

/* Return to the address used before a spurious NAT rebinding: restore RTT and MTU, restart bandwidth measurements */
void picoquic_spurious_path_congestion(picoquic_cnx_t* cnx, picoquic_path_t* path_x, uint64_t current_time)
{
    picoquic_init_path_rtt(path_x);
    if (path_x->pre_reset.is_valid) {
        path_x->smoothed_rtt = path_x->pre_reset.smoothed_rtt;
        path_x->rtt_variant = path_x->pre_reset.rtt_variant;
        path_x->retransmit_timer = path_x->pre_reset.retransmit_timer;
        path_x->rtt_min = path_x->pre_reset.rtt_min;
        path_x->rtt_max = path_x->pre_reset.rtt_max;
        path_x->max_spurious_rtt = path_x->pre_reset.max_spurious_rtt;
        path_x->max_reorder_delay = path_x->pre_reset.max_reorder_delay;
        path_x->max_reorder_gap = path_x->pre_reset.max_reorder_gap;
        path_x->rtt_init_time = path_x->pre_reset.rtt_init_time;
        path_x->send_mtu = path_x->pre_reset.send_mtu;
        path_x->send_mtu_max_tried = path_x->pre_reset.send_mtu_max_tried;
    }
    /* The CC reads path_x->pre_reset while processing the notification */
    picoquic_restart_path_counters(cnx, path_x, current_time);
    picoquic_notify_path_reset(cnx, path_x, current_time, picoquic_congestion_notification_spurious_reset);
    path_x->pre_reset.is_valid = 0;
    picoquic_log_app_message(cnx, "Spurious congestion control reset on path %" PRIu64 " after NAT rebinding, from packet %" PRIu64,
        path_x->unique_path_id, path_x->cc_reset_pn);
}

/* From one unverified address to another: restart RTT and counters, keep the CC state and the pre-reset snapshots */
void picoquic_restart_path_after_rebinding(picoquic_cnx_t* cnx, picoquic_path_t* path_x, uint64_t current_time)
{
    picoquic_init_path_rtt(path_x);
    picoquic_restart_path_counters(cnx, path_x, current_time);
    picoquic_log_app_message(cnx, "Restart path %" PRIu64 " counters after second NAT rebinding, from packet %" PRIu64,
        path_x->unique_path_id, path_x->cc_reset_pn);
}


/* Packets sent before the last CC reset of their path do not count for congestion control or RTT */
int picoquic_is_packet_after_cc_reset(picoquic_packet_t* packet)
{
    return packet->send_path != NULL &&
        (packet->pc != picoquic_packet_context_application ||
            packet->sequence_number >= packet->send_path->cc_reset_pn);
}

/* Manage ACK context and Packet context */
void picoquic_init_ack_ctx(picoquic_cnx_t* cnx, picoquic_ack_context_t* ack_ctx)
{
    picoquic_sack_list_init(&ack_ctx->sack_list, picoquic_sack_list_packet_numbers);
    ack_ctx->time_stamp_largest_received = UINT64_MAX;
    ack_ctx->act[0].highest_ack_sent = 0;
    ack_ctx->act[0].highest_ack_sent_time = cnx->start_time;
    ack_ctx->act[0].ack_needed = 0;
    ack_ctx->act[1].highest_ack_sent = 0;
    ack_ctx->act[1].highest_ack_sent_time = cnx->start_time;
    ack_ctx->act[1].ack_needed = 0;
}

void picoquic_init_packet_ctx(picoquic_cnx_t* cnx, picoquic_packet_context_t* pkt_ctx, picoquic_packet_context_enum pc)
{
    if (cnx->quic->random_initial && 
        (pc == picoquic_packet_context_initial || cnx->quic->random_initial > 1)){
        pkt_ctx->send_sequence = picoquic_crypto_uniform_random(cnx->quic, PICOQUIC_PN_RANDOM_RANGE) +
            PICOQUIC_PN_RANDOM_MIN;
    }
    else {
        pkt_ctx->send_sequence = 0;
    }
    pkt_ctx->pending_last = NULL;
    pkt_ctx->pending_first = NULL;
    pkt_ctx->highest_acknowledged = pkt_ctx->send_sequence - 1;
    pkt_ctx->latest_time_acknowledged = cnx->start_time;
    pkt_ctx->highest_acknowledged_time = cnx->start_time;
}

/*
 * Manage the stash of connection IDs sent by the peer 
 */
picoquic_remote_cnxid_stash_t* picoquic_find_or_create_remote_cnxid_stash(picoquic_cnx_t* cnx, uint64_t unique_path_id, int do_create)
{
    picoquic_remote_cnxid_stash_t* remote_cnxid_stash = cnx->first_remote_cnxid_stash;
    picoquic_remote_cnxid_stash_t** p_previous = &cnx->first_remote_cnxid_stash;

    while (remote_cnxid_stash != NULL && remote_cnxid_stash->unique_path_id != unique_path_id) {
        p_previous = &remote_cnxid_stash->next_stash;
        remote_cnxid_stash = remote_cnxid_stash->next_stash;
    }

    if (remote_cnxid_stash == NULL && do_create) {
        remote_cnxid_stash = (picoquic_remote_cnxid_stash_t*)malloc(sizeof(picoquic_remote_cnxid_stash_t));
        if (remote_cnxid_stash != NULL) {
            memset(remote_cnxid_stash, 0, sizeof(picoquic_remote_cnxid_stash_t));
            remote_cnxid_stash->unique_path_id = unique_path_id;
            *p_previous = remote_cnxid_stash;
        }
    }

    return remote_cnxid_stash;
}

/* The received mask only covers the 64 last sequences */
static int picoquic_is_remote_cnxid_too_old(picoquic_remote_cnxid_stash_t* remote_cnxid_stash, uint64_t sequence)
{
    return sequence + 64 < remote_cnxid_stash->received_sequence_next;
}

static int picoquic_is_remote_cnxid_received(picoquic_remote_cnxid_stash_t* remote_cnxid_stash, uint64_t sequence)
{
    return sequence < remote_cnxid_stash->received_sequence_next &&
        !picoquic_is_remote_cnxid_too_old(remote_cnxid_stash, sequence) &&
        ((remote_cnxid_stash->received_sequence_mask >> (remote_cnxid_stash->received_sequence_next - 1 - sequence)) & 1) != 0;
}

static void picoquic_set_remote_cnxid_received(picoquic_remote_cnxid_stash_t* remote_cnxid_stash, uint64_t sequence)
{
    if (sequence >= remote_cnxid_stash->received_sequence_next) {
        uint64_t shift = sequence + 1 - remote_cnxid_stash->received_sequence_next;

        remote_cnxid_stash->received_sequence_mask = (shift >= 64) ? 0 : remote_cnxid_stash->received_sequence_mask << shift;
        remote_cnxid_stash->received_sequence_mask |= 1;
        remote_cnxid_stash->received_sequence_next = sequence + 1;
    }
    else if (!picoquic_is_remote_cnxid_too_old(remote_cnxid_stash, sequence)) {
        remote_cnxid_stash->received_sequence_mask |= ((uint64_t)1) << (remote_cnxid_stash->received_sequence_next - 1 - sequence);
    }
}

int picoquic_init_cnxid_stash(picoquic_cnx_t* cnx)
{
    int ret = 0;
    picoquic_remote_cnxid_stash_t* remote_cnxid_stash = picoquic_find_or_create_remote_cnxid_stash(cnx, 0, 1);
    if (remote_cnxid_stash == NULL || remote_cnxid_stash->cnxid_stash_first != NULL) {
        ret = PICOQUIC_TRANSPORT_INTERNAL_ERROR;
    }
    else {
        remote_cnxid_stash->cnxid_stash_first = (picoquic_remote_cnxid_t*)malloc(sizeof(picoquic_remote_cnxid_t));
        cnx->path[0]->first_tuple->p_remote_cnxid = remote_cnxid_stash->cnxid_stash_first;
        if (remote_cnxid_stash->cnxid_stash_first == NULL) {
            ret = PICOQUIC_TRANSPORT_INTERNAL_ERROR;
        }
        else {
            memset(remote_cnxid_stash->cnxid_stash_first, 0, sizeof(picoquic_remote_cnxid_t));
            remote_cnxid_stash->cnxid_stash_first->nb_path_references++;
            picoquic_set_remote_cnxid_received(remote_cnxid_stash, 0);

            /* Initialize the reset secret to a random value. This
            * will prevent spurious matches to an all zero value, for example.
            * The real value will be set when receiving the transport parameters.
            */
            picoquic_public_random(remote_cnxid_stash->cnxid_stash_first->reset_secret, PICOQUIC_RESET_SECRET_SIZE);
        }
    }
    return ret;
}

uint64_t picoquic_add_remote_cnxid_to_stash(picoquic_cnx_t* cnx, picoquic_remote_cnxid_stash_t* remote_cnxid_stash, uint64_t retire_before,
    const uint64_t sequence, const uint8_t cid_length, const uint8_t* cnxid_bytes,
    const uint8_t* secret_bytes, picoquic_remote_cnxid_t** pstashed)
{
    int ret = 0;
    int is_duplicate = 0;
    size_t nb_cid_received = 0;
    picoquic_connection_id_t cnx_id;
    picoquic_remote_cnxid_t* next_stash = remote_cnxid_stash->cnxid_stash_first;
    picoquic_remote_cnxid_t* last_stash = NULL;
    picoquic_remote_cnxid_t* stashed = NULL;
    int is_late = 0;
    int nb_cid_retired_before = 0;

    if (retire_before < remote_cnxid_stash->retire_cnxid_before) {
        retire_before = remote_cnxid_stash->retire_cnxid_before;
    }

    /* A late CID is retired without being used, whether it is new or repeated */
    if (sequence < retire_before || picoquic_is_remote_cnxid_too_old(remote_cnxid_stash, sequence)) {
        is_late = 1;
        nb_cid_retired_before = 1;
    }

    /* verify the format */
    if (picoquic_parse_connection_id(cnxid_bytes, cid_length, &cnx_id) == 0) {
        ret = PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR;
    }

    if (ret == 0 && cnx->path[0]->first_tuple->p_remote_cnxid->cnx_id.id_len == 0) {
        /* Protocol error. The peer is using null length cnx_id */
        ret = PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION;
    }

    while (ret == 0 && is_duplicate == 0 && next_stash != NULL) {
        if (picoquic_compare_connection_id(&cnx_id, &next_stash->cnx_id) == 0)
        {
            if (next_stash->sequence == sequence &&
                cnx_id.id_len == next_stash->cnx_id.id_len &&
                (cnx_id.id_len == 0 || memcmp(cnx_id.id, next_stash->cnx_id.id, cnx_id.id_len) == 0) &&
                memcmp(secret_bytes, next_stash->reset_secret, PICOQUIC_RESET_SECRET_SIZE) == 0) {
                is_duplicate = 1;
            }
            else {
                ret = PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION;
            }
            break;
        }
        else if (next_stash->sequence == sequence) {
            ret = PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION;
        }
        else if (memcmp(secret_bytes, next_stash->reset_secret, PICOQUIC_RESET_SECRET_SIZE) == 0) {
            ret = PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION;
        }
        else {
            if (next_stash->sequence < retire_before || next_stash->retire_sent) {
                nb_cid_retired_before++;
            }
            nb_cid_received++;
        }
        last_stash = next_stash;
        next_stash = next_stash->next;
    }

    /* A sequence already received but not in the stash was retired: ignore the repeated frame */
    if (ret == 0 && is_duplicate == 0 && !picoquic_is_remote_cnxid_received(remote_cnxid_stash, sequence)) {
        if (nb_cid_received >= cnx->local_parameters.active_connection_id_limit + nb_cid_retired_before ||
            nb_cid_received >= 2*cnx->local_parameters.active_connection_id_limit) {
            ret = PICOQUIC_TRANSPORT_CONNECTION_ID_LIMIT_ERROR;
        }
        else {
            stashed = (picoquic_remote_cnxid_t*)malloc(sizeof(picoquic_remote_cnxid_t));

            if (stashed == NULL) {
                ret = PICOQUIC_TRANSPORT_INTERNAL_ERROR;
            }
            else {
                memset(stashed, 0, sizeof(picoquic_remote_cnxid_t));
                (void)picoquic_parse_connection_id(cnxid_bytes, cid_length, &stashed->cnx_id);
                stashed->sequence = sequence;
                memcpy(stashed->reset_secret, secret_bytes, PICOQUIC_RESET_SECRET_SIZE);
                stashed->next = NULL;
                picoquic_set_remote_cnxid_received(remote_cnxid_stash, sequence);

                if (last_stash == NULL) {
                    remote_cnxid_stash->cnxid_stash_first = stashed;
                }
                else {
                    last_stash->next = stashed;
                }

                if (is_late) {
                    /* Keep the CID in the stash until the RETIRE frame is acknowledged */
                    stashed->needs_removal = 1;
                    if (picoquic_queue_retire_connection_id_frame(cnx, remote_cnxid_stash->unique_path_id, sequence) != 0) {
                        ret = PICOQUIC_TRANSPORT_INTERNAL_ERROR;
                    }
                    else {
                        stashed->retire_sent = 1;
                    }
                }
            }
        }
    }

    /* the return argument is only used in tests */

    if (pstashed != NULL) {
        *pstashed = stashed;
    }

    return ret;
}

uint64_t picoquic_stash_remote_cnxid(picoquic_cnx_t* cnx, uint64_t retire_before_next,
    const uint64_t unique_path_id, const uint64_t sequence, const uint8_t cid_length, const uint8_t* cnxid_bytes,
    const uint8_t* secret_bytes, picoquic_remote_cnxid_t** pstashed)
{
    uint64_t transport_error = 0;
    picoquic_remote_cnxid_stash_t* remote_cnxid_stash = picoquic_find_or_create_remote_cnxid_stash(cnx, unique_path_id, 1);

    if (remote_cnxid_stash == NULL) {
        transport_error = PICOQUIC_TRANSPORT_INTERNAL_ERROR;
    }
    else {
        transport_error = picoquic_add_remote_cnxid_to_stash(cnx, remote_cnxid_stash, retire_before_next,
            sequence, cid_length, cnxid_bytes, secret_bytes, pstashed);
    }
    return transport_error;
}

picoquic_remote_cnxid_t* picoquic_remove_cnxid_from_stash(picoquic_cnx_t* cnx, picoquic_remote_cnxid_stash_t* remote_cnxid_stash,
    picoquic_remote_cnxid_t* removed, picoquic_remote_cnxid_t* previous)
{
    picoquic_remote_cnxid_t* stashed = NULL;

    if (cnx != NULL && remote_cnxid_stash != NULL && remote_cnxid_stash->cnxid_stash_first != NULL && removed != NULL) {
        stashed = remote_cnxid_stash->cnxid_stash_first;
        /* Verify the value of the previous pointer */
        if (previous != NULL) {
            if (previous->next == removed) {
                stashed = removed;
            }
            else {
                previous = NULL;
            }
        }
        /* If the previous pointer was NULL or invalid, reset it */
        if (previous == NULL) {
            while (stashed != NULL && removed != stashed) {
                previous = stashed;
                stashed = stashed->next;
            }
        }
        /* Actually remove the element from the stash */
        if (stashed != NULL) {
            stashed = stashed->next;
            if (previous == NULL) {
                remote_cnxid_stash->cnxid_stash_first = stashed;
            }
            else {
                previous->next = stashed;
            }
            free(removed);
        }
    }
    return stashed;
}

picoquic_remote_cnxid_t* picoquic_remove_stashed_cnxid(picoquic_cnx_t* cnx, uint64_t unique_path_id,
    picoquic_remote_cnxid_t* removed, picoquic_remote_cnxid_t* previous)
{
    picoquic_remote_cnxid_stash_t* remote_cnxid_stash = picoquic_find_or_create_remote_cnxid_stash(cnx,
        (cnx->is_multipath_enabled)?unique_path_id:0, 0);

    return picoquic_remove_cnxid_from_stash(cnx, remote_cnxid_stash, removed, previous);
}

picoquic_remote_cnxid_t* picoquic_get_cnxid_from_stash(picoquic_remote_cnxid_stash_t* stash)
{
    picoquic_remote_cnxid_t* stashed = NULL;
    if (stash != NULL) {
        stashed = stash->cnxid_stash_first;
        while (stashed != NULL && stashed->cnx_id.id_len > 0
            && (stashed->nb_path_references != 0 || stashed->needs_removal)) {
            stashed = stashed->next;
        }
    }
    return stashed;
}

picoquic_remote_cnxid_t* picoquic_obtain_stashed_cnxid(picoquic_cnx_t* cnx, uint64_t unique_path_id)
{
    picoquic_remote_cnxid_stash_t* stash = picoquic_find_or_create_remote_cnxid_stash(cnx, unique_path_id, 0);
    picoquic_remote_cnxid_t* stashed = picoquic_get_cnxid_from_stash(stash);
    
    return stashed;
}

void picoquic_dereference_stashed_cnxid_tuple(picoquic_cnx_t* cnx, picoquic_path_t * path_x, picoquic_tuple_t * tuple, int is_deleting_cnx)
{
    if (tuple->p_remote_cnxid != NULL) {
        if (tuple->p_remote_cnxid->nb_path_references <= 1) {
            uint64_t unique_path_id = (cnx->is_multipath_enabled) ? path_x->unique_path_id : 0;
            if (!is_deleting_cnx && !tuple->p_remote_cnxid->retire_sent) {
                /* if this was the last reference, retire the old cnxid */
                if (picoquic_queue_retire_connection_id_frame(cnx, unique_path_id, tuple->p_remote_cnxid->sequence) != 0) {
                    DBG_PRINTF("Could not properly retire CID[%" PRIu64 "]", tuple->p_remote_cnxid->sequence);
                }
                else {
                    tuple->p_remote_cnxid->retire_sent = 1;
                }
            }
            if (is_deleting_cnx || tuple->p_remote_cnxid->retire_acked) {
                /* Delete and perhaps recycle the queued packets */
                (void)picoquic_remove_stashed_cnxid(cnx, path_x->unique_path_id, tuple->p_remote_cnxid, NULL);
            }
        }
        else {
            tuple->p_remote_cnxid->nb_path_references--;
        }
    }
    tuple->p_remote_cnxid = NULL;
}

void picoquic_dereference_stashed_cnxid(picoquic_cnx_t* cnx, picoquic_path_t* path_x, int is_deleting_cnx)
{
    picoquic_dereference_stashed_cnxid_tuple(cnx, path_x, path_x->first_tuple, is_deleting_cnx);
}

uint64_t picoquic_remove_not_before_from_stash(picoquic_cnx_t* cnx, picoquic_remote_cnxid_stash_t* cnxid_stash, uint64_t not_before, uint64_t current_time)
{
    uint64_t ret = 0;
    if (cnxid_stash != NULL) {

        picoquic_remote_cnxid_t* next_stash = cnxid_stash->cnxid_stash_first;
        picoquic_remote_cnxid_t* previous_stash = NULL;

        while (ret == 0 && next_stash != NULL) {
            next_stash->needs_removal |= (next_stash->sequence < not_before);
            if (next_stash->needs_removal && next_stash->nb_path_references == 0) {
                if (!next_stash->retire_sent) {
                    ret = picoquic_queue_retire_connection_id_frame(cnx, cnxid_stash->unique_path_id, next_stash->sequence);
                    if (ret == 0) {
                        next_stash->retire_sent = 1;
                    }
                }
                if (ret == 0 && next_stash->retire_acked) {
                    next_stash = picoquic_remove_cnxid_from_stash(cnx, cnxid_stash, next_stash, previous_stash);
                }
                else {
                    previous_stash = next_stash;
                    next_stash = next_stash->next;
                }
            }
            else {
                previous_stash = next_stash;
                next_stash = next_stash->next;
            }
        }

        /* We need to stop transmitting data to the old CID. But we cannot just delete
        * the correspondng paths,because there may be some data in transit. We must
        * also ensure that at least one default path migrates successfully to a
        * valid CID. As long as new CID are available, we can simply replace the
        * old one by a new one. If no CID is available, the old path should be marked
        * as failing, and thus scheduled for deletion after a time-out */

        if (cnx->is_multipath_enabled) {
            int path_index = picoquic_find_path_by_unique_id(cnx, cnxid_stash->unique_path_id);
            if (path_index >= 0 &&
                cnx->path[path_index]->first_tuple != NULL &&
                cnx->path[path_index]->first_tuple->p_remote_cnxid != NULL &&
                cnx->path[path_index]->first_tuple->p_remote_cnxid->sequence < not_before &&
                cnx->path[path_index]->first_tuple->p_remote_cnxid->cnx_id.id_len > 0 &&
                !cnx->path[path_index]->path_is_demoted) {
                ret = picoquic_renew_connection_id(cnx, path_index);
                if (ret != 0) {
                    DBG_PRINTF("Renew CNXID returns %x\n", ret);
                    if (path_index == 0) {
                        ret = PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION;
                    }
                    else {
                        ret = 0;
                        picoquic_demote_path(cnx, path_index, current_time, 0);
                    }
                }
            }
        }
        else {
            for (int i = 0; ret == 0 && i < cnx->nb_paths; i++) {
                if (cnx->path[i]->first_tuple->p_remote_cnxid->sequence < not_before &&
                    cnx->path[i]->first_tuple->p_remote_cnxid->cnx_id.id_len > 0 &&
                    !cnx->path[i]->path_is_demoted) {
                    ret = picoquic_renew_connection_id(cnx, i);
                    if (ret != 0) {
                        DBG_PRINTF("Renew CNXID returns %x\n", ret);
                        if (i == 0) {
                            ret = PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION;
                        }
                        else {
                            ret = 0;
                            picoquic_demote_path(cnx, i, current_time, 0);
                        }
                    }
                }
            }
        }
    }

    return ret;
}

uint64_t picoquic_remove_not_before_cid(picoquic_cnx_t* cnx, uint64_t unique_path_id, uint64_t not_before, uint64_t current_time)
{
    uint64_t transport_error = 0;
    picoquic_remote_cnxid_stash_t* cnxid_stash = picoquic_find_or_create_remote_cnxid_stash(cnx, unique_path_id, 0);

    if (cnxid_stash != NULL) {
        transport_error = picoquic_remove_not_before_from_stash(cnx, cnxid_stash, not_before, current_time);
    }

    return transport_error;
}

void picoquic_delete_remote_cnxid_stash(picoquic_cnx_t* cnx, picoquic_remote_cnxid_stash_t* cnxid_stash)
{
    picoquic_remote_cnxid_stash_t* previous = cnx->first_remote_cnxid_stash;

    while (cnxid_stash->cnxid_stash_first != NULL) {
        picoquic_remove_cnxid_from_stash(cnx, cnxid_stash, cnxid_stash->cnxid_stash_first, NULL);
    }

    if (previous == cnxid_stash) {
        cnx->first_remote_cnxid_stash = cnxid_stash->next_stash;
    }
    else {
        while (previous != NULL) {
            if (previous->next_stash == cnxid_stash) {
                previous->next_stash = cnxid_stash->next_stash;
                break;
            }
            previous = previous->next_stash;
        }
    }
    free(cnxid_stash);
}

void picoquic_delete_remote_cnxid_stashes(picoquic_cnx_t* cnx)
{
    while (cnx->first_remote_cnxid_stash != NULL) {
        picoquic_delete_remote_cnxid_stash(cnx, cnx->first_remote_cnxid_stash);
    }
}

/* Start using a new connection ID for the existing path
 */
int picoquic_renew_path_connection_id(picoquic_cnx_t* cnx, picoquic_path_t* path_x)
{
    int ret = 0;
    picoquic_remote_cnxid_t* stashed = NULL;
    uint64_t cid_path_id = (cnx->is_multipath_enabled) ? path_x->unique_path_id : 0;
    picoquic_remote_cnxid_stash_t* cnxid_stash = picoquic_find_or_create_remote_cnxid_stash(cnx, cid_path_id, 0);

    if (cnxid_stash == NULL) {
        ret = PICOQUIC_ERROR_CNXID_NOT_AVAILABLE;
    }
    else if ((cnx->remote_parameters.migration_disabled != 0 &&
            path_x->first_tuple->p_remote_cnxid != NULL &&
            path_x->first_tuple->p_remote_cnxid->sequence >= cnxid_stash->retire_cnxid_before) ||
            cnx->local_parameters.migration_disabled != 0) {
            /* Do not switch cnx_id if migration is disabled */
            ret = PICOQUIC_ERROR_MIGRATION_DISABLED;
        }
    else {
        stashed = picoquic_obtain_stashed_cnxid(cnx, cid_path_id);

        if (stashed == NULL) {
            ret = PICOQUIC_ERROR_CNXID_NOT_AVAILABLE;
        }
        else if (path_x->first_tuple->p_remote_cnxid != NULL &&
            stashed->sequence == path_x->first_tuple->p_remote_cnxid->sequence) {
            /* If the available cnx_id is same as old one, we do nothing */
            ret = PICOQUIC_ERROR_CNXID_NOT_AVAILABLE;
        }
        else {
            picoquic_dereference_stashed_cnxid(cnx, path_x, 0);

            /* Install the new value */
            path_x->first_tuple->p_remote_cnxid = stashed;
            stashed->nb_path_references++;

            /* If default path, reset the secret pointer */
            if (path_x == cnx->path[0]) {
                ret = picoquic_register_net_secret(cnx);
            }
        }
    }

    return ret;
}

int picoquic_renew_connection_id(picoquic_cnx_t* cnx, int path_id)
{
    int ret;

    if (path_id >= cnx->nb_paths) {
        ret = -1;
    }
    else {
        ret = picoquic_renew_path_connection_id(cnx, cnx->path[path_id]);
    }

    return ret;
}



/* Management of local CID.
 * Local CID are created and registered on demand.
 */

picoquic_local_cnxid_list_t* picoquic_find_or_create_local_cnxid_list(picoquic_cnx_t* cnx, uint64_t unique_path_id, int do_create)
{
    picoquic_local_cnxid_list_t* local_cnxid_list = cnx->first_local_cnxid_list;
    picoquic_local_cnxid_list_t** p_previous = &cnx->first_local_cnxid_list;

    while (local_cnxid_list != NULL) {
        if (local_cnxid_list->unique_path_id == unique_path_id) {
            break;
        }
        p_previous = &local_cnxid_list->next_list;
        local_cnxid_list = local_cnxid_list->next_list;
    }

    if (local_cnxid_list == NULL && do_create) {
        local_cnxid_list = (picoquic_local_cnxid_list_t*)malloc(sizeof(picoquic_local_cnxid_list_t));
        if (local_cnxid_list != NULL) {
            memset(local_cnxid_list, 0, sizeof(picoquic_local_cnxid_list_t));
            local_cnxid_list->unique_path_id = unique_path_id;
            *p_previous = local_cnxid_list;
            cnx->nb_local_cnxid_lists++;
            if (unique_path_id >= cnx->next_path_id_in_lists) {
                cnx->next_path_id_in_lists = unique_path_id + 1;
            }
        }
    }

    return local_cnxid_list;
}

picoquic_local_cnxid_t* picoquic_create_local_cnxid(picoquic_cnx_t* cnx, 
    uint64_t unique_path_id, picoquic_connection_id_t* suggested_value, uint64_t current_time)
{
    picoquic_local_cnxid_list_t* local_cnxid_list = picoquic_find_or_create_local_cnxid_list(cnx, unique_path_id, 1);
    picoquic_local_cnxid_t* l_cid = NULL;
    int is_unique = 0;

    if (local_cnxid_list != NULL) {
        l_cid = (picoquic_local_cnxid_t*)malloc(sizeof(picoquic_local_cnxid_t));

        if (l_cid != NULL) {
            memset(l_cid, 0, sizeof(picoquic_local_cnxid_t));
            l_cid->create_time = current_time;

            if (cnx->quic->local_cnxid_length == 0) {
                is_unique = 1;
            }
            else {
                for (int i = 0; i < 32; i++) {
                    if (i == 0 && suggested_value != NULL) {
                        l_cid->cnx_id = *suggested_value;
                    }
                    else {
                        picoquic_create_local_cnx_id(cnx->quic, &l_cid->cnx_id, cnx->initial_cnxid);
                    }

                    if (picoquic_cnx_by_id(cnx->quic, l_cid->cnx_id, NULL) == NULL) {
                        is_unique = 1;
                        break;
                    }
                }
            }

            if (is_unique) {
                picoquic_local_cnxid_t* previous = NULL;
                picoquic_local_cnxid_t* next = local_cnxid_list->local_cnxid_first;

                while (next != NULL) {
                    previous = next;
                    next = next->next;
                }

                if (previous == NULL) {
                    local_cnxid_list->local_cnxid_first = l_cid;
                }
                else {
                    previous->next = l_cid;
                }

                l_cid->sequence = local_cnxid_list->local_cnxid_sequence_next++;
                l_cid->path_id = unique_path_id;
                local_cnxid_list->nb_local_cnxid++;

                if (cnx->quic->local_cnxid_length > 0) {
                    picoquic_register_cnx_id(cnx->quic, cnx, l_cid);
                }
                if (l_cid->sequence == 0) {
                    local_cnxid_list->local_cnxid_oldest_created = current_time;
                    if (local_cnxid_list->unique_path_id > cnx->max_path_id_in_cnxid_lists) {
                        cnx->max_path_id_in_cnxid_lists = local_cnxid_list->unique_path_id;
                        /* A new path ID is usable locally, which may allow the next path */
                        picoquic_test_and_signal_new_path_allowed(cnx);
                    }
                }
            }
            else {
                free(l_cid);
                l_cid = NULL;
            }
        }
    }

    return l_cid;
}

/* Set the references to the local CID to NULL in the path tuples */
static void picoquic_clear_local_cnxid_references(picoquic_cnx_t* cnx, picoquic_local_cnxid_t* l_cid)
{
    /* Find the path referenced by the cnxid */
    int path_index = picoquic_find_path_by_unique_id(cnx, l_cid->path_id);

    if (path_index >= 0) {
        picoquic_tuple_t* tuple = cnx->path[path_index]->first_tuple;
        while (tuple != NULL) {
            if (tuple->p_local_cnxid == l_cid) {
                tuple->p_local_cnxid = NULL;
            }
            tuple = tuple->next_tuple;
        }
    }
}

void picoquic_delete_local_cnxid_listed(picoquic_cnx_t* cnx,
    picoquic_local_cnxid_list_t* local_cnxid_list, picoquic_local_cnxid_t* l_cid)
{
    picoquic_local_cnxid_t* previous = NULL;

    picoquic_clear_local_cnxid_references(cnx, l_cid);
    /* A registered key must leave the table before its owner is freed. */
    if (l_cid->registered_cnx != NULL) {
        picohash_item* item = &l_cid->hash_item;
        picohash_delete_item(cnx->quic->table_cnx_by_id, item, 0);
        l_cid->registered_cnx = NULL;
    }

    if (local_cnxid_list != NULL) {
        picoquic_local_cnxid_t* next = local_cnxid_list->local_cnxid_first;

        /* Remove from list */
        while (next != NULL) {
            if (next == l_cid) {
                if (previous == NULL) {
                    local_cnxid_list->local_cnxid_first = next->next;
                }
                else {
                    previous->next = next->next;
                }
                if (l_cid->is_retired) {
                    local_cnxid_list->nb_local_cnxid_retired--;
                }
                else {
                    local_cnxid_list->nb_local_cnxid--;
                }
                break;
            }
            else {
                previous = next;
                next = next->next;
            }
        }

        /* Update the expired count if necessary */
        if (!l_cid->is_retired && l_cid->sequence < local_cnxid_list->local_cnxid_retire_before &&
            local_cnxid_list->nb_local_cnxid_expired > 0) {
            local_cnxid_list->nb_local_cnxid_expired--;
        }
    }

    /* Delete and done */
    free(l_cid);
}

void picoquic_delete_local_cnxid(picoquic_cnx_t* cnx,  picoquic_local_cnxid_t* l_cid)
{
    picoquic_local_cnxid_list_t* local_cnxid_list = picoquic_find_or_create_local_cnxid_list(cnx, l_cid->path_id, 0);

    picoquic_delete_local_cnxid_listed(cnx, local_cnxid_list, l_cid);
}

void picoquic_delete_local_cnxid_list(picoquic_cnx_t* cnx, picoquic_local_cnxid_list_t* local_cnxid_list)
{
    while (local_cnxid_list->local_cnxid_first != NULL) {
        picoquic_delete_local_cnxid_listed(cnx, local_cnxid_list, local_cnxid_list->local_cnxid_first);
    }

    if (local_cnxid_list == cnx->first_local_cnxid_list) {
        cnx->first_local_cnxid_list = local_cnxid_list->next_list;
    }
    else {
        picoquic_local_cnxid_list_t* previous = cnx->first_local_cnxid_list;

        while (previous != NULL) {
            if (previous->next_list == local_cnxid_list) {
                previous->next_list = local_cnxid_list->next_list;
            }
            previous = previous->next_list;
        }
    }

    free(local_cnxid_list);
    cnx->nb_local_cnxid_lists--;
}

void picoquic_delete_local_cnxid_lists(picoquic_cnx_t* cnx)
{
    while (cnx->first_local_cnxid_list != NULL) {
        picoquic_delete_local_cnxid_list(cnx, cnx->first_local_cnxid_list);
    }
}

/* Keep a CID retired by the peer registered for 3 retransmit timers, so late packets do not trigger stateless resets. */
void picoquic_retire_local_cnxid(picoquic_cnx_t* cnx, uint64_t unique_path_id, uint64_t sequence, uint64_t current_time)
{
    picoquic_local_cnxid_list_t* local_cnxid_list = picoquic_find_or_create_local_cnxid_list(cnx, unique_path_id, 0);

    if (local_cnxid_list != NULL) {
        picoquic_local_cnxid_t* local_cnxid = local_cnxid_list->local_cnxid_first;

        while (local_cnxid != NULL) {
            if (local_cnxid->sequence == sequence && !local_cnxid->is_retired) {
                break;
            }
            else {
                local_cnxid = local_cnxid->next;
            }
        }

        if (local_cnxid != NULL) {
            uint64_t max_retransmit_timer = 0;

            for (int i = 0; i < cnx->nb_paths; i++) {
                if (cnx->path[i]->retransmit_timer > max_retransmit_timer) {
                    max_retransmit_timer = cnx->path[i]->retransmit_timer;
                }
            }
            /* A retired CID is only kept to accept late packets: tuples stop referencing it at once. */
            picoquic_clear_local_cnxid_references(cnx, local_cnxid);
            if (local_cnxid->sequence < local_cnxid_list->local_cnxid_retire_before &&
                local_cnxid_list->nb_local_cnxid_expired > 0) {
                local_cnxid_list->nb_local_cnxid_expired--;
            }
            local_cnxid->is_retired = 1;
            local_cnxid->retired_until = current_time + 3 * max_retransmit_timer;
            local_cnxid_list->nb_local_cnxid--;
            local_cnxid_list->nb_local_cnxid_retired++;
            if (local_cnxid->retired_until < cnx->retired_local_cnxid_check_time) {
                cnx->retired_local_cnxid_check_time = local_cnxid->retired_until;
            }
        }
    }
}

/* Delete the retired local CID whose grace period expired. */
void picoquic_delete_retired_local_cnxid(picoquic_cnx_t* cnx, uint64_t current_time, uint64_t* next_wake_time)
{
    if (current_time >= cnx->retired_local_cnxid_check_time) {
        picoquic_local_cnxid_list_t* local_cnxid_list = cnx->first_local_cnxid_list;

        cnx->retired_local_cnxid_check_time = UINT64_MAX;
        while (local_cnxid_list != NULL) {
            picoquic_local_cnxid_t* l_cid = local_cnxid_list->local_cnxid_first;

            while (l_cid != NULL) {
                picoquic_local_cnxid_t* next = l_cid->next;
                if (l_cid->is_retired) {
                    if (current_time >= l_cid->retired_until) {
                        picoquic_delete_local_cnxid_listed(cnx, local_cnxid_list, l_cid);
                    }
                    else if (l_cid->retired_until < cnx->retired_local_cnxid_check_time) {
                        cnx->retired_local_cnxid_check_time = l_cid->retired_until;
                    }
                }
                l_cid = next;
            }
            local_cnxid_list = local_cnxid_list->next_list;
        }
    }
    if (cnx->retired_local_cnxid_check_time < *next_wake_time) {
        *next_wake_time = cnx->retired_local_cnxid_check_time;
        SET_LAST_WAKE(cnx->quic, PICOQUIC_QUICCTX);
    }
}

void picoquic_check_local_cnxid_ttl(picoquic_cnx_t* cnx, picoquic_local_cnxid_list_t* local_cnxid_list, uint64_t current_time, uint64_t * next_wake_time)
{
    if (current_time - local_cnxid_list->local_cnxid_oldest_created >= cnx->quic->local_cnxid_ttl) {
        picoquic_local_cnxid_t* l_cid = local_cnxid_list->local_cnxid_first;
        local_cnxid_list->local_cnxid_oldest_created = current_time;

        local_cnxid_list->nb_local_cnxid_expired = 0;
        while (l_cid != NULL) {
            if (l_cid->is_retired) {
                /* Retired CID are counted separately, and deleted by picoquic_delete_retired_local_cnxid */
            }
            else if ((current_time - l_cid->create_time) >= cnx->quic->local_cnxid_ttl) {
                local_cnxid_list->nb_local_cnxid_expired++;
                if (l_cid->sequence >= local_cnxid_list->local_cnxid_retire_before) {
                    local_cnxid_list->local_cnxid_retire_before = l_cid->sequence + 1;
                }
            }
            else if (l_cid->create_time < local_cnxid_list->local_cnxid_oldest_created) {
                local_cnxid_list->local_cnxid_oldest_created = l_cid->create_time;
            }
            l_cid = l_cid->next;
        }

        *next_wake_time = current_time;
        SET_LAST_WAKE(cnx->quic, PICOQUIC_QUICCTX);
    } else {
        if (*next_wake_time - local_cnxid_list->local_cnxid_oldest_created > cnx->quic->local_cnxid_ttl) {
            *next_wake_time = local_cnxid_list->local_cnxid_oldest_created + cnx->quic->local_cnxid_ttl;
            SET_LAST_WAKE(cnx->quic, PICOQUIC_QUICCTX);
        }
    }
}

picoquic_local_cnxid_t* picoquic_find_local_cnxid(picoquic_cnx_t* cnx, uint64_t unique_path_id, picoquic_connection_id_t* cnxid)
{
    picoquic_local_cnxid_t* local_cnxid = NULL;
    picoquic_local_cnxid_list_t* local_cnxid_list = picoquic_find_or_create_local_cnxid_list(cnx, unique_path_id, 0);
    
    if (local_cnxid_list != NULL && (local_cnxid = local_cnxid_list->local_cnxid_first) != NULL) {
        while (local_cnxid != NULL) {
            /* CID retired by the peer are never used again */
            if (!local_cnxid->is_retired && picoquic_compare_connection_id(&local_cnxid->cnx_id, cnxid) == 0) {
                break;
            }
            else {
                local_cnxid = local_cnxid->next;
            }
        }
    }
    
    return local_cnxid;
}

/* Connection management
 */

picoquic_cnx_t* picoquic_create_cnx_internal(picoquic_quic_t* quic,
    picoquic_connection_id_t initial_cnx_id, picoquic_connection_id_t remote_cnx_id, 
    const struct sockaddr* addr_to, uint64_t start_time, uint32_t preferred_version,
    char const* sni, char const* alpn, char client_mode,
    void * initial_aead_dec, void* initial_pn_dec)
{
    picoquic_cnx_t* cnx = (picoquic_cnx_t*)malloc(sizeof(picoquic_cnx_t));

    if (cnx != NULL) {
        int ret;
        picoquic_local_cnxid_t* cnxid0;

        memset(cnx, 0, sizeof(picoquic_cnx_t));
        /* Placeholder until the default callback is set, in case creation fails before that */
        cnx->callback_fn = null_callback_function;
        cnx->start_time = start_time;
        cnx->phase_delay = INT64_MAX;
        cnx->retired_local_cnxid_check_time = UINT64_MAX;
        cnx->client_mode = client_mode;
        if (client_mode) {
            if (picoquic_is_connection_id_null(&initial_cnx_id)) {
                picoquic_create_random_cnx_id(quic, &initial_cnx_id, 8);
            }
        }
        cnx->initial_cnxid = initial_cnx_id;
        cnx->quic = quic;
        cnx->pmtud_policy = quic->default_pmtud_policy;
        /* Create the connection ID number 0 */
        cnxid0 = picoquic_create_local_cnxid(cnx, 0, NULL, start_time);

        /* Initialize path updates and quality updates before creating the first path */
        cnx->are_path_callbacks_enabled = quic->are_path_callbacks_enabled;
        cnx->rtt_update_delta = quic->rtt_update_delta;
        cnx->pacing_rate_update_delta = quic->pacing_rate_update_delta;

        /* Initialize the stream data repeat queue */
        picoquic_queue_data_repeat_init(cnx);

        /* Initialize the connection ID stash */
        ret = picoquic_create_path(cnx, start_time, NULL, addr_to, 0, 0);
        if (ret == 0) {
            /* Should return 0, since this is the first path */
            ret = picoquic_init_cnxid_stash(cnx);
        }

        if (ret != 0 || cnxid0 == NULL) {
            picoquic_delete_cnx(cnx);
            /* free(cnx); */
            cnx = NULL;
        } else {
            cnx->next_wake_time = start_time;
            SET_LAST_WAKE(quic, PICOQUIC_QUICCTX);
            picoquic_insert_cnx_in_list(quic, cnx);
            picoquic_insert_cnx_by_wake_time(quic, cnx);
            /* Do not require verification for default path */
            cnx->path[0]->first_tuple->p_local_cnxid = cnxid0;
            cnx->path[0]->first_tuple->challenge_verified = 1;
            cnx->path[0]->first_tuple->is_address_validated = 1;

            cnx->datagram_priority = cnx->quic->default_datagram_priority;
            cnx->high_priority_stream_id = UINT64_MAX;
            for (int i = 0; i < 4; i++) {
                cnx->next_stream_id[i] = i;
            }
            picoquic_register_path(cnx, cnx->path[0]);
        }
    }

    if (cnx != NULL) {
        memcpy(&cnx->local_parameters, &quic->default_tp, sizeof(picoquic_tp_t));
        /* If the default parameters include preferred address, document it */
        if (cnx->local_parameters.preferred_address.is_defined) {
            /* Create an additional CID -- always for path 0, even if multipath */
            picoquic_local_cnxid_t* cnxid1 = picoquic_create_local_cnxid(cnx, 0, NULL, start_time);
            if (cnxid1 != NULL){
                /* copy the connection ID into the local parameter */
                cnx->local_parameters.preferred_address.connection_id = cnxid1->cnx_id;
                /* Create the reset secret */
                (void)picoquic_create_cnxid_reset_secret(cnx->quic, &cnxid1->cnx_id,
                    cnx->local_parameters.preferred_address.statelessResetToken);
            }
        }

        /* Apply the defined MTU MAX if specified and not set in defaults. */
        if (cnx->local_parameters.max_packet_size == 0 && cnx->quic->mtu_max > 0)
        {
            cnx->local_parameters.max_packet_size = cnx->quic->mtu_max -
                PICOQUIC_MTU_OVERHEAD(addr_to);
        }

        /* If local connection ID size is null, don't allow migration */
        if (!cnx->client_mode && quic->local_cnxid_length == 0) {
            cnx->local_parameters.migration_disabled = 1;
        }

        /* Initialize BDP transport parameter */
        if (quic->default_send_receive_bdp_frame) {
           /* Accept and send BDP extension frame */
            cnx->local_parameters.enable_bdp_frame = 1;
        }
 
        /* Initialize local flow control variables to advertised values */
        cnx->maxdata_local = ((uint64_t)cnx->local_parameters.initial_max_data);
        cnx->max_data_gap = cnx->maxdata_local;
        cnx->max_streams_bidir_local = 
            cnx->local_parameters.initial_max_streams_bidi;
        cnx->max_streams_bidir_local_computed = 0;
        cnx->max_streams_unidir_local =
            cnx->local_parameters.initial_max_streams_uni;
        cnx->max_streams_unidir_local_computed = 0;
       
        /* Initialize padding policy to default for context */
        cnx->padding_multiple = quic->padding_multiple_default;
        cnx->padding_minsize = quic->padding_minsize_default;

        /* Initialize spin policy, ensure that at least 1/8th of connections do not spin */
        cnx->spin_policy = quic->default_spin_policy;
        if (cnx->spin_policy == picoquic_spinbit_basic) {
            uint8_t rand256 = (uint8_t)picoquic_public_random_64();
            if (rand256 < PICOQUIC_SPIN_RESERVE_MOD_256) {
                cnx->spin_policy = picoquic_spinbit_null;
            }
        }
        else if (cnx->spin_policy == picoquic_spinbit_on) {
            /* Option used in test to avoid randomizing spin bit on/off */
            cnx->spin_policy = picoquic_spinbit_basic;
        }

        if (sni != NULL) {
            cnx->sni = picoquic_string_duplicate(sni);
        }

        if (alpn != NULL) {
            cnx->alpn = picoquic_string_duplicate(alpn);
        }

        cnx->callback_fn = quic->default_callback_fn;
        cnx->callback_ctx = quic->default_callback_ctx;
        cnx->congestion_alg = quic->default_congestion_alg;
        cnx->is_preemptive_repeat_enabled = quic->is_preemptive_repeat_enabled;

        /* Initialize key rotation interval to default value */
        cnx->crypto_epoch_length_max = quic->crypto_epoch_length_max;

        for (int epoch = 0; epoch < PICOQUIC_NUMBER_OF_EPOCHS; epoch++) {
            cnx->tls_stream[epoch].send_queue = NULL;
        }

        /* Perform different initializations for clients and servers */
        if (cnx->client_mode) {
            if (preferred_version == 0) {
                cnx->proposed_version = picoquic_supported_versions[0].version;
                cnx->version_index = 0;
            } else {
                cnx->version_index = picoquic_get_version_index(preferred_version);
                if (cnx->version_index < 0) {
                    cnx->version_index = PICOQUIC_INTEROP_VERSION_INDEX;
                    if ((preferred_version & 0x0A0A0A0A) == 0x0A0A0A0A) {
                        /* This is a hack, to allow greasing the cnx ID */
                        cnx->proposed_version = preferred_version;

                    } else {
                        cnx->proposed_version = picoquic_supported_versions[PICOQUIC_INTEROP_VERSION_INDEX].version;
                    }
                } else {
                    cnx->proposed_version = preferred_version;
                }
            }

            cnx->cnx_state = picoquic_state_client_init;
        } else {
            cnx->is_half_open = 1;
            cnx->quic->current_number_half_open += 1;
            if (cnx->quic->current_number_half_open > cnx->quic->max_half_open_before_retry) {
                cnx->quic->check_token = 1;
            }
            cnx->cnx_state = picoquic_state_server_init;
            cnx->initial_cnxid = initial_cnx_id;
            cnx->path[0]->first_tuple->p_remote_cnxid->cnx_id = remote_cnx_id;

            cnx->version_index = picoquic_get_version_index(preferred_version);
            if (cnx->version_index < 0) {
                /* TODO: this is an internal error condition, should not happen */
                cnx->version_index = 0;
                cnx->proposed_version = picoquic_supported_versions[0].version;
            } else {
                cnx->proposed_version = preferred_version;
            }
        }

        for (picoquic_packet_context_enum pc = 0;
            pc < picoquic_nb_packet_context; pc++) {
            picoquic_init_ack_ctx(cnx, &cnx->ack_ctx[pc]);
            picoquic_init_packet_ctx(cnx, &cnx->pkt_ctx[pc], pc);
        }
        /* Initialize the ACK behavior. By default, picoquic abides with the recommendation to send
         * ACK immediately if packets are received out of order (ack_ignore_order_remote = 0),
         * but this behavior creates too many ACKS on high speed links, so picoquic will request
         * the peer to not do that if the "delayed ACK" extension is available (ack_ignore_order_local = 1)
         */
        cnx->ack_ignore_order_local = 1;
        cnx->ack_ignore_order_remote = 0;

        cnx->latest_progress_time = start_time;
        cnx->latest_receive_time = start_time;

        for (int epoch = 0; epoch < PICOQUIC_NUMBER_OF_EPOCHS; epoch++) {
            cnx->tls_stream[epoch].stream_id = 0;
            cnx->tls_stream[epoch].consumed_offset = 0;
            cnx->tls_stream[epoch].fin_offset = 0;
            cnx->tls_stream[epoch].stream_node.left = NULL;
            cnx->tls_stream[epoch].stream_node.parent = NULL;
            cnx->tls_stream[epoch].stream_node.right = NULL;
            cnx->tls_stream[epoch].sent_offset = 0;
            cnx->tls_stream[epoch].local_error = 0;
            cnx->tls_stream[epoch].remote_error = 0;
            cnx->tls_stream[epoch].maxdata_local = UINT64_MAX;
            cnx->tls_stream[epoch].maxdata_remote = UINT64_MAX;

            picoquic_init_tls_tree(cnx, epoch);
            picoquic_sack_list_init(&cnx->tls_stream[epoch].sack_list, picoquic_sack_list_stream_bytes);
            /* No need to reset the state flags, as they are not used for the crypto stream */
        }
        
        cnx->ack_frequency_sequence_local = UINT64_MAX;
        cnx->ack_gap_local = 2;
        cnx->ack_frequency_delay_local = PICOQUIC_ACK_DELAY_MAX_DEFAULT;
        cnx->ack_frequency_delay_max = 0;
        cnx->ack_frequency_sequence_remote = UINT64_MAX;
        cnx->ack_gap_remote = 2;
        cnx->ack_delay_remote = PICOQUIC_ACK_DELAY_MIN;
        cnx->max_ack_delay_remote = cnx->ack_delay_remote;
        cnx->max_ack_gap_remote = cnx->ack_gap_remote;
        cnx->max_ack_delay_local = cnx->ack_frequency_delay_local;
        cnx->max_ack_gap_local = cnx->ack_gap_local;
        cnx->min_ack_delay_remote = cnx->ack_delay_remote;
        cnx->min_ack_delay_local = cnx->ack_frequency_delay_local;


        picoquic_init_stream_tree(cnx);

        cnx->congestion_alg = cnx->quic->default_congestion_alg;
        cnx->congestion_alg_option_string = cnx->quic->default_congestion_alg_option_string;
        if (cnx->congestion_alg != NULL) {
            cnx->congestion_alg->alg_init(cnx->path[0], cnx->congestion_alg_option_string, start_time);
        }
    }

    /* Only initialize TLS after all parameters have been set */
    if (cnx != NULL && picoquic_tlscontext_create(quic, cnx) != 0) {
        /* Cannot just do partial creation! */
        picoquic_delete_cnx(cnx);
        cnx = NULL;
    }

    if (cnx != NULL) {
        if (initial_aead_dec != NULL && initial_pn_dec != NULL) {
            cnx->crypto_context[picoquic_epoch_initial].aead_decrypt = initial_aead_dec;
            cnx->crypto_context[picoquic_epoch_initial].pn_dec = initial_pn_dec;
            if (picoquic_get_initial_aead_context(cnx->version_index, &cnx->initial_cnxid,
                cnx->client_mode, 1 /* encoding mode */,
                &cnx->crypto_context[picoquic_epoch_initial].aead_encrypt,
                &cnx->crypto_context[picoquic_epoch_initial].pn_enc) != 0) {
                /* Cannot initialize aead encrypt for initial packets */
                /* Make sure that we do not delete the already allocated
                * initial_aead_dec and initial_pn_dec when clearing the
                * connection, so as not to mess the application management
                * of memory.
                 */
                cnx->crypto_context[picoquic_epoch_initial].aead_decrypt = NULL;
                cnx->crypto_context[picoquic_epoch_initial].pn_dec = NULL;
                picoquic_delete_cnx(cnx);
                cnx = NULL;
            }
        }
        else if (picoquic_setup_initial_traffic_keys(cnx)) {
            /* Cannot initialize aead for initial packets */
            picoquic_delete_cnx(cnx);
            cnx = NULL;
        }
    }

    if (cnx != NULL && !client_mode && quic->local_cnxid_length > 0) {
        if (picoquic_register_net_icid(cnx) != 0) {
            DBG_PRINTF("%s", "Could not register the ICID in table.\n"); 
            if (initial_aead_dec != NULL && initial_pn_dec != NULL) {
                /* Make sure that we do not delete the already allocated
                * initial_aead_dec and initial_pn_dec when clearing the
                * connection, so as not to mess the application management
                * of memory.
                 */
                cnx->crypto_context[picoquic_epoch_initial].aead_decrypt = NULL;
                cnx->crypto_context[picoquic_epoch_initial].pn_dec = NULL;
            }
            picoquic_delete_cnx(cnx);
            cnx = NULL;
        }
    }

    if (cnx != NULL && quic->use_unique_log_names) {
        picoquic_crypto_random(quic, &cnx->log_unique, sizeof(cnx->log_unique));
    }

    if (cnx != NULL && !cnx->client_mode) {
        picoquic_log_new_connection(cnx);
    }

    return cnx;
}

picoquic_cnx_t* picoquic_create_cnx(picoquic_quic_t* quic,
    picoquic_connection_id_t initial_cnx_id, picoquic_connection_id_t remote_cnx_id,
    const struct sockaddr* addr_to, uint64_t start_time, uint32_t preferred_version,
    char const* sni, char const* alpn, char client_mode)
{
    PICOQUIC_THREAD_CHECK(quic);
    return picoquic_create_cnx_internal(quic, initial_cnx_id, remote_cnx_id, addr_to, start_time, preferred_version,
        sni, alpn, client_mode, NULL, NULL);
}

picoquic_cnx_t* picoquic_create_client_cnx(picoquic_quic_t* quic,
    struct sockaddr* addr, uint64_t start_time, uint32_t preferred_version,
    char const* sni, char const* alpn, picoquic_stream_data_cb_fn callback_fn, void* callback_ctx)
{
    picoquic_cnx_t* cnx = picoquic_create_cnx(quic, picoquic_null_connection_id, picoquic_null_connection_id, addr, start_time, preferred_version, sni, alpn, 1);

    if (cnx != NULL) {
        int ret;

        if (callback_fn != NULL) {
            cnx->callback_fn = callback_fn;
            cnx->callback_ctx = callback_ctx;
        }
        else {
            cnx->callback_fn = quic->default_callback_fn;
            cnx->callback_ctx = quic->default_callback_ctx;
        }
        ret = picoquic_start_client_cnx(cnx);
        if (ret != 0) {
            /* Cannot just do partial initialization! */
            picoquic_delete_cnx(cnx);
            cnx = NULL;
        }
    }

    return cnx;
}

int picoquic_start_client_cnx(picoquic_cnx_t * cnx)
{
    int ret = 0;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    if (cnx->cnx_state != picoquic_state_client_init ||
        cnx->tls_stream[0].sent_offset > 0 ||
        cnx->tls_stream[0].send_queue != NULL) {
        DBG_PRINTF("%s", "picoquic_start_client_cnx called twice.");
        return -1;
    }

    if (!cnx->quic->is_cert_store_not_empty) {
        if (cnx->quic->is_cert_verification_strict) {
            picoquic_log_app_message(cnx, "No root crt list specified, and strict verification was requested -- refusing connection.\n");
            return -1;
        }
        else if (cnx->quic->is_cert_root_file_failed) {
            picoquic_log_app_message(cnx, "Root crt file could not be loaded -- refusing connection.\n");
            return -1;
        }
        else {
            /* The open SSL certifier always fails if no certificate is stored, so we just use a NULL verifier */
            picoquic_log_app_message(cnx, "No root crt list specified -- certificate will not be verified.\n");
            picoquic_set_null_verifier(cnx->quic);
        }
    }

    picoquic_log_new_connection(cnx);
        
    ret = picoquic_initialize_tls_stream(cnx, picoquic_get_quic_time(cnx->quic));
    /* A remote session ticket may have been loaded as part of initializing TLS,
     * and remote parameters may have been initialized to the initial value
     * of the previous session. Apply these new parameters. */
    cnx->maxdata_remote = cnx->remote_parameters.initial_max_data;
    cnx->max_streams_bidir_remote =
        cnx->remote_parameters.initial_max_streams_bidi;
    cnx->max_streams_unidir_remote = 
        cnx->remote_parameters.initial_max_streams_uni;
    cnx->max_stream_data_remote = cnx->remote_parameters.initial_max_data;
    cnx->max_stream_data_local = cnx->local_parameters.initial_max_stream_data_bidi_local;

    picoquic_reinsert_by_wake_time(cnx->quic, cnx, picoquic_get_quic_time(cnx->quic));

    return ret;
}

void picoquic_set_transport_parameters(picoquic_cnx_t * cnx, picoquic_tp_t const * tp)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    cnx->local_parameters = *tp;

    if (cnx->quic->mtu_max > 0 && cnx->local_parameters.max_packet_size == 0)
    {
        cnx->local_parameters.max_packet_size = cnx->quic->mtu_max - 
            PICOQUIC_MTU_OVERHEAD((struct sockaddr*)&(cnx->path[0])->first_tuple->peer_addr);
    }

    /* Initialize local flow control variables to advertised values */

    cnx->maxdata_local = ((uint64_t)cnx->local_parameters.initial_max_data);
    cnx->max_data_gap = cnx->maxdata_local;
    cnx->max_data_gap_min = 0;
    cnx->max_streams_bidir_local = 
        cnx->local_parameters.initial_max_streams_bidi;
    cnx->max_streams_unidir_local =
        cnx->local_parameters.initial_max_streams_uni;
}

picoquic_tp_t const* picoquic_get_transport_parameters(picoquic_cnx_t* cnx, int get_local)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return(get_local) ? &cnx->local_parameters : &cnx->remote_parameters;
}

void picoquic_get_peer_addr(picoquic_cnx_t* cnx, struct sockaddr** addr)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    *addr = (struct sockaddr*)&cnx->path[0]->first_tuple->peer_addr;
}

void picoquic_get_local_addr(picoquic_cnx_t* cnx, struct sockaddr** addr)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    *addr = (struct sockaddr*)&cnx->path[0]->first_tuple->local_addr;
}

unsigned long picoquic_get_local_if_index(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return cnx->path[0]->first_tuple->if_index;
}

picoquic_connection_id_t picoquic_get_local_cnxid(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    /* The local CID is NULL after the peer retires it, until a packet arrives on a live CID */
    return (cnx->path[0]->first_tuple->p_local_cnxid == NULL) ? picoquic_null_connection_id :
        cnx->path[0]->first_tuple->p_local_cnxid->cnx_id;
}

picoquic_connection_id_t picoquic_get_remote_cnxid(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return cnx->path[0]->first_tuple->p_remote_cnxid->cnx_id;
}

picoquic_connection_id_t picoquic_get_initial_cnxid(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return cnx->initial_cnxid;
}

picoquic_connection_id_t picoquic_get_client_cnxid(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return (cnx->client_mode)? picoquic_get_local_cnxid(cnx) : cnx->path[0]->first_tuple->p_remote_cnxid->cnx_id;
}

picoquic_connection_id_t picoquic_get_server_cnxid(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return (cnx->client_mode) ? cnx->path[0]->first_tuple->p_remote_cnxid->cnx_id : picoquic_get_local_cnxid(cnx);
}

picoquic_connection_id_t picoquic_get_logging_cnxid(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return cnx->initial_cnxid;
}

uint64_t picoquic_get_cnx_start_time(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return cnx->start_time;
}

picoquic_state_enum picoquic_get_cnx_state(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return cnx->cnx_state;
}

picoquic_cnx_t * picoquic_get_cnx_in_progress(picoquic_quic_t* quic)
{
    PICOQUIC_THREAD_CHECK(quic);
    return quic->cnx_in_progress;
}

int picoquic_is_0rtt_available(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return (cnx->crypto_context[picoquic_epoch_0rtt].aead_encrypt == NULL) ? 0 : 1;
}

void picoquic_cnx_set_padding_policy(picoquic_cnx_t * cnx, uint32_t padding_multiple, uint32_t padding_minsize)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    cnx->padding_multiple = padding_multiple;
    cnx->padding_minsize = padding_minsize;
}

void picoquic_cnx_get_padding_policy(picoquic_cnx_t * cnx, uint32_t * padding_multiple, uint32_t * padding_minsize)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    *padding_multiple = cnx->padding_multiple;
    *padding_minsize = cnx->padding_minsize;
}

void picoquic_cnx_set_spinbit_policy(picoquic_cnx_t * cnx, picoquic_spinbit_version_enum spinbit_policy)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    cnx->spin_policy = spinbit_policy;
}

void picoquic_seed_bandwidth(picoquic_cnx_t* cnx, uint64_t rtt_min, uint64_t cwin, 
    const uint8_t * ip_addr, uint8_t ip_addr_length)
{
    cnx->seed_rtt_min = rtt_min;
    cnx->seed_cwin = cwin;
    if (ip_addr_length > PICOQUIC_STORED_IP_MAX) {
        ip_addr_length = PICOQUIC_STORED_IP_MAX;
    }
    memcpy(cnx->seed_ip_addr, ip_addr, ip_addr_length);
    cnx->seed_ip_addr_length = ip_addr_length;
}

void picoquic_set_default_pmtud_policy(picoquic_quic_t* quic, picoquic_pmtud_policy_enum pmtud_policy)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->default_pmtud_policy = pmtud_policy;
}

void picoquic_cnx_set_pmtud_policy(picoquic_cnx_t* cnx, picoquic_pmtud_policy_enum pmtud_policy)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    cnx->pmtud_policy = pmtud_policy;
}

void picoquic_cnx_set_pmtud_required(picoquic_cnx_t* cnx, int is_pmtud_required)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    cnx->pmtud_policy = (is_pmtud_required) ? picoquic_pmtud_required : picoquic_pmtud_basic;
}

/*
 * Provide clock time
 */
uint64_t picoquic_current_time(void)
{
    uint64_t now;
#ifdef _WINDOWS
    FILETIME ft;
    /*
    * The GetSystemTimeAsFileTime API returns  the number
    * of 100-nanosecond intervals since January 1, 1601 (UTC),
    * in FILETIME format.
    */
    GetSystemTimePreciseAsFileTime(&ft);

    /*
    * Convert to plain 64 bit format, without making
    * assumptions about the FILETIME structure alignment.
    */
    now = ft.dwHighDateTime;
    now <<= 32;
    now |= ft.dwLowDateTime;
    /*
    * Convert units from 100ns to 1us
    */
    now /= 10;
    /*
    * Account for microseconds elapsed between 1601 and 1970.
    */
    now -= 11644473600000000ULL;
#elif defined(CLOCK_MONOTONIC)
    /*
    * Use CLOCK_MONOTONIC if exists (more accurate)
    */
    struct timespec currentTime;
    (void)clock_gettime(CLOCK_MONOTONIC, &currentTime);
    now = (currentTime.tv_sec * 1000000ull) + currentTime.tv_nsec / 1000ull;
#else
    struct timeval tv;
    (void)gettimeofday(&tv, NULL);
    now = (tv.tv_sec * 1000000ull) + tv.tv_usec;
#endif
    return now;
}

/*
* Get the same time simulation as used for TLS
*/

uint64_t picoquic_get_quic_time(picoquic_quic_t* quic)
{
    uint64_t now;
    PICOQUIC_THREAD_CHECK(quic);
    if (quic->p_simulated_time == NULL) {
        now = picoquic_current_time();
    }
    else {
        now = *quic->p_simulated_time;
    }

    return now;
}

void picoquic_set_fuzz(picoquic_quic_t * quic, picoquic_fuzz_fn fuzz_fn, void * fuzz_ctx)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->fuzz_fn = fuzz_fn;
    quic->fuzz_ctx = fuzz_ctx;
}

void picoquic_set_log_level(picoquic_quic_t* quic, int log_level)
{
    PICOQUIC_THREAD_CHECK(quic);
    /* Only two level for now: log first 100 packets, or log everything. */
    quic->use_long_log = (log_level > 0) ? 1 : 0;
}

void picoquic_use_unique_log_names(picoquic_quic_t* quic, int use_unique_log_names)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->use_unique_log_names = use_unique_log_names;
}

#ifndef PICOQUIC_WITHOUT_SSLKEYLOG
void picoquic_enable_sslkeylog(picoquic_quic_t* quic, int enable_sslkeylog)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->enable_sslkeylog = (enable_sslkeylog != 0);
}

int picoquic_is_sslkeylog_enabled(picoquic_quic_t* quic)
{
    PICOQUIC_THREAD_CHECK(quic);
    return quic->enable_sslkeylog;
}
#endif

void picoquic_set_random_initial(picoquic_quic_t* quic, int random_initial)
{
    PICOQUIC_THREAD_CHECK(quic);
    /* If set, triggers randomization of initial PN numbers. */
    quic->random_initial = (random_initial > 1) ? 2 : ((random_initial > 0) ? 1 : 0);
}

void picoquic_set_packet_train_mode(picoquic_quic_t* quic, int train_mode)
{
    PICOQUIC_THREAD_CHECK(quic);
    /* TODO: consider setting high water mark for pacing. */
    /* If set, wait until pacing bucket is full enough to allow further transmissions. */
    quic->packet_train_mode = (train_mode > 0) ? 1 : 0;
}

void picoquic_set_padding_policy(picoquic_quic_t* quic, uint32_t padding_min_size, uint32_t padding_multiple)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->padding_minsize_default = padding_min_size;
    quic->padding_multiple_default = padding_multiple;
}

int picoquic_set_default_connection_id_length(picoquic_quic_t* quic, uint8_t cid_length)
{
    int ret = 0;
    PICOQUIC_THREAD_CHECK(quic);

    if (cid_length != quic->local_cnxid_length) {
        if (cid_length > PICOQUIC_CONNECTION_ID_MAX_SIZE) {
            ret = PICOQUIC_ERROR_CNXID_CHECK;
        }
        else if (quic->cnx_list != NULL) {
            ret = PICOQUIC_ERROR_CANNOT_CHANGE_ACTIVE_CONTEXT;
        }
        else {
            quic->local_cnxid_length = cid_length;
        }
    }

    return ret;
}

void picoquic_set_default_connection_id_ttl(picoquic_quic_t* quic, uint64_t ttl_usec)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->local_cnxid_ttl = ttl_usec;
}

uint64_t picoquic_get_default_connection_id_ttl(picoquic_quic_t* quic)
{
    PICOQUIC_THREAD_CHECK(quic);
    return quic->local_cnxid_ttl;
}

void picoquic_set_mtu_max(picoquic_quic_t* quic, uint32_t mtu_max)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->mtu_max = mtu_max;
    quic->default_tp.max_packet_size = mtu_max;
}

void picoquic_set_alpn_select_fn(picoquic_quic_t* quic, picoquic_alpn_select_fn alpn_select_fn)
{
    PICOQUIC_THREAD_CHECK(quic);
    if (quic->default_alpn != NULL) {
        free((void *)quic->default_alpn);
        quic->default_alpn = NULL;
    }
    quic->alpn_select_fn = alpn_select_fn;
}

void picoquic_set_alpn_select_fn_v2(picoquic_quic_t* quic, picoquic_alpn_select_fn_v2 alpn_select_fn)
{
    PICOQUIC_THREAD_CHECK(quic);
    if (quic->default_alpn != NULL) {
        free((void *)quic->default_alpn);
        quic->default_alpn = NULL;
    }
    quic->alpn_select_fn_v2 = alpn_select_fn;
    if (alpn_select_fn != NULL) {
        quic->alpn_select_fn = NULL;
    }
}

void picoquic_set_default_callback(picoquic_quic_t* quic,
    picoquic_stream_data_cb_fn callback_fn, void* callback_ctx)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->default_callback_fn = (callback_fn == NULL)?null_callback_function:callback_fn;
    quic->default_callback_ctx = callback_ctx;
}

void picoquic_set_default_stateless_reset_min_interval(picoquic_quic_t* quic, uint64_t min_interval_usec)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->stateless_reset_next_time = picoquic_get_quic_time(quic);
    quic->stateless_reset_min_interval = min_interval_usec;
}

void picoquic_set_callback(picoquic_cnx_t* cnx,
    picoquic_stream_data_cb_fn callback_fn, void* callback_ctx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    cnx->callback_fn = (callback_fn == NULL) ? null_callback_function : callback_fn;
    cnx->callback_ctx = callback_ctx;
}

picoquic_stream_data_cb_fn picoquic_get_default_callback_function(picoquic_quic_t* quic)
{
    PICOQUIC_THREAD_CHECK(quic);
    return quic->default_callback_fn;
}

void * picoquic_get_default_callback_context(picoquic_quic_t* quic)
{
    PICOQUIC_THREAD_CHECK(quic);
    return quic->default_callback_ctx;
}

picoquic_stream_data_cb_fn picoquic_get_callback_function(picoquic_cnx_t * cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return cnx->callback_fn;
}

void * picoquic_get_callback_context(picoquic_cnx_t * cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return cnx->callback_ctx;
}

void picoquic_set_cnx_deleted_callback(picoquic_quic_t* quic, picoquic_cnx_deleted_fn cnx_deleted_fn, void* cnx_deleted_ctx)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->cnx_deleted_fn = cnx_deleted_fn;
    quic->cnx_deleted_ctx = cnx_deleted_ctx;
}

picoquic_misc_frame_header_t* picoquic_create_misc_frame(const uint8_t* bytes, size_t length, int is_pure_ack,
    picoquic_packet_context_enum pc)
{
    size_t l_alloc = sizeof(picoquic_misc_frame_header_t) + length;

    if (l_alloc < sizeof(picoquic_misc_frame_header_t)) {
        return NULL;
    }
    else {
        picoquic_misc_frame_header_t* head = (picoquic_misc_frame_header_t*)malloc(l_alloc);
        if (head != NULL) {
            memset(head, 0, sizeof(picoquic_misc_frame_header_t));
            head->length = length;
            head->is_pure_ack = is_pure_ack;
            head->pc = pc;
            memcpy(((uint8_t *)head) + sizeof(picoquic_misc_frame_header_t), bytes, length);
        }
        return head;
    }
}

int picoquic_queue_misc_or_dg_frame(picoquic_cnx_t * cnx, picoquic_misc_frame_header_t** first, 
    picoquic_misc_frame_header_t** last, const uint8_t* bytes, size_t length, int is_pure_ack,
    picoquic_packet_context_enum pc)
{
    int ret = 0;
    picoquic_misc_frame_header_t* misc_frame = picoquic_create_misc_frame(bytes, length, is_pure_ack, pc);

    if (misc_frame == NULL) {
        ret = PICOQUIC_ERROR_MEMORY;
    } else {
        if (*last == NULL) {
            *first = misc_frame;
            *last = misc_frame;
        }
        else {
            (*last)->next_misc_frame = misc_frame;
            misc_frame->previous_misc_frame = *last;
            *last = misc_frame;
        }
    }

    picoquic_reinsert_by_wake_time(cnx->quic, cnx, picoquic_get_quic_time(cnx->quic));

    return ret;
}

int picoquic_queue_misc_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, size_t length,
    int is_pure_ack, picoquic_packet_context_enum pc)
{
    return picoquic_queue_misc_or_dg_frame(cnx, &cnx->first_misc_frame, &cnx->last_misc_frame, bytes, length, is_pure_ack, pc);
}

void picoquic_purge_misc_frames_after_ready(picoquic_cnx_t* cnx)
{
    picoquic_misc_frame_header_t* misc_frame;
    PICOQUIC_THREAD_CHECK(cnx->quic);
        
    misc_frame = cnx->first_misc_frame;

    while (misc_frame != NULL) {
        picoquic_misc_frame_header_t* next_frame = misc_frame->next_misc_frame;

        if (misc_frame->pc != picoquic_packet_context_application) {
            picoquic_delete_misc_or_dg(&cnx->first_misc_frame, &cnx->last_misc_frame, misc_frame);
        }
        misc_frame = next_frame;
    }
}

void picoquic_delete_misc_or_dg(picoquic_misc_frame_header_t** first, picoquic_misc_frame_header_t** last, picoquic_misc_frame_header_t* frame)
{
    if (frame->next_misc_frame) {
        frame->next_misc_frame->previous_misc_frame = frame->previous_misc_frame;
    }
    else {
        *last = frame->previous_misc_frame;
    }

    if (frame->previous_misc_frame) {
        frame->previous_misc_frame->next_misc_frame = frame->next_misc_frame;
    }
    else {
        *first = frame->next_misc_frame;
    }

    free(frame);
}

void picoquic_clear_ack_ctx(picoquic_ack_context_t* ack_ctx)
{
    picoquic_sack_list_free(&ack_ctx->sack_list);

}


void picoquic_reset_ack_context(picoquic_ack_context_t* ack_ctx)
{
    picoquic_clear_ack_ctx(ack_ctx);

    picoquic_sack_list_init(&ack_ctx->sack_list, picoquic_sack_list_packet_numbers);

    ack_ctx->ecn_ect0_total_local = 0;
    ack_ctx->ecn_ect1_total_local = 0;
    ack_ctx->ecn_ce_total_local = 0;
}


void picoquic_reset_packet_context(picoquic_cnx_t* cnx,
    picoquic_packet_context_t * pkt_ctx)
{
    while (pkt_ctx->pending_last != NULL) {
        (void)picoquic_dequeue_retransmit_packet(cnx, pkt_ctx, pkt_ctx->pending_last, 1, 0);
    }
    
    while (pkt_ctx->retransmitted_newest != NULL) {
        picoquic_dequeue_retransmitted_packet(cnx, pkt_ctx, pkt_ctx->retransmitted_newest);
    }

    pkt_ctx->retransmitted_oldest = NULL;

    /* Reset the ECN data */
    pkt_ctx->ecn_ect0_last_reported = 0;
    pkt_ctx->ecn_ect1_last_reported = 0;
    pkt_ctx->ecn_ce_last_reported = 0;
}

/*
* Reset the connection after an incoming retry packet.
*
* Can only happen after sending the client init packet.
* Result of reset:
*
* - connection ID is not changed.
* - sequence number is not changed.
* - all queued 0-RTT retransmission will be considered lost (to do with 0-RTT)
* - Client Initial packet is considered lost, free. A new one will have to be formatted.
* - TLS stream is reset, all TLS data is freed.
* - TLS API is called again.
* - State changes.
*/

int picoquic_reset_cnx(picoquic_cnx_t* cnx, uint64_t current_time)
{
    int ret = 0;

    /* Delete the packets queued for retransmission */
    for (picoquic_packet_context_enum pc = 0;
        pc < picoquic_nb_packet_context; pc++) {
        /* Do not reset the application context, in order to keep the 0-RTT
         * packets, and to keep using the same sequence number space in
         * the new connection */
        if (pc != picoquic_packet_context_application) {
            /* TODO: special case for 0-RTT packets! */
            picoquic_reset_packet_context(cnx, &cnx->pkt_ctx[pc]);
            picoquic_reset_ack_context(&cnx->ack_ctx[pc]);
        }
    }

    /* Reset the crypto stream */
    for (int epoch = 0; epoch < PICOQUIC_NUMBER_OF_EPOCHS; epoch++) {
        picoquic_clear_stream(&cnx->tls_stream[epoch]);
        cnx->tls_stream[epoch].consumed_offset = 0;
        cnx->tls_stream[epoch].fin_offset = 0;
        cnx->tls_stream[epoch].sent_offset = 0;
        /* No need to reset the state flags, are they are not used for the crypto stream */
    }

    for (int k = 0; k < 4; k++) {
        picoquic_crypto_context_free(&cnx->crypto_context[k]);
    }

    picoquic_crypto_context_free(&cnx->crypto_context_new);

    ret = picoquic_setup_initial_traffic_keys(cnx);

    /* Reset the TLS context, Re-initialize the tls connection */
    if (cnx->tls_ctx != NULL) {
        picoquic_tlscontext_free(cnx->tls_ctx, cnx->client_mode);
        cnx->tls_ctx = NULL;
    }

    picoquic_log_new_connection(cnx);

    if (ret == 0) {
        ret = picoquic_tlscontext_create(cnx->quic, cnx);
    }
    if (ret == 0) {
        ret = picoquic_initialize_tls_stream(cnx, current_time);
    }

    return ret;
}

int picoquic_connection_error_ex(picoquic_cnx_t* cnx, uint64_t local_error, uint64_t frame_type, char const * local_reason)
{
    if (local_error > PICOQUIC_ERROR_CLASS) {
        local_error = PICOQUIC_TRANSPORT_INTERNAL_ERROR;
    }

    if (cnx->cnx_state == picoquic_state_ready || 
        cnx->cnx_state == picoquic_state_client_ready_start || cnx->cnx_state == picoquic_state_server_false_start) {
        cnx->local_error = local_error;
        cnx->local_error_reason = local_reason;
        cnx->cnx_state = picoquic_state_disconnecting;
    } else if (cnx->cnx_state < picoquic_state_server_false_start) {
        if (cnx->cnx_state != picoquic_state_handshake_failure &&
            cnx->cnx_state != picoquic_state_handshake_failure_resend) {
            cnx->local_error = local_error;
            cnx->local_error_reason = local_reason;
            cnx->cnx_state = picoquic_state_handshake_failure;
        }
    }

    cnx->offending_frame_type = frame_type;

    picoquic_log_app_message(cnx, "Protocol error 0x%x, frame %" PRIu64 ", reason: %s",
        local_error, frame_type, (local_reason==NULL)?"?":local_reason);
    DBG_PRINTF("Protocol error 0x%x, frame %" PRIu64 ", reason: %s",
        local_error, frame_type, (local_reason==NULL)?"?":local_reason);

    return PICOQUIC_ERROR_DETECTED;
}

int picoquic_connection_error(picoquic_cnx_t* cnx, uint64_t local_error, uint64_t frame_type)
{
    return picoquic_connection_error_ex(cnx, local_error, frame_type, NULL);
}

void picoquic_connection_disconnect(picoquic_cnx_t* cnx)
{
    if (cnx->cnx_state != picoquic_state_disconnected) {
        cnx->cnx_state = picoquic_state_disconnected;
        (void)(cnx->callback_fn)(cnx, 0, NULL, 0, picoquic_callback_close, cnx->callback_ctx, NULL);
    }
}

int picoquic_start_key_rotation(picoquic_cnx_t* cnx)
{
    int ret = 0;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    /* Verify that a packet of the previous rotation was acked. QMux connections have no QUIC keys to rotate. */
    if (cnx->is_qmux || cnx->cnx_state != picoquic_state_ready ||
        cnx->crypto_epoch_sequence >
        picoquic_sack_list_last(&cnx->ack_ctx[picoquic_packet_context_application].sack_list)) {
        ret = PICOQUIC_ERROR_KEY_ROTATION_NOT_READY;
    }
    else {
        ret = picoquic_compute_new_rotated_keys(cnx);
    }

    if (ret == 0) {
        picoquic_apply_rotated_keys(cnx, 1);
        picoquic_crypto_context_free(&cnx->crypto_context_old);
        cnx->crypto_epoch_sequence = cnx->pkt_ctx[picoquic_packet_context_application].send_sequence;
    }

    return ret;
}

void picoquic_delete_sooner_packets(picoquic_cnx_t* cnx)
{
    picoquic_stateless_packet_t* packet = cnx->first_sooner;

    while (packet != NULL) {
        picoquic_stateless_packet_t* next_packet = packet->next_packet;
        picoquic_delete_stateless_packet(packet);
        packet = next_packet;
    }
    cnx->first_sooner = NULL;
}

void picoquic_delete_cnx(picoquic_cnx_t* cnx)
{
    if (cnx != NULL) {
        PICOQUIC_THREAD_CHECK(cnx->quic);
        if (cnx->memlog_call_back != NULL) {
            cnx->memlog_call_back(cnx, NULL, cnx->memlog_ctx, 1, 0);
        }
        if (cnx->quic->perflog_fn != NULL) {
            (void)(cnx->quic->perflog_fn)(cnx->quic, cnx, 0);
        }

        picoquic_log_close_connection(cnx);

        if (cnx->is_half_open && cnx->quic->current_number_half_open > 0) {
            cnx->quic->current_number_half_open--;
            cnx->is_half_open = 0;
        }

        if (cnx->cnx_state < picoquic_state_disconnected) {
            /* Give the application a chance to clean up its state */
            picoquic_connection_disconnect(cnx);
        }

        if (cnx->quic->cnx_deleted_fn != NULL) {
            cnx->quic->cnx_deleted_fn(cnx, cnx->quic->cnx_deleted_ctx);
        }

        if (cnx->alpn != NULL) {
            free((void*)cnx->alpn);
            cnx->alpn = NULL;
        }

        if (cnx->sni != NULL) {
            free((void*)cnx->sni);
            cnx->sni = NULL;
        }

        if (cnx->remote_error_reason != NULL) {
            free((void*)cnx->remote_error_reason);
            cnx->remote_error_reason = NULL;
        }

        if (cnx->retry_token != NULL) {
            free(cnx->retry_token);
            cnx->retry_token = NULL;
        }

        if (cnx->qmux_incoming_buffer != NULL) {
            free(cnx->qmux_incoming_buffer);
            cnx->qmux_incoming_buffer = NULL;
            cnx->qmux_incoming_buffer_size = 0;
            cnx->qmux_incoming_buffer_length = 0;
        }

        picoquic_delete_sooner_packets(cnx);

        picoquic_remove_cnx_from_list(cnx);
        picoquic_remove_cnx_from_wake_list(cnx);

        for (int i = 0; i < PICOQUIC_NUMBER_OF_EPOCHS; i++) {
            picoquic_crypto_context_free(&cnx->crypto_context[i]);
        }

        picoquic_crypto_context_free(&cnx->crypto_context_new);
        picoquic_crypto_context_free(&cnx->crypto_context_old);

        for (picoquic_packet_context_enum pc = 0;
            pc < picoquic_nb_packet_context; pc++) {
            picoquic_reset_packet_context(cnx, &cnx->pkt_ctx[pc]);
            picoquic_reset_ack_context(&cnx->ack_ctx[pc]);
        }

        while (cnx->first_misc_frame != NULL) {
            picoquic_delete_misc_or_dg(&cnx->first_misc_frame, &cnx->last_misc_frame, cnx->first_misc_frame);
        }

        while (cnx->first_datagram != NULL) {
            picoquic_delete_misc_or_dg(&cnx->first_datagram, &cnx->last_datagram, cnx->first_datagram);
        }

        picosplay_empty_tree(&cnx->queue_data_repeat_tree);

        for (int epoch = 0; epoch < PICOQUIC_NUMBER_OF_EPOCHS; epoch++) {
            picoquic_clear_stream(&cnx->tls_stream[epoch]);
        }

        picosplay_empty_tree(&cnx->stream_tree);

        if (cnx->tls_ctx != NULL) {
            picoquic_tlscontext_free(cnx->tls_ctx, cnx->client_mode);
            cnx->tls_ctx = NULL;
        }

        if (cnx->path != NULL)
        {
            while (cnx->nb_paths > 0) {
                picoquic_dereference_stashed_cnxid(cnx, cnx->path[cnx->nb_paths - 1], 1);
                picoquic_delete_path(cnx, cnx->nb_paths - 1);
            }

            free(cnx->path);
            cnx->path = NULL;
        }

        picoquic_delete_local_cnxid_lists(cnx);
        picoquic_delete_remote_cnxid_stashes(cnx);

        picoquic_unregister_net_icid(cnx);
        picoquic_unregister_net_secret(cnx);

        free(cnx);
    }
}

int picoquic_is_handshake_error(uint64_t error_code)
{
    return ((error_code & 0xFF00) == PICOQUIC_TRANSPORT_CRYPTO_ERROR(0) ||
        error_code == PICOQUIC_TLS_HANDSHAKE_FAILED);
}

void picoquic_get_close_reasons(picoquic_cnx_t* cnx, uint64_t* local_reason, 
    uint64_t* remote_reason, uint64_t* local_application_reason, uint64_t* remote_application_reason)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    *local_reason = cnx->local_error;
    *remote_reason = cnx->remote_error;
    *local_application_reason = cnx->application_error;
    *remote_application_reason = cnx->remote_application_error;
}

/* set the app wake up time (or cancel it by setting it to zero) */
void picoquic_set_app_wake_time(picoquic_cnx_t* cnx, uint64_t app_wake_time)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    cnx->app_wake_time = app_wake_time;
    if (cnx->app_wake_time != 0 && cnx->app_wake_time < cnx->next_wake_time) {
        picoquic_reinsert_by_wake_time(cnx->quic, cnx, app_wake_time);
    }
}

/* Setting up version negotiation parameters */
void picoquic_set_desired_version(picoquic_cnx_t* cnx, uint32_t desired_version)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    cnx->desired_version = desired_version;
    cnx->do_version_negotiation = 1;
}

void picoquic_set_rejected_version(picoquic_cnx_t* cnx, uint32_t rejected_version)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    cnx->desired_version = rejected_version;
    cnx->do_version_negotiation = 1;
}

/* Context retrieval functions */
picoquic_cnx_t* picoquic_cnx_by_id(picoquic_quic_t* quic, picoquic_connection_id_t cnx_id,
    struct st_picoquic_local_cnxid_t** l_cid)
{
    picoquic_cnx_t* ret = NULL;
    picohash_item* item;
    picoquic_local_cnxid_t key;

    memset(&key, 0, sizeof(key));
    key.cnx_id = cnx_id;

    item = picohash_retrieve(quic->table_cnx_by_id, &key);

    if (item != NULL) {
        ret = ((picoquic_local_cnxid_t*)item->key)->registered_cnx;
        if (l_cid != NULL) {
            *l_cid = ((picoquic_local_cnxid_t*)item->key);
        }
    }
    else if (l_cid != NULL) {
        *l_cid = NULL;
    }

    return ret;
}

picoquic_cnx_t* picoquic_cnx_by_net(picoquic_quic_t* quic, const struct sockaddr* addr)
{
    picoquic_cnx_t* ret = NULL;
    picohash_item* item;
    picoquic_path_t dummy_path_x = { 0 };

    picoquic_store_addr(&dummy_path_x.registered_peer_addr, addr);

    item = picohash_retrieve(quic->table_cnx_by_net, &dummy_path_x);

    if (item != NULL) {
        ret = ((picoquic_path_t*)item->key)->cnx;
    }
    return ret;
}

picoquic_cnx_t* picoquic_cnx_by_icid(picoquic_quic_t* quic, picoquic_connection_id_t* icid,
    const struct sockaddr* addr)
{
    picoquic_cnx_t* ret = NULL;
    picohash_item* item;
    picoquic_cnx_t dummy_cnx = { 0 };

    picoquic_store_addr(&dummy_cnx.registered_icid_addr, addr);
    dummy_cnx.initial_cnxid = *icid;
    dummy_cnx.quic = quic;

    item = picohash_retrieve(quic->table_cnx_by_icid, &dummy_cnx);

    if (item != NULL) {
        ret = (picoquic_cnx_t*)item->key;
    }
    return ret;
}

picoquic_cnx_t* picoquic_cnx_by_secret(picoquic_quic_t* quic, const uint8_t* reset_secret, const struct sockaddr* addr)
{
    picoquic_cnx_t* ret = NULL;
    picohash_item* item;
    picoquic_cnx_t dummy_cnx = { 0 };

    picoquic_store_addr(&dummy_cnx.registered_secret_addr, addr);
    memcpy(dummy_cnx.registered_reset_secret, reset_secret, PICOQUIC_RESET_SECRET_SIZE);

    item = picohash_retrieve(quic->table_cnx_by_secret, &dummy_cnx);

    if (item != NULL) {
        ret = ((picoquic_cnx_t*)item->key);
    }
    return ret;
}

/* Management of congestion control algorithms
 * We want to minimize code size, and thus we do not want to require loading the
 * entire list of congestion control algorithms in every executable.
 * Instead, we require applications to provide a list of the congestion
 * control algorithms that they support.
 */

picoquic_congestion_algorithm_t const** picoquic_congestion_control_algorithms = NULL;
size_t picoquic_nb_congestion_control_algorithms = 0;

/* Register a list of congestion control algorithm */
void picoquic_register_congestion_control_algorithms(picoquic_congestion_algorithm_t const** alg, size_t nb_algorithms)
{
    picoquic_congestion_control_algorithms = alg;
    picoquic_nb_congestion_control_algorithms = nb_algorithms;
}

picoquic_congestion_algorithm_t const* picoquic_get_congestion_algorithm(char const* alg_name)
{
    picoquic_congestion_algorithm_t const* alg = NULL;

    if (alg_name != NULL && picoquic_congestion_control_algorithms != NULL) {
        for (size_t i = 0; i < picoquic_nb_congestion_control_algorithms; i++) {
            if (strcmp(alg_name, picoquic_congestion_control_algorithms[i]->congestion_algorithm_id) == 0) {
                alg = picoquic_congestion_control_algorithms[i];
                break;
            }
        }
        if (alg == NULL && strcmp(alg_name, "reno") == 0) {
            alg = picoquic_get_congestion_algorithm("newreno");
        }
    }
    return alg;
}

/*
 * Set or reset the congestion control algorithm
 */

void picoquic_set_default_congestion_algorithm_ex(picoquic_quic_t* quic, picoquic_congestion_algorithm_t const* alg, char const * alg_option_string)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->default_congestion_alg = alg;
    quic->default_congestion_alg_option_string = alg_option_string;
}

void picoquic_set_default_congestion_algorithm(picoquic_quic_t* quic, picoquic_congestion_algorithm_t const* alg)
{
    picoquic_set_default_congestion_algorithm_ex(quic, alg, NULL);
}

int picoquic_set_default_congestion_algorithm_by_name(picoquic_quic_t* quic, char const * alg_name)
{
    int ret = 0;
    picoquic_congestion_algorithm_t const* alg = picoquic_get_congestion_algorithm(alg_name);

    if (alg == NULL) {
        /* Unknown name, or no algorithm registered: a NULL default would run new
         * connections without any congestion control. Keep the current default. */
        DBG_PRINTF("Congestion algorithm %s not registered, default unchanged\n",
            (alg_name == NULL) ? "(null)" : alg_name);
        ret = -1;
    }
    else {
        picoquic_set_default_congestion_algorithm_ex(quic, alg, NULL);
    }

    return ret;
}

/*
 * Set the optimistic ack policy
 */

void picoquic_set_optimistic_ack_policy(picoquic_quic_t* quic, uint32_t sequence_hole_pseudo_period)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->sequence_hole_pseudo_period = sequence_hole_pseudo_period;
}

void picoquic_set_preemptive_repeat_policy(picoquic_quic_t* quic, int do_repeat)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->is_preemptive_repeat_enabled = (do_repeat) ? 1 : 0;
}

void picoquic_set_preemptive_repeat_per_cnx(picoquic_cnx_t* cnx, int do_repeat)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    cnx->is_preemptive_repeat_enabled = (do_repeat) ? 1 : 0;
}

void picoquic_set_congestion_algorithm_ex(picoquic_cnx_t* cnx, picoquic_congestion_algorithm_t const* alg, char const* alg_option_string)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    if (cnx->congestion_alg != NULL) {
        if (cnx->path != NULL) {
            for (int i = 0; i < cnx->nb_paths; i++) {
                cnx->congestion_alg->alg_delete(cnx->path[i]);
            }
        }
    }

    cnx->congestion_alg = alg;
    cnx->congestion_alg_option_string = alg_option_string;

    if (cnx->congestion_alg != NULL) {
        if (cnx->path != NULL) {
            for (int i = 0; i < cnx->nb_paths; i++) {
                cnx->congestion_alg->alg_init(cnx->path[i], alg_option_string, picoquic_get_quic_time(cnx->quic));
            }
        }
    }
}

void picoquic_set_congestion_algorithm(picoquic_cnx_t* cnx, picoquic_congestion_algorithm_t const* alg)
{
    picoquic_set_congestion_algorithm_ex(cnx, alg, NULL);
}

void picoquic_set_priority_limit_for_bypass(picoquic_cnx_t* cnx, uint8_t priority_limit)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    cnx->priority_limit_for_bypass = priority_limit;
}

void picoquic_set_feedback_loss_notification(picoquic_cnx_t* cnx, unsigned int should_notify)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    cnx->is_lost_feedback_notification_required = should_notify;
}

void picoquic_request_forced_probe_up(picoquic_cnx_t* cnx, unsigned int request_forced_probe_up)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    cnx->is_forced_probe_up_required = request_forced_probe_up;
}

void picoquic_subscribe_pacing_rate_updates(picoquic_cnx_t* cnx, uint64_t decrease_threshold, uint64_t increase_threshold)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    cnx->pacing_decrease_threshold = decrease_threshold;
    cnx->pacing_increase_threshold = increase_threshold;
    cnx->is_pacing_update_requested = (decrease_threshold != UINT64_MAX || increase_threshold != UINT64_MAX);
}

uint64_t picoquic_get_pacing_rate(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return cnx->path[0]->pacing.rate;
}

uint64_t picoquic_get_cwin(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return cnx->path[0]->cwin;
}

uint64_t picoquic_get_rtt(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return cnx->path[0]->smoothed_rtt;
}

int picoquic_set_local_addr(picoquic_cnx_t* cnx, struct sockaddr* addr)
{
    int ret = 0;

    if (cnx != NULL && cnx->path[0] != NULL && cnx->path[0]->first_tuple->local_addr.ss_family == 0) {
        picoquic_store_addr(&cnx->path[0]->first_tuple->local_addr, addr);
        ret = (cnx->path[0]->first_tuple->local_addr.ss_family == 0) ? -1 : 0;
    }
    else {
        ret = -1;
    }

    return ret;
}

void picoquic_enable_keep_alive(picoquic_cnx_t* cnx, uint64_t interval)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    if (interval == 0) {
        /* Use the negotiated value */
        uint64_t idle_timeout = cnx->idle_timeout;
        if (idle_timeout == 0) {
            /* Idle timeout is only initialized after parameters are negotiated  */
            idle_timeout = cnx->local_parameters.max_idle_timeout * 1000ull;
        }
        /* Ensure at least 3 PTO*/
        if (idle_timeout < 3 * cnx->path[0]->retransmit_timer) {
            idle_timeout = 3 * cnx->path[0]->retransmit_timer;
        }
        /* set interval to half that value */
        cnx->keep_alive_interval = idle_timeout / 2;
    } else {
        cnx->keep_alive_interval = interval;
    }
    /* An idle connection may not wake up before its idle timeout: wake it now,
     * so that its next wake time accounts for the keep alive interval. */
    picoquic_reinsert_by_wake_time(cnx->quic, cnx, picoquic_get_quic_time(cnx->quic));
}

void picoquic_disable_keep_alive(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    cnx->keep_alive_interval = 0;
}

void picoquic_set_verify_certificate_callback(picoquic_quic_t* quic, 
    ptls_verify_certificate_t * cb, picoquic_free_verify_certificate_ctx free_fn) {
    PICOQUIC_THREAD_CHECK(quic);
    picoquic_dispose_verify_certificate_callback(quic);

    picoquic_tls_set_verify_certificate_callback(quic, cb, free_fn);
}

int picoquic_is_client(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return cnx->client_mode;
}

/* Retrieve the error codes after failure of a connection or of a stream */

uint64_t picoquic_get_local_error(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return cnx->local_error;
}

uint64_t picoquic_get_remote_error(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return cnx->remote_error;
}

uint64_t picoquic_get_application_error(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return cnx->remote_application_error;
}

char const* picoquic_get_remote_error_reason(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return cnx->remote_error_reason;
}

uint64_t picoquic_get_remote_stream_error(picoquic_cnx_t* cnx, uint64_t stream_id)
{
    uint64_t remote_error = 0;
    picoquic_stream_head_t* stream;
    PICOQUIC_THREAD_CHECK(cnx->quic);
    if ((stream = picoquic_find_stream(cnx, stream_id)) != NULL) {
        remote_error = stream->remote_error;
    }
    return remote_error;
}

uint64_t picoquic_get_data_sent(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return cnx->data_sent;
}

uint64_t picoquic_get_data_received(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return cnx->data_received;
}

size_t picoquic_get_reorder_queue_memory(picoquic_cnx_t* cnx)
{
    PICOQUIC_THREAD_CHECK(cnx->quic);
    return (size_t)cnx->nb_stream_data_nodes * sizeof(picoquic_stream_data_node_t);
}

void picoquic_set_client_authentication(picoquic_quic_t* quic, int client_authentication) {
    PICOQUIC_THREAD_CHECK(quic);
    picoquic_tls_set_client_authentication(quic, client_authentication);
}

void picoquic_set_use_exporter(picoquic_quic_t* quic, int use_exporter) {
    PICOQUIC_THREAD_CHECK(quic);
    picoquic_tls_set_use_exporter(quic, use_exporter);
}

void picoquic_enforce_client_only(picoquic_quic_t* quic, int do_enforce)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->enforce_client_only = (do_enforce)?1:0;
}

/* Supported version upgrade.
 * Upgrades are only supported between compatible versions.
 * 
 * When upgrading, there may be a need to update more than the version field. For example,
 * there may be a need to update encryption contexts if they were computed differently,
 * or to revisit some default options.
 * 
 * The function takes three arguments: connection context, old version_index and new version.
 * The return code is zero if the upgrade was done, -1 if it could not be.
 * If the function is called with a null connection context, it returns 0 if the
 * upgrade is possible, -1 if it is not.
 */

int picoquic_process_version_upgrade(picoquic_cnx_t* cnx, int old_version_index, int new_version_index)
{
    int ret = -1;
    /* Check whether upgrade is supported */
    if (new_version_index == old_version_index) {
        /* not an upgrade, nothing to do. */
        ret = 0;
    } else if (picoquic_supported_versions[new_version_index].upgrade_from != NULL) {
        int i = 0;

        while (picoquic_supported_versions[new_version_index].upgrade_from[i] != 0) {
            if (picoquic_supported_versions[new_version_index].upgrade_from[i] ==
                picoquic_supported_versions[old_version_index].version) {
                /* Supported */
                ret = 0;
                if (cnx != NULL) {
                    /* Install the new keys */
                    cnx->version_index = new_version_index;
                    picoquic_crypto_context_free(&cnx->crypto_context[picoquic_epoch_initial]);
                    ret = picoquic_setup_initial_traffic_keys(cnx);
                    break;
                }
            }
            i++;
        }
    }
    return ret;
}

/* Simple portable number generation. */
uint64_t picoquic_uniform_random(uint64_t rnd_max)
{
    return picoquic_public_uniform_random(rnd_max);
}

#if defined(PICOQUIC_WITH_THREAD_CHECK)
/* Thread check */

uint64_t picoquic_current_thread_id(void)
{
#ifdef _WINDOWS
    return (uint64_t)GetCurrentThreadId();
#else
    return (uint64_t)pthread_self();
#endif
}


void picoquic_debug_multithread_set(picoquic_quic_t* quic)
{
    quic->thread_id = picoquic_current_thread_id();
}

void picoquic_debug_multithread_disable(picoquic_quic_t* quic)
{
    quic->thread_id = 0;
}

void picoquic_debug_multithread_check(picoquic_quic_t* quic)
{
    if (quic->thread_id != 0) {
        if (quic->thread_id != picoquic_current_thread_id()) {
            DBG_PRINTF("Thread check failed: current thread %p, expected thread %p\n",
                (void*)picoquic_current_thread_id(), (void*)quic->thread_id);
            abort();
        }
    }
}
#endif
