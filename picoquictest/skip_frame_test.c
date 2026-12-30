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

#include "logreader.h"
#include "picoquic_binlog.h"
#include "picoquic_logger.h"
#include "qlog.h"

/*
 * Test of the skip frame API.
 * This test is only defined for the varint encodings -- the older fixed int
 * versions are obsolete by now.
 */

static uint8_t test_frame_type_padding[] = { 0, 0, 0 };

static uint8_t test_frame_type_reset_stream[] = {
    picoquic_frame_type_reset_stream,
    17,
    1,
    1
};

static uint8_t test_type_connection_close[] = {
    picoquic_frame_type_connection_close,
    0x80, 0x00, 0xCF, 0xFF, 0,
    9,
    '1', '2', '3', '4', '5', '6', '7', '8', '9'
};

/* TLS alert 120, no_application_protocol */
static uint8_t test_type_connection_close_crypto[] = {
    picoquic_frame_type_connection_close,
    0x41, 0x78, 0,
    0
};

static uint8_t test_type_application_close[] = {
    picoquic_frame_type_application_close,
    0,
    0
};

static uint8_t test_type_application_close_reason[] = {
    picoquic_frame_type_application_close,
    0x44, 4,
    4,
    't', 'e', 's', 't'
};

static uint8_t test_frame_type_max_data[] = {
    picoquic_frame_type_max_data,
    0xC0, 0, 0x01, 0, 0, 0, 0, 0
};

static uint8_t test_frame_type_max_stream_data[] = {
    picoquic_frame_type_max_stream_data,
    1,
    0x80, 0x01, 0, 0
};

static uint8_t test_frame_type_max_streams_bidir[] = {
    picoquic_frame_type_max_streams_bidir,
    0x41, 0
};

static uint8_t test_frame_type_max_streams_unidir[] = {
    picoquic_frame_type_max_streams_unidir,
    0x41, 7
};

static uint8_t test_frame_type_ping[] = {
    picoquic_frame_type_ping
};

static uint8_t test_frame_type_blocked[] = {
    picoquic_frame_type_data_blocked,
    0x80, 0x01, 0, 0
};

static uint8_t test_frame_type_stream_blocked[] = {
    picoquic_frame_type_stream_data_blocked,
    0x80, 1, 0, 0,
    0x80, 0x02, 0, 0
};

static uint8_t test_frame_type_streams_blocked_bidir[] = {
    picoquic_frame_type_streams_blocked_bidir,
    0x41, 0x00
};

static uint8_t test_frame_type_streams_blocked_unidir[] = {
    picoquic_frame_type_streams_blocked_unidir,
    0x42, 0x00
};

static uint8_t test_frame_type_new_connection_id[] = {
    picoquic_frame_type_new_connection_id,
    7,
    0,
    8,
    1, 2, 3, 4, 5, 6, 7, 8,
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF
};

static uint8_t test_frame_type_stop_sending[] = {
    picoquic_frame_type_stop_sending,
    17,
    0x17
};

static uint8_t test_frame_type_path_challenge[] = {
    picoquic_frame_type_path_challenge,
    1, 2, 3, 4, 5, 6, 7, 8
};

static uint8_t test_frame_type_path_response[] = {
    picoquic_frame_type_path_response,
    1, 2, 3, 4, 5, 6, 7, 8
};

static uint8_t test_frame_type_new_token[] = {
    picoquic_frame_type_new_token,
    17, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17
};

static uint8_t test_frame_type_ack[] = {
    picoquic_frame_type_ack,
    0xC0, 0, 0, 1, 2, 3, 4, 5,
    0x44, 0,
    2,
    5,
    0, 0,
    5, 12
};

static uint8_t test_frame_type_ack_ecn[] = {
    picoquic_frame_type_ack_ecn,
    0xC0, 0, 0, 1, 2, 3, 4, 5,
    0x44, 0,
    2,
    5,
    0, 0,
    5, 12,
    3, 0, 1
};

static uint8_t test_frame_type_stream_range_min[] = {
    picoquic_frame_type_stream_range_min,
    1,
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF
};

static uint8_t test_frame_type_stream_range_max[] = {
    picoquic_frame_type_stream_range_min + 2 + 4,
    1,
    0x44, 0,
    0x10,
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF
};

static uint8_t test_frame_type_crypto_hs[] = {
    picoquic_frame_type_crypto_hs,
    0,
    0x10,
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF
};


static uint8_t test_frame_type_retire_connection_id[] = {
    picoquic_frame_type_retire_connection_id,
    1
};

static uint8_t test_frame_type_datagram[] = {
    picoquic_frame_type_datagram,
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF
};

static uint8_t test_frame_type_datagram_l[] = {
    picoquic_frame_type_datagram_l,
    0x10,
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF
};

static uint8_t test_frame_type_handshake_done[] = {
    picoquic_frame_type_handshake_done
};

static uint8_t test_frame_type_ack_frequency[] = {
    0x40, picoquic_frame_type_ack_frequency,
    17, 0x0A, 0x44, 0x20, 0x00
};

static uint8_t test_frame_type_ack_frequency_t5[] = {
    0x40, picoquic_frame_type_ack_frequency,
    17, 0x0A, 0x44, 0x20, 0x40, 0x05
};

static uint8_t test_frame_type_immediate_ack[] = {
    picoquic_frame_type_immediate_ack
};

static uint8_t test_frame_type_time_stamp[] = {
    (uint8_t)(0x40 | (picoquic_frame_type_time_stamp >> 8)), (uint8_t)(picoquic_frame_type_time_stamp & 0xFF),
    0x44, 0
};

static uint8_t test_frame_type_path_abandon_0[] = {
    (uint8_t)(0x40 | (picoquic_frame_type_path_abandon >> 8)),
    (uint8_t)(picoquic_frame_type_path_abandon & 0xFF),
    0x01, /* Path 0 */
    0x00 /* No error */
};

static uint8_t test_frame_type_path_abandon_1[] = {
    (uint8_t)(0x40 | (picoquic_frame_type_path_abandon >> 8)),
    (uint8_t)(picoquic_frame_type_path_abandon & 0xFF),
    0x01,
    PICOQUIC_TRANSPORT_APPLICATION_ABANDON
};

static uint8_t test_frame_type_path_backup[] = {
    (uint8_t)(0x40 | (picoquic_frame_type_path_backup >> 8)),
    (uint8_t)(picoquic_frame_type_path_backup & 0xFF),
    0x00, /* Path 0 */
    0x0F, /* Sequence = 0x0F */
};

static uint8_t test_frame_type_path_available[] = {
    (uint8_t)(0x40 | (picoquic_frame_type_path_available>> 8)),
    (uint8_t)(picoquic_frame_type_path_available & 0xFF),
    0x00, /* Path 0 */
    0x0F, /* Sequence = 0x0F */
};


static uint8_t test_frame_type_bdp[] = {
    (uint8_t)(0x80 | (picoquic_frame_type_bdp >> 24)), (uint8_t)(picoquic_frame_type_bdp >> 16),
    (uint8_t)(picoquic_frame_type_bdp >> 8), (uint8_t)(picoquic_frame_type_bdp & 0xFF),
    0x01, 0x02, 0x03, 
    0x04, 0x0A, 0x0, 0x0, 0x01
};

static uint8_t test_frame_type_path_ack[] = {
    picoquic_frame_type_path_ack,
    0,
    0xC0, 0, 0, 1, 2, 3, 4, 5,
    0x44, 0,
    2,
    5,
    0, 0,
    5, 12
};

static uint8_t test_frame_type_path_ack_ecn[] = {
    picoquic_frame_type_path_ack_ecn,
    0,
    0xC0, 0, 0, 1, 2, 3, 4, 5,
    0x44, 0,
    2,
    5,
    0, 0,
    5, 12,
    3, 0, 1
};

static uint8_t test_frame_type_max_path_id[] = {
    (uint8_t)(0x40 | (picoquic_frame_type_max_path_id >> 8)),
    (uint8_t)(picoquic_frame_type_max_path_id & 0xFF),
    0x11, /* max paths = 17 */
};

static uint8_t test_frame_type_path_new_connection_id[] = {
    (uint8_t)(0x40 | (picoquic_frame_type_path_new_connection_id >> 8)),
    (uint8_t)(picoquic_frame_type_path_new_connection_id & 0xFF),
    1,
    7,
    0,
    8,
    1, 2, 3, 4, 5, 6, 7, 8,
    0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8,
    0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0
};

static uint8_t test_frame_type_path_retire_connection_id[] = {
    (uint8_t)(0x40 | (picoquic_frame_type_path_retire_connection_id >> 8)),
    (uint8_t)(picoquic_frame_type_path_retire_connection_id & 0xFF),
    0,
    2
};

static uint8_t test_frame_type_paths_blocked[] = {
    (uint8_t)(0x40 | (picoquic_frame_type_paths_blocked >> 8)),
    (uint8_t)(picoquic_frame_type_paths_blocked & 0xFF),
    0x11, /* max paths = 17 */
};

static uint8_t test_frame_type_path_cid_blocked[] = {
    (uint8_t)(0x40 | (picoquic_frame_type_path_cid_blocked >> 8)),
    (uint8_t)(picoquic_frame_type_path_cid_blocked & 0xFF),
    0x07, /* path id = 7 */
    0x01 /* next sequence number = 1 */
};

static uint8_t test_frame_observed_address_v4[] = {
    (uint8_t)(0x80 | (picoquic_frame_type_observed_address_v4 >> 24)), (uint8_t)(picoquic_frame_type_observed_address_v4 >> 16),
    (uint8_t)(picoquic_frame_type_observed_address_v4 >> 8), (uint8_t)(picoquic_frame_type_observed_address_v4 & 0xFF),
    1,
    0x1, 0x2, 0x3, 0x4,
    0x12, 0x34,
};

static uint8_t test_frame_observed_address_v6[] = {
    (uint8_t)(0x80 | (picoquic_frame_type_observed_address_v6 >> 24)), (uint8_t)(picoquic_frame_type_observed_address_v6 >> 16),
    (uint8_t)(picoquic_frame_type_observed_address_v6 >> 8), (uint8_t)(picoquic_frame_type_observed_address_v6 & 0xFF),
    2,
    0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf, 0x0,
    0x45, 0x67,
};

static uint8_t test_frame_reset_stream_at[] = {
    picoquic_frame_type_reset_stream_at,
    17,
    1,
    0x40, 128,
    13
};

static uint8_t test_frame_type_bad_reset_stream_at_reliable[] = {
    picoquic_frame_type_reset_stream_at,
    17,
    1,
    8,
    9
};

#define TEST_SKIP_ITEM_OLD(n, x, a, l, e, err, skip_err)    \
    {                                                       \
        n, x, sizeof(x), a, l, e, err, skip_err, 0, 0, parse_option_none \
    }

#define TEST_SKIP_ITEM_OLD_MPATH(n, x, a, l, e, err, skip_err, mpath) \
    {                                                             \
        n, x, sizeof(x), a, l, e, err, skip_err, mpath, 0, parse_option_none \
    }


#define TEST_SKIP_ITEM(n, x, a, l, e, err, skip_err, varints) \
    {                                                         \
        n, x, sizeof(x), a, l, e, err, skip_err, 0, varints, parse_option_none \
    }

#define TEST_SKIP_ITEM_MPATH(n, x, a, l, e, err, skip_err, mpath, varints) \
    {                                                                      \
        n, x, sizeof(x), a, l, e, err, skip_err, mpath, varints, parse_option_none \
    }

#define TEST_SKIP_ITEM_OPTION(n, x, a, l, e, err, skip_err, mpath, varints, option) \
    {                                                                               \
        n, x, sizeof(x), a, l, e, err, skip_err, mpath, varints, option             \
    }

test_skip_frames_t test_skip_list[] = {
    TEST_SKIP_ITEM("padding", test_frame_type_padding, 1, 0, 0, 0, 0, 0),
    TEST_SKIP_ITEM("reset_stream", test_frame_type_reset_stream, 0, 0, 3, 0, 0, 3),
    TEST_SKIP_ITEM("connection_close", test_type_connection_close, 1, 0, 3, 0, 0, 3),
    TEST_SKIP_ITEM("connection_close_crypto", test_type_connection_close_crypto, 1, 0, 3, 0, 0, 3),
    TEST_SKIP_ITEM("application_close", test_type_application_close, 1, 0, 3, 0, 0, 2),
    TEST_SKIP_ITEM("application_close", test_type_application_close_reason, 1, 0, 3, 0, 0, 2),

    TEST_SKIP_ITEM("max_data", test_frame_type_max_data, 0, 0, 3, 0, 0, 1),
    TEST_SKIP_ITEM("max_stream_data", test_frame_type_max_stream_data, 0, 0, 3, 0, 0, 2),
    TEST_SKIP_ITEM("max_streams_bidir", test_frame_type_max_streams_bidir, 0, 0, 3, 0, 0, 1),
    TEST_SKIP_ITEM("max_streams_unidir", test_frame_type_max_streams_unidir, 0, 0, 3, 0, 0, 1),
    TEST_SKIP_ITEM_OLD("ping", test_frame_type_ping, 0, 0, 3, 0, 0),

    TEST_SKIP_ITEM("blocked", test_frame_type_blocked, 0, 0, 3, 0, 0, 1),
    TEST_SKIP_ITEM("stream_data_blocked", test_frame_type_stream_blocked, 0, 0, 3, 0, 0, 1),
    TEST_SKIP_ITEM("streams_blocked_bidir", test_frame_type_streams_blocked_bidir, 0, 0, 3, 0, 0, 1),
    TEST_SKIP_ITEM("streams_blocked_unidir", test_frame_type_streams_blocked_unidir, 0, 0, 3, 0, 0, 1),
    TEST_SKIP_ITEM("new_connection_id", test_frame_type_new_connection_id, 0, 0, 3, 0, 0, 4),

    TEST_SKIP_ITEM("stop_sending", test_frame_type_stop_sending, 0, 0, 3, 0, 0, 2),
    TEST_SKIP_ITEM("challenge", test_frame_type_path_challenge, 1, 0, 3, 0, 0, 0),
    TEST_SKIP_ITEM("response", test_frame_type_path_response, 1, 0, 3, 0, 0, 0),
    TEST_SKIP_ITEM("new_token", test_frame_type_new_token, 0, 0, 3, 0, 0, 1),
    TEST_SKIP_ITEM("ack", test_frame_type_ack, 1, 0, 3, 0, 0, 8),

    TEST_SKIP_ITEM("ack_ecn", test_frame_type_ack_ecn, 1, 0, 3, 0, 0, 11),
    TEST_SKIP_ITEM("stream_min", test_frame_type_stream_range_min, 0, 1, 3, 0, 0, 1),
    TEST_SKIP_ITEM("stream_max", test_frame_type_stream_range_max, 0, 0, 3, 0, 0, 4),
    TEST_SKIP_ITEM("crypto_hs", test_frame_type_crypto_hs, 0, 0, 2, 0, 0, 2),
    TEST_SKIP_ITEM("retire_connection_id", test_frame_type_retire_connection_id, 0, 0, 3, 0, 0, 1),

    TEST_SKIP_ITEM_OPTION("datagram", test_frame_type_datagram, 0, 1, 3, 0, 0, 0, 0, parse_option_datagram),
    TEST_SKIP_ITEM_OPTION("datagram_l", test_frame_type_datagram_l, 0, 0, 3, 0, 0, 0, 1, parse_option_datagram),
    TEST_SKIP_ITEM("handshake_done", test_frame_type_handshake_done, 0, 0, 3, 0, 0, 0),
    TEST_SKIP_ITEM_OPTION("ack_frequency", test_frame_type_ack_frequency, 0, 0, 3, 0, 0, 0, 4, parse_option_ack_frequency),
    TEST_SKIP_ITEM_OPTION("ack_frequency_t5", test_frame_type_ack_frequency_t5, 0, 0, 3, 0, 0, 0, 4, parse_option_ack_frequency),

    TEST_SKIP_ITEM_OPTION("immediate_ack", test_frame_type_immediate_ack, 0, 0, 3, 0, 0, 0, 0, parse_option_ack_frequency),
    TEST_SKIP_ITEM_OPTION("time_stamp", test_frame_type_time_stamp, 1, 0, 3, 0, 0, 0, 1, parse_option_time_stamp),
    TEST_SKIP_ITEM_MPATH("path_abandon_0", test_frame_type_path_abandon_0, 0, 0, 3, 0, 0, 1, 2),
    TEST_SKIP_ITEM_MPATH("path_abandon_1", test_frame_type_path_abandon_1, 0, 0, 3, 0, 0, 1, 2),
    TEST_SKIP_ITEM_MPATH("path_backup", test_frame_type_path_backup, 0, 0, 3, 0, 0, 1, 2),

    TEST_SKIP_ITEM_MPATH("path_available", test_frame_type_path_available, 0, 0, 3, 0, 0, 1, 2),
    TEST_SKIP_ITEM_MPATH("max paths", test_frame_type_max_path_id, 0, 0, 3, 0, 0, 1, 1),
    TEST_SKIP_ITEM_MPATH("path_new_connection_id", test_frame_type_path_new_connection_id, 0, 0, 3, 0, 0, 1, 5),
    TEST_SKIP_ITEM_MPATH("path_retire_connection_id", test_frame_type_path_retire_connection_id, 0, 0, 3, 0, 0, 1, 2),
    TEST_SKIP_ITEM_MPATH("paths blocked", test_frame_type_paths_blocked, 0, 0, 3, 0, 0, 1, 1),
    TEST_SKIP_ITEM_MPATH("path cid blocked", test_frame_type_path_cid_blocked, 0, 0, 3, 0, 0, 1, 1),

    TEST_SKIP_ITEM_OPTION("bdp", test_frame_type_bdp, 0, 0, 3, 0, 0, 0, 4, parse_option_bdp),
    TEST_SKIP_ITEM_OPTION("observed_address_v4", test_frame_observed_address_v4, 0, 0, 3, 0, 0, 2, 1, parse_option_address_discovery),
    TEST_SKIP_ITEM_OPTION("observed_address_v6", test_frame_observed_address_v6, 0, 0, 3, 0, 0, 2, 1, parse_option_address_discovery),
    TEST_SKIP_ITEM_MPATH("path_ack", test_frame_type_path_ack, 1, 0, 3, 0, 0, 1, 9),
    TEST_SKIP_ITEM_MPATH("path_ack_ecn", test_frame_type_path_ack_ecn, 1, 0, 3, 0, 0, 1, 12),
    TEST_SKIP_ITEM_OPTION("reset_stream_at", test_frame_reset_stream_at, 0, 0, 3, 0, 0, 0, 3, parse_option_reset_stream_at)
};

size_t nb_test_skip_list = sizeof(test_skip_list) / sizeof(test_skip_frames_t);

static uint8_t test_frame_type_bad_reset_stream_offset[] = {
    picoquic_frame_type_reset_stream,
    17,
    1,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
};

static uint8_t test_frame_type_bad_reset_stream[] = {
    picoquic_frame_type_reset_stream,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    1,
    1
};

static uint8_t test_frame_type_bad_reset_stream2[] = {
    picoquic_frame_type_reset_stream,
    0xFF, 0xFF, 0xFF, 0xFF,
    1,
    1
};

static uint8_t test_type_bad_connection_close[] = {
    picoquic_frame_type_connection_close,
    0x80, 0x00, 0xCF, 0xFF, 0,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    '1', '2', '3', '4', '5', '6', '7', '8', '9'
};


static uint8_t test_type_bad_connection_close2[] = {
    picoquic_frame_type_connection_close,
    0x80, 0x00, 0xCF,
};

static uint8_t test_type_bad_application_close[] = {
    picoquic_frame_type_application_close,
    0x44, 4,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    't', 'e', 's', 't'
};

static uint8_t test_frame_type_bad_max_stream_stream[] = {
    picoquic_frame_type_max_stream_data,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x80, 0x01, 0, 0
};

static uint8_t test_frame_type_max_bad_streams_bidir[] = {
    picoquic_frame_type_max_streams_bidir,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
};

static uint8_t test_frame_type_bad_max_streams_unidir[] = {
    picoquic_frame_type_max_streams_unidir,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
};

static uint8_t test_frame_type_bad_new_cid_length[] = {
    picoquic_frame_type_new_connection_id,
    7,
    0,
    0x3F,
    1, 2, 3, 4, 5, 6, 7, 8,
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF
};

static uint8_t test_frame_type_bad_new_cid_retire[] = {
    picoquic_frame_type_new_connection_id,
    7,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    8,
    1, 2, 3, 4, 5, 6, 7, 8,
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF
};


static uint8_t test_frame_type_illegal_new_cid_retire[] = {
    picoquic_frame_type_new_connection_id,
    7,
    8,
    8,
    1, 2, 3, 4, 5, 6, 7, 8,
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF
};

static uint8_t test_frame_type_path_new_cid_zero_length[] = {
    (uint8_t)(0x40 | (picoquic_frame_type_path_new_connection_id >> 8)),
    (uint8_t)(picoquic_frame_type_path_new_connection_id & 0xFF),
    1,
    7,
    0,
    0,
    0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8,
    0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0
};

static uint8_t test_frame_type_too_long_new_cid[] = {
    picoquic_frame_type_new_connection_id,
    7,
    0,
    21,
    1, 2, 3, 4, 5, 6, 7, 8, 9, 0,
    1, 2, 3, 4, 5, 6, 7, 8, 9, 0,
    1,
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF
};


static uint8_t test_frame_type_bad_stop_sending[] = {
    picoquic_frame_type_stop_sending,
    19,
    0x17
};

static uint8_t test_frame_type_bad_stop_sending2[] = {
    picoquic_frame_type_stop_sending,
    19
};

static uint8_t test_frame_type_bad_new_token[] = {
    picoquic_frame_type_new_token,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17
};

/* Token one byte longer than PICOQUIC_NEW_TOKEN_MAX_LENGTH, with a 2-byte varint length */
static uint8_t test_frame_type_new_token_too_long[3 + PICOQUIC_NEW_TOKEN_MAX_LENGTH + 1] = {
    picoquic_frame_type_new_token,
    (uint8_t)(0x40 | ((PICOQUIC_NEW_TOKEN_MAX_LENGTH + 1) >> 8)), (uint8_t)((PICOQUIC_NEW_TOKEN_MAX_LENGTH + 1) & 0xFF)
};

/* Length 2^32+3 is truncated to 3 if cast to size_t on 32-bit builds */
static uint8_t test_frame_type_bad_new_token_32[] = {
    picoquic_frame_type_new_token,
    0xC0, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03,
    1, 2, 3
};

static uint8_t test_frame_type_bad_ack_range[] = {
    picoquic_frame_type_ack,
    0xC0, 0, 0, 1, 2, 3, 4, 5,
    0x44, 0,
    2,
    5,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0,
    5, 12
};

static uint8_t test_frame_type_bad_ack_gaps[] = {
    picoquic_frame_type_ack,
    0xC0, 0, 0, 1, 2, 3, 4, 5,
    0x44, 0,
    2,
    5,
    0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    5, 12
};

static uint8_t test_frame_type_bad_ack_blocks[] = {
    picoquic_frame_type_ack_ecn,
    0xC0, 0, 0, 1, 2, 3, 4, 5,
    0x44, 0,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    5,
    0, 0,
    5, 12,
    3, 0, 1
};

static uint8_t test_frame_type_bad_crypto_hs[] = {
    picoquic_frame_type_crypto_hs,
    0,
    0x8F, 0xFF, 0xFF, 0xFF,
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF
};

static uint8_t test_frame_type_bad_datagram[] = {
    picoquic_frame_type_datagram_l,
    0x8F, 0xFF, 0xFF, 0xFF, 
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF
};

/* Length 2^32-9 wraps the skip pointer back to the frame start on 32-bit builds */
static uint8_t test_frame_type_bad_datagram_wrap[] = {
    picoquic_frame_type_datagram_l,
    0xC0, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xF7,
    0xA0, 0xA1, 0xA2, 0xA3
};

static uint8_t test_frame_stream_hang[] = {
    0x01, 0x00, 0x0D, 0xFF, 0xFF, 0xFF, 0x01, 0x00,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
};

static uint8_t test_frame_type_path_abandon_bad_0[] = {
    (uint8_t)(0x80 | (picoquic_frame_type_path_abandon >> 24)), (uint8_t)(picoquic_frame_type_path_abandon >> 16),
    (uint8_t)(picoquic_frame_type_path_abandon >> 8), (uint8_t)(picoquic_frame_type_path_abandon & 0xFF),
    /* Missing path id */
    0x00, /* No error */
};

static uint8_t test_frame_type_path_abandon_bad_1[] = {
    (uint8_t)(0x80 | (picoquic_frame_type_path_abandon >> 24)), (uint8_t)(picoquic_frame_type_path_abandon >> 16),
    (uint8_t)(picoquic_frame_type_path_abandon >> 8), (uint8_t)(picoquic_frame_type_path_abandon & 0xFF),
    0x00,
    0xFF /* Bad error  */
};

static uint8_t test_frame_type_path_available_bad[] = {
    (uint8_t)(0x80 | (picoquic_frame_type_path_available>> 24)), (uint8_t)(picoquic_frame_type_path_available >> 16),
    (uint8_t)(picoquic_frame_type_path_available >> 8), (uint8_t)(picoquic_frame_type_path_available & 0xFF),
    0x00, /* Path 0 */
    /* Missing sequence */
};

static uint8_t test_frame_type_bdp_bad[] = {
    (uint8_t)(0x80 | (picoquic_frame_type_bdp >> 24)), (uint8_t)(picoquic_frame_type_bdp >> 16),
    (uint8_t)(picoquic_frame_type_bdp >> 8), (uint8_t)(picoquic_frame_type_bdp & 0xFF),
    0x01, 0x02, 0x04
};

static uint8_t test_frame_type_bdp_bad_addr[] = {
    (uint8_t)(0x80 | (picoquic_frame_type_bdp >> 24)), (uint8_t)(picoquic_frame_type_bdp >> 16),
    (uint8_t)(picoquic_frame_type_bdp >> 8), (uint8_t)(picoquic_frame_type_bdp & 0xFF),
    0x01, 0x02, 0x04, 0x05, 1, 2, 3, 4, 5
};

static uint8_t test_frame_type_bdp_bad_length[] = {
    (uint8_t)(0x80 | (picoquic_frame_type_bdp >> 24)), (uint8_t)(picoquic_frame_type_bdp >> 16),
    (uint8_t)(picoquic_frame_type_bdp >> 8), (uint8_t)(picoquic_frame_type_bdp & 0xFF),
    0x08, 0x02, 0x04, 0x8F, 0xFF, 0xFF, 0xFF, 1, 2, 3, 4
};

static uint8_t test_frame_type_bad_frame_id[] = {
    0xbf, 0xff, 0xff, 0xff,
    0x08, 0x02, 0x04, 0x8F, 0xFF, 0xFF, 0xFF, 1, 2, 3, 4
};

static uint8_t test_frame_type_bad_ack_first_range[] = {
    0x02, 0x02, 0x00, 0x01, 0x03, 0x00, 0x00, 0x00, 0x00
};

static uint8_t test_frame_type_time_stamp_overflow[] = {
    (uint8_t)(0x40 | (picoquic_frame_type_time_stamp >> 8)), (uint8_t)(picoquic_frame_type_time_stamp & 0xFF),
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
};

#define ERR_F PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR
#define ERR_P PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION
#define ERR_S PICOQUIC_TRANSPORT_STREAM_LIMIT_ERROR
#define ERR_ST PICOQUIC_TRANSPORT_STREAM_STATE_ERROR

test_skip_frames_t test_frame_error_list[] = {
    TEST_SKIP_ITEM_OLD("bad_reset_stream_offset", test_frame_type_bad_reset_stream_offset, 0, 0, 3, PICOQUIC_TRANSPORT_FLOW_CONTROL_ERROR, 0),
    TEST_SKIP_ITEM_OLD("bad_reset_stream", test_frame_type_bad_reset_stream, 0, 0, 3, ERR_S, 0),
    TEST_SKIP_ITEM_OLD("bad_reset_stream2", test_frame_type_bad_reset_stream2, 0, 1, 3, ERR_F, 0),
    TEST_SKIP_ITEM_OLD("bad_connection_close", test_type_bad_connection_close, 0, 0, 3, ERR_F, 1),
    TEST_SKIP_ITEM_OLD("bad_connection_close2", test_type_bad_connection_close2, 0, 1, 3, ERR_F, 1),
    TEST_SKIP_ITEM_OLD("bad_application_close", test_type_bad_application_close, 0, 0, 3, ERR_F, 1),
    TEST_SKIP_ITEM_OLD("bad_max_stream_stream", test_frame_type_bad_max_stream_stream, 0, 0, 3, ERR_ST, 0),
    TEST_SKIP_ITEM_OLD("bad_max_streams_bidir", test_frame_type_max_bad_streams_bidir, 0, 0, 3, ERR_F, 0),
    TEST_SKIP_ITEM_OLD("bad_max_streams_unidir", test_frame_type_bad_max_streams_unidir, 0, 0, 3, ERR_F, 0),
    TEST_SKIP_ITEM_OLD("bad_new_connection_id_length", test_frame_type_bad_new_cid_length, 0, 0, 3, ERR_F, 1),
    TEST_SKIP_ITEM_OLD("bad_new_connection_id_retire", test_frame_type_bad_new_cid_retire, 0, 0, 3, ERR_F, 0),
    TEST_SKIP_ITEM_OLD("illegal_new_cid_retire", test_frame_type_illegal_new_cid_retire, 0, 0, 3, ERR_F, 0),
    TEST_SKIP_ITEM_OLD("too_long_new_cid", test_frame_type_too_long_new_cid, 0, 0, 3, ERR_F, 0),
    TEST_SKIP_ITEM_OLD("bad_stop_sending", test_frame_type_bad_stop_sending, 0, 0, 3, ERR_ST, 0),
    TEST_SKIP_ITEM_OLD("bad_stop_sending2", test_frame_type_bad_stop_sending2, 0, 1, 3, ERR_F, 0),
    TEST_SKIP_ITEM_OLD("bad_new_token", test_frame_type_bad_new_token, 0, 0, 3, ERR_F, 1),
    TEST_SKIP_ITEM_OLD("bad_new_token_32", test_frame_type_bad_new_token_32, 0, 0, 3, ERR_F, 1),
    TEST_SKIP_ITEM_OLD("new_token_too_long", test_frame_type_new_token_too_long, 0, 0, 3, PICOQUIC_TRANSPORT_INTERNAL_ERROR, 0),
    TEST_SKIP_ITEM_OLD("bad_ack_range", test_frame_type_bad_ack_range, 1, 0, 3, ERR_F, 0),
    TEST_SKIP_ITEM_OLD("bad_ack_first_range", test_frame_type_bad_ack_first_range, 1, 0, 3, ERR_F, 0),
    TEST_SKIP_ITEM_OLD("bad_ack_gaps", test_frame_type_bad_ack_gaps, 1, 0, 3, ERR_F, 0),
    TEST_SKIP_ITEM_OLD("bad_ack_blocks", test_frame_type_bad_ack_blocks, 1, 0, 3, ERR_F, 1),
    TEST_SKIP_ITEM_OLD("bad_crypto_hs", test_frame_type_bad_crypto_hs, 0, 0, 2, ERR_F, 1),
    TEST_SKIP_ITEM_OLD("bad_datagram", test_frame_type_bad_datagram, 1, 0, 3, ERR_F, 1),
    TEST_SKIP_ITEM_OLD("bad_datagram_wrap", test_frame_type_bad_datagram_wrap, 1, 0, 3, ERR_F, 1),
    TEST_SKIP_ITEM_OLD("stream_hang", test_frame_stream_hang, 1, 0, 3, ERR_F, 0),
    TEST_SKIP_ITEM_OLD_MPATH("bad_abandon_0", test_frame_type_path_abandon_bad_0, 0, 1, 3, ERR_F, 1, 1),
    TEST_SKIP_ITEM_OLD_MPATH("bad_abandon_1", test_frame_type_path_abandon_bad_1, 0, 0, 3, ERR_F, 1, 1),
    TEST_SKIP_ITEM_OLD_MPATH("bad_path_available", test_frame_type_path_available_bad, 0, 1, 3, ERR_F, 1, 1),
    TEST_SKIP_ITEM_OLD_MPATH("bad_bdp", test_frame_type_bdp_bad, 1, 0, 3, ERR_F, 0, 1),
    TEST_SKIP_ITEM_OLD_MPATH("bad_bdp_addr", test_frame_type_bdp_bad_addr, 1, 0, 3, ERR_F, 0, 1),
    TEST_SKIP_ITEM_OLD_MPATH("bad_bdp_length", test_frame_type_bdp_bad_length, 1, 0, 3, ERR_F, 1, 1),
    TEST_SKIP_ITEM_OLD("bad_frame_id", test_frame_type_bad_frame_id, 1, 0, 3, ERR_P, 1),
    TEST_SKIP_ITEM_OLD("time_stamp_overflow", test_frame_type_time_stamp_overflow, 1, 0, 3, ERR_F, 0),
    TEST_SKIP_ITEM_OLD_MPATH("path_new_cid_zero_length", test_frame_type_path_new_cid_zero_length, 0, 0, 3, ERR_F, 0, 1),
    TEST_SKIP_ITEM_OLD("bad_reset_stream_at_reliable", test_frame_type_bad_reset_stream_at_reliable, 0, 0, 3, ERR_F, 0)
};

size_t nb_test_frame_error_list = sizeof(test_frame_error_list) / sizeof(test_skip_frames_t);

static size_t format_random_packet(uint8_t * bytes, size_t bytes_max, uint64_t * random_context, int epoch)
{
    size_t byte_index = 0;

    while (byte_index < bytes_max) {
        /* Pick a frame from the test list */
        uint64_t r = picoquic_test_uniform_random(random_context, nb_test_skip_list);
        if (epoch == -1 || test_skip_list[r].epoch == epoch) {
            /* stack it in the packet */
            if (byte_index + test_skip_list[r].len >= bytes_max) {
                break;
            }
            else {
                memcpy(bytes + byte_index, test_skip_list[r].val, test_skip_list[r].len);
                byte_index += test_skip_list[r].len;
                if (test_skip_list[r].must_be_last) {
                    break;
                }
            }
        }
    }

    return byte_index;
}

static int skip_test_packet(uint8_t * bytes, size_t bytes_max)
{
    int pure_ack;
    int ret = 0;
    size_t byte_index = 0;
    picoquic_cnx_t cnx;
    memset(&cnx, 0, sizeof(cnx));

    while (ret == 0 && byte_index < bytes_max) {
        size_t consumed;
        ret = picoquic_skip_frame(bytes + byte_index, bytes_max - byte_index, &consumed, &pure_ack);
        if (ret == 0) {
            if (consumed == 0 || consumed > bytes_max - byte_index) {
                /* Position wrapped to or below the frame start, would loop forever */
                ret = -1;
            }
            else {
                byte_index += consumed;
            }
        }
    }

    return ret;
}

static void skip_test_fuzz_packet(uint8_t * target, uint8_t * source, size_t bytes_max, uint64_t * random_context)
{
    size_t fuzz_index = (size_t) picoquic_test_uniform_random(random_context, bytes_max);
    size_t fuzz_length = (size_t) (picoquic_test_uniform_random(random_context, 8) + 1);
    uint64_t fuzz_data = picoquic_test_random(random_context);

    memcpy(target, source, bytes_max);

    for (size_t i = 0; i < fuzz_length && fuzz_index + i < bytes_max; i++) {
        target[fuzz_index + i] = (uint8_t)(fuzz_data & 0xFF);
        fuzz_data >>= 8;
    }
}

static size_t create_test_varint_frame(uint8_t* buffer, size_t buffer_size, size_t i, int v)
{
    const uint8_t* bytes = test_skip_list[i].val;
    const uint8_t* bytes_max = bytes + test_skip_list[i].len;
    uint64_t u = 0;
    size_t skipped = 0;
    /* skip the type and v-1 integers */
    for (int n = 0; bytes != NULL && n < v; n++) {
        bytes = picoquic_frames_varint_skip(bytes, bytes_max);
    }
    skipped = bytes - test_skip_list[i].val;
    if (skipped > buffer_size) {
        return 0;
    }
    memcpy(buffer, test_skip_list[i].val, skipped);
    if (bytes != NULL) {
        bytes = picoquic_frames_varint_decode(bytes, bytes_max, &u);
    }
    if (bytes != NULL) {
        buffer[skipped++] = 0xc0 + (uint8_t)(u >> 56);
        buffer[skipped++] = (uint8_t)(u >> 48);
        buffer[skipped++] = (uint8_t)(u >> 40);
        buffer[skipped++] = (uint8_t)(u >> 32);
        buffer[skipped++] = (uint8_t)(u >> 24);
        buffer[skipped++] = (uint8_t)(u >> 16);
        buffer[skipped++] = (uint8_t)(u >> 8);
        /* Last byte is omitted, to force a decoding error */
    }
    else {
        skipped = 0;
    }

    return skipped;
}

int skip_frame_varint_test(uint8_t * buffer, size_t buffer_size)
{
    int ret = 0;

    for (size_t i = 0; ret == 0 && i < nb_test_skip_list; i++) {
        for (int v = 1; v <= test_skip_list[i].nb_varints; v++) {
            size_t consumed = 0;
            int pure_ack = 0;
            size_t len = create_test_varint_frame(buffer, buffer_size, i, v);
            if (len > 0 &&
                picoquic_skip_frame(buffer, len, &consumed, &pure_ack) == 0) {
                ret = -1;
            }
        }
    }
    return ret;
}

int skip_frame_test(void)
{
    int ret = 0;
    uint8_t buffer[PICOQUIC_MAX_PACKET_SIZE];
    uint8_t fuzz_buffer[PICOQUIC_MAX_PACKET_SIZE];
    const uint8_t extra_bytes[4] = { 0xFF, 0, 0, 0 };
    uint64_t random_context = 0xBABED011;
    int fuzz_count = 0;
    int fuzz_fail = 0;
    picoquic_cnx_t cnx;

    memset(&cnx, 0, sizeof(cnx)); /* Null value gets default test version */

    for (size_t i = 0; ret == 0 && i < nb_test_skip_list; i++) {
        for (int sharp_end = 0; ret == 0 && sharp_end < 2; sharp_end++) {
            size_t consumed = 0;
            size_t byte_max = 0;
            int pure_ack;
            int t_ret = 0;

            memcpy(buffer, test_skip_list[i].val, test_skip_list[i].len);
            byte_max = test_skip_list[i].len;
            if (test_skip_list[i].must_be_last == 0 && sharp_end == 0) {
                memcpy(buffer + byte_max, extra_bytes, sizeof(extra_bytes));
                byte_max += sizeof(extra_bytes);
            }

            t_ret = picoquic_skip_frame(buffer, byte_max, &consumed, &pure_ack);

            if (t_ret != 0) {
                DBG_PRINTF("Skip frame <%s> fails, ret = %d\n", test_skip_list[i].name, t_ret);
                ret = t_ret;
            }
            else if (consumed != test_skip_list[i].len) {
                DBG_PRINTF("Skip frame <%s> fails, wrong length, %d instead of %d\n",
                    test_skip_list[i].name, (int)consumed, (int)test_skip_list[i].len);
                ret = -1;
            }
            else if (pure_ack != test_skip_list[i].is_pure_ack) {
                DBG_PRINTF("Skip frame <%s> fails, wrong pure ack, %d instead of %d\n",
                    test_skip_list[i].name, (int)pure_ack, (int)test_skip_list[i].is_pure_ack);
                ret = -1;
            }
        }
    }

    /* Check a series of known bad packets. We are checking that an error is
     * detected and no adverse code issue happens. */
    for (size_t i = 0; ret == 0 && i < nb_test_frame_error_list; i++) {
        for (int sharp_end = 0; ret == 0 && sharp_end < 2; sharp_end++) {
            size_t consumed = 0;
            size_t byte_max = 0;
            int pure_ack;
            int t_ret = 0;
            memcpy(buffer, test_frame_error_list[i].val, test_frame_error_list[i].len);
            byte_max = test_frame_error_list[i].len;
            if (test_frame_error_list[i].must_be_last == 0 && sharp_end == 0) {
                memcpy(buffer + byte_max, extra_bytes, sizeof(extra_bytes));
                byte_max += sizeof(extra_bytes);
            }

            t_ret = picoquic_skip_frame(buffer, byte_max, &consumed, &pure_ack);

            if (t_ret == 0 && test_frame_error_list[i].skip_fails) {
                DBG_PRINTF("Skip error frame <%s> does not fails, ret = %d\n", test_frame_error_list[i].name, t_ret);
                ret = -1;
            }
            else if (t_ret == 0 && (consumed == 0 || consumed > byte_max)) {
                /* A wrapped skip pointer lands at or before the frame start */
                DBG_PRINTF("Skip error frame <%s> does not advance, consumed = %zu\n", test_frame_error_list[i].name, consumed);
                ret = -1;
            }
        }
    }
    /* Derive and test a series of packets with bad varint encodings */
    if (ret == 0) {
        ret = skip_frame_varint_test(buffer, PICOQUIC_MAX_PACKET_SIZE);
    }

    /* Do a minimal fuzz test */
    for (size_t i = 0; ret == 0 && i < 100; i++) {
        size_t bytes_max = format_random_packet(buffer, sizeof(buffer), &random_context, -1);

        ret = skip_test_packet(buffer, bytes_max);
        if (ret != 0) {
            DBG_PRINTF("Skip packet <%d> fails, ret = %d\n", i, ret);
        } else {
            /* do the actual fuzz test */
            int suspended = debug_printf_reset(1);
            for (size_t j = 0; j < 100; j++) {
                skip_test_fuzz_packet(fuzz_buffer, buffer, bytes_max, &random_context);
                if (skip_test_packet(fuzz_buffer, bytes_max) != 0) {
                    fuzz_fail++;
                }
                fuzz_count++;
            }
            (void)debug_printf_reset(suspended);
        }
    }

    if (ret == 0) {
        DBG_PRINTF("Fuzz skip test passes after %d trials, %d error detected\n",
            fuzz_count, fuzz_fail);
    }

    return ret;
}

void parse_test_packet_cnx_fix(picoquic_cnx_t* cnx, uint64_t simulated_time, int epoch, int mpath)
{
    /* Stupid fix to ensure that the NCID decoding test will not protest */
    cnx->path[0]->first_tuple->p_remote_cnxid->cnx_id.id_len = 8;

    cnx->pkt_ctx[0].send_sequence = 0x0102030406;
    cnx->path[0]->pkt_ctx.send_sequence = 0x0102030406;

    /* create a local cid  which can be retired with a connection_id_retire frame */
    (void)picoquic_create_local_cnxid(cnx, 0, NULL, simulated_time);

    /* enable time stamp so it can be used in test */
    cnx->is_time_stamp_enabled = 1;
    /* Use the default exponent, so the time stamp overflow test can trigger. */
    cnx->remote_parameters.ack_delay_exponent = 3;

    /* Set datagram max size to pass verification */
    cnx->local_parameters.max_datagram_frame_size = PICOQUIC_MAX_PACKET_SIZE;

    /* Set min ack delay so there is no issue with ack frequency frame */
    cnx->local_parameters.min_ack_delay = 1000;
    cnx->remote_parameters.min_ack_delay = 1000;

    /* Set enable_bdp so there is no issue with bdp frame */
    cnx->local_parameters.enable_bdp_frame = 3;

    /* Enable multipath so the test of multipath frames works. */
    if (mpath != 0) {
        cnx->is_multipath_enabled = 1;
        cnx->max_path_id_local = 5;
        if (mpath >= 2) {
            /* Enable the P2P extensions. */
            cnx->is_address_discovery_provider = 1;
            cnx->is_address_discovery_receiver = 1;
        }
    }

    /* enable stream reset at so the test works */
    cnx->is_reset_stream_at_enabled = 1;

    /* if testing handshake done, set state to ready so frame is ignored. */
    if (epoch == 3) {
        cnx->cnx_state = picoquic_state_ready;
    }
}

/* Clear one of the options set by parse_test_packet_cnx_fix */
static void parse_test_clear_option(picoquic_cnx_t* cnx, parse_option_enum option_off)
{
    switch (option_off) {
    case parse_option_time_stamp:
        cnx->is_time_stamp_enabled = 0;
        break;
    case parse_option_datagram:
        cnx->local_parameters.max_datagram_frame_size = 0;
        break;
    case parse_option_ack_frequency:
        cnx->local_parameters.min_ack_delay = 0;
        break;
    case parse_option_bdp:
        cnx->local_parameters.enable_bdp_frame = 0;
        break;
    case parse_option_address_discovery:
        cnx->is_address_discovery_provider = 0;
        cnx->is_address_discovery_receiver = 0;
        break;
    case parse_option_reset_stream_at:
        cnx->is_reset_stream_at_enabled = 0;
        break;
    default:
        break;
    }
}

static int parse_test_packet_ex(picoquic_quic_t* qclient, struct sockaddr* saddr, uint64_t simulated_time,
    uint8_t * buffer, size_t byte_max, int epoch, int* ack_needed, uint64_t * err, int mpath, parse_option_enum option_off)
{
    int ret = 0;
    picoquic_packet_context_enum pc = picoquic_context_from_epoch(epoch);
    picoquic_cnx_t* cnx = picoquic_create_cnx(qclient,
        picoquic_null_connection_id, picoquic_null_connection_id, saddr,
        simulated_time, 0, "test-sni", "test-alpn", 1);


    *ack_needed = 0;

    if (cnx == NULL) {
        DBG_PRINTF("%s", "Cannot create QUIC CNX context\n");
        ret = -1;
    }
    else {
        parse_test_packet_cnx_fix(cnx, simulated_time, epoch, mpath);
        parse_test_clear_option(cnx, option_off);

        ret = picoquic_decode_frames(cnx, cnx->path[0], buffer, byte_max, NULL, epoch, 
            NULL, NULL, 0, 0, NULL, simulated_time);

        *ack_needed = cnx->ack_ctx[pc].act[0].ack_needed;

        *err = cnx->local_error;

        if (ret == 0 &&
            (cnx->cnx_state == picoquic_state_disconnecting ||
                cnx->cnx_state == picoquic_state_handshake_failure)) {
            ret = -1;
        }

        picoquic_delete_cnx(cnx);
    }

    return ret;
}

int parse_test_packet(picoquic_quic_t* qclient, struct sockaddr* saddr, uint64_t simulated_time,
    uint8_t* buffer, size_t byte_max, int epoch, int* ack_needed, uint64_t* err, int mpath)
{
    return parse_test_packet_ex(qclient, saddr, simulated_time, buffer, byte_max, epoch, ack_needed, err, mpath, parse_option_none);
}

int parse_frame_varint_test(picoquic_quic_t* qclient, struct sockaddr* saddr, uint64_t simulated_time,
    uint8_t* buffer, size_t buffer_size)
{
    int ret = 0;

    for (size_t i = 0; ret == 0 && i < nb_test_skip_list; i++) {
        for (int v = 1; v <= test_skip_list[i].nb_varints; v++) {
            int ack_needed = 0;
            uint64_t err = 0;
            size_t len = create_test_varint_frame(buffer, buffer_size, i, v);
            if (len > 0 &&
                parse_test_packet(qclient, saddr, simulated_time, buffer, len,
                    test_skip_list[i].epoch, &ack_needed, &err, test_skip_list[i].mpath) == 0) {
                ret = -1;
            }
        }
    }
    return ret;
}

int parse_frame_not_mpath_test(picoquic_quic_t* qclient, struct sockaddr* saddr, uint64_t simulated_time,
    uint8_t* buffer, size_t buffer_size)
{
    int ret = 0;

    for (size_t i = 0; ret == 0 && i < nb_test_skip_list; i++) {
        if (test_skip_list[i].mpath){
            int ack_needed = 0;
            uint64_t err = 0;
            size_t len = test_skip_list[i].len;
            if (len > buffer_size) {
                DBG_PRINTF("Test frame <%s> is too long for buffer, len = %d\n", test_skip_list[i].name, (int)len);
                ret = -1;
                continue;
            }
            memcpy(buffer, test_skip_list[i].val, len);

            if (parse_test_packet(qclient, saddr, simulated_time, buffer, len,
                test_skip_list[i].epoch, &ack_needed, &err, 0) == 0) {
                ret = -1;
            }
        }
    }
    return ret;
}

/* With each option cleared, frames requiring it must be rejected and the others must decode as before */
int parse_frame_option_off_test(picoquic_quic_t* qclient, struct sockaddr* saddr, uint64_t simulated_time,
    uint8_t* buffer, size_t buffer_size)
{
    int ret = 0;

    for (int option = parse_option_none + 1; ret == 0 && option < parse_option_max; option++) {
        int nb_gated = 0;

        for (size_t i = 0; ret == 0 && i < nb_test_skip_list; i++) {
            size_t len = test_skip_list[i].len;
            int ack_needed = 0;
            uint64_t err = 0;
            int is_gated = (test_skip_list[i].option == (parse_option_enum)option);
            int ret_with = 0;
            int ret_without = 0;

            if (len > buffer_size) {
                DBG_PRINTF("Test frame <%s> is too long for buffer, len = %d\n", test_skip_list[i].name, (int)len);
                ret = -1;
            }
            else {
                nb_gated += is_gated;
                memcpy(buffer, test_skip_list[i].val, len);
                ret_with = parse_test_packet_ex(qclient, saddr, simulated_time, buffer, len,
                    test_skip_list[i].epoch, &ack_needed, &err, test_skip_list[i].mpath, parse_option_none);
                memcpy(buffer, test_skip_list[i].val, len);
                ret_without = parse_test_packet_ex(qclient, saddr, simulated_time, buffer, len,
                    test_skip_list[i].epoch, &ack_needed, &err, test_skip_list[i].mpath, (parse_option_enum)option);
                if (is_gated && ret_without == 0) {
                    DBG_PRINTF("Frame <%s> accepted without option %d\n", test_skip_list[i].name, option);
                    ret = -1;
                }
                else if (!is_gated && (ret_without == 0) != (ret_with == 0)) {
                    DBG_PRINTF("Frame <%s> result changes without option %d\n", test_skip_list[i].name, option);
                    ret = -1;
                }
            }
        }
        if (ret == 0 && nb_gated == 0) {
            DBG_PRINTF("No test frame requires option %d\n", option);
            ret = -1;
        }
    }
    return ret;
}

int parse_frame_0rtt_test(picoquic_quic_t* qclient, struct sockaddr* saddr, uint64_t simulated_time,
    uint8_t* buffer, size_t buffer_size)
{
    int ret = 0;

    for (size_t i = 0; ret == 0 && i < nb_test_skip_list; i++) {
        uint64_t frame_type = 0;
        if (picoquic_frames_varint_decode(test_skip_list[i].val, test_skip_list[i].val + test_skip_list[i].len, &frame_type) != NULL) {
            int ack_needed = 0;
            uint64_t err = 0;
            size_t len = test_skip_list[i].len;
            int l_ret = 0;
            if (len > buffer_size) {
                DBG_PRINTF("Test frame <%s> is too long for buffer, len = %d\n", test_skip_list[i].name, (int)len);
                ret = -1;
                continue;
            }
            memcpy(buffer, test_skip_list[i].val, len);
            l_ret = parse_test_packet(qclient, saddr, simulated_time, buffer, len,
                picoquic_epoch_0rtt, &ack_needed, &err, test_skip_list[i].mpath);
            if (frame_type >= picoquic_frame_type_stream_range_min && frame_type <= picoquic_frame_type_stream_range_max) {
                if (l_ret != 0) {
                    ret = -1;
                }
            } else {
                switch (frame_type) {
                case picoquic_frame_type_padding:
                case picoquic_frame_type_ping:
                case picoquic_frame_type_reset_stream:
                case picoquic_frame_type_stop_sending:
                case picoquic_frame_type_connection_close:
                case picoquic_frame_type_application_close:
                case picoquic_frame_type_max_data:
                case picoquic_frame_type_max_stream_data:
                case picoquic_frame_type_max_streams_bidir:
                case picoquic_frame_type_max_streams_unidir:
                case picoquic_frame_type_data_blocked:
                case picoquic_frame_type_stream_data_blocked:
                case picoquic_frame_type_streams_blocked_bidir:
                case picoquic_frame_type_streams_blocked_unidir:
                case picoquic_frame_type_new_connection_id:
                case picoquic_frame_type_path_challenge:
                case picoquic_frame_type_datagram:
                case picoquic_frame_type_datagram_l:
                case picoquic_frame_type_reset_stream_at:
                    if (l_ret != 0) {
                        ret = -1;
                    }
                    break;
                default:
                    if (l_ret == 0) {
                        ret = -1;
                    }
                    break;
                }
            }
        }
    }
    return ret;
}


int parse_frame_test(void)
{
    int ret = 0;
    uint8_t buffer[PICOQUIC_MAX_PACKET_SIZE];
    uint8_t fuzz_buffer[PICOQUIC_MAX_PACKET_SIZE];
    const uint8_t extra_bytes[4] = { 0, 0, 0, 0 };
    uint64_t simulated_time = 0;
    struct sockaddr_in saddr;
    picoquic_quic_t * qclient = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);
    uint64_t random_context = 0x12345678;
    int fuzz_fail = 0;
    int fuzz_count = 0;
    uint64_t err;

    memset(&saddr, 0, sizeof(struct sockaddr_in));
    if (qclient == NULL) {
        DBG_PRINTF("%s", "Cannot create QUIC context\n");
        ret = -1;
    }

    for (size_t i = 0x0C; ret == 0 && i < nb_test_skip_list; i++) {
        for (int sharp_end = 0; ret == 0 && sharp_end < 2; sharp_end++) {
            size_t byte_max = 0;
            int t_ret = 0;
            int ack_needed = 0;

            memcpy(buffer, test_skip_list[i].val, test_skip_list[i].len);
            byte_max = test_skip_list[i].len;
            if (test_skip_list[i].must_be_last == 0 && sharp_end == 0) {
                /* add some padding to check that the end of frame is detected properly */
                memcpy(buffer + byte_max, extra_bytes, sizeof(extra_bytes));
                byte_max += sizeof(extra_bytes);
            }

            t_ret = parse_test_packet(qclient, (struct sockaddr*) & saddr, simulated_time,
                buffer, byte_max, test_skip_list[i].epoch, &ack_needed, &err, test_skip_list[i].mpath);

            if (t_ret != 0) {
                DBG_PRINTF("Parse frame <%s> fails, ret = %d\n", test_skip_list[i].name, t_ret);
                ret = t_ret;
            }
            else if ((ack_needed != 0 && test_skip_list[i].is_pure_ack != 0) ||
                (ack_needed == 0 && test_skip_list[i].is_pure_ack == 0)) {
                DBG_PRINTF("Parse frame <%s> fails, ack needed: %d, expected pure ack: %d\n",
                    test_skip_list[i].name, ack_needed, (int)test_skip_list[i].is_pure_ack);
                ret = -1;
            }
        }
    }

    /* Decode a series of packets with modified length */
    if (ret == 0) {
        ret = parse_frame_varint_test(qclient, (struct sockaddr*)&saddr, simulated_time,
            buffer, sizeof(buffer));
    }

    /* Decode a series of multipath packets without the multipath option */
    if (ret == 0) {
        ret = parse_frame_not_mpath_test(qclient, (struct sockaddr*)&saddr, simulated_time,
            buffer, sizeof(buffer));
    }

    /* Decode the frames that require an option, with that option not set */
    if (ret == 0) {
        ret = parse_frame_option_off_test(qclient, (struct sockaddr*)&saddr, simulated_time,
            buffer, sizeof(buffer));
    }

    /* Verify that 0rtt tests are properly implemented */
    if (ret == 0) {
        ret = parse_frame_0rtt_test(qclient, (struct sockaddr*)&saddr, simulated_time,
            buffer, sizeof(buffer));
    }

    /* Decode a series of known bad packets */
    for (size_t i = 0; ret == 0 && i < nb_test_frame_error_list; i++) {
        for (int sharp_end = 0; ret == 0 && sharp_end < 2; sharp_end++) {
            size_t byte_max = 0;
            int t_ret = 0;
            int ack_needed = 0;

            memcpy(buffer, test_frame_error_list[i].val, test_frame_error_list[i].len);
            byte_max = test_frame_error_list[i].len;
            if (test_frame_error_list[i].must_be_last == 0 && sharp_end == 0) {
                /* add some padding to check that the end of frame is detected properly */
                memcpy(buffer + byte_max, extra_bytes, sizeof(extra_bytes));
                byte_max += sizeof(extra_bytes);
            }

            t_ret = parse_test_packet(qclient, (struct sockaddr*) & saddr, simulated_time,
                buffer, byte_max, test_frame_error_list[i].epoch, &ack_needed, &err, test_frame_error_list[i].mpath);

            if (t_ret == 0) {
                DBG_PRINTF("Parse error frame <%s> does not fails, ret = %d\n", test_frame_error_list[i].name, t_ret);
                ret = -1;
            }
            else if (err != test_frame_error_list[i].expected_error) {
                DBG_PRINTF("Parse error frame <%s>, expected err %" PRIu64 " got %" PRIu64 "\n",
                    test_frame_error_list[i].name, test_frame_error_list[i].expected_error, err);
                ret = -1;
            }
        }
    }

    /* A CID of length 0 is also an error for an abandoned path ID, where a correct CID frame is ignored */
    if (ret == 0) {
        picoquic_cnx_t* cnx = picoquic_create_cnx(qclient, picoquic_null_connection_id, picoquic_null_connection_id,
            (struct sockaddr*)&saddr, simulated_time, 0, "test-sni", "test-alpn", 1);

        if (cnx == NULL) {
            DBG_PRINTF("%s", "Cannot create QUIC CNX context\n");
            ret = -1;
        }
        else {
            parse_test_packet_cnx_fix(cnx, simulated_time, 3, 1);
            /* Path ID 1 has no CID list and is lower than the next path ID: it counts as abandoned */
            cnx->next_path_id_in_lists = 2;
            if (picoquic_decode_frames(cnx, cnx->path[0], test_frame_type_path_new_cid_zero_length,
                sizeof(test_frame_type_path_new_cid_zero_length), NULL, picoquic_epoch_1rtt,
                NULL, NULL, 0, 0, NULL, simulated_time) == 0 ||
                cnx->local_error != PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR) {
                DBG_PRINTF("%s", "A CID of length 0 for an abandoned path ID is not refused.\n");
                ret = -1;
            }
            picoquic_delete_cnx(cnx);
        }
    }

    /* Do a minimal fuzz test */
    for (size_t i = 0; ret == 0 && i < 100; i++) {
        int ack_needed;
        size_t bytes_max = sizeof(buffer);
        size_t byte_index;

        /* Pick a frame at random and copy it at the beginning of the packet */
        uint64_t r;
        do {
            r = picoquic_test_uniform_random(&random_context, nb_test_skip_list);
        } while (test_skip_list[r].epoch != 3);

        memcpy(buffer, test_skip_list[r].val, test_skip_list[r].len);
        byte_index = test_skip_list[r].len;

        if (!test_skip_list[r].must_be_last) {
            uint64_t rr = picoquic_test_uniform_random(&random_context, 4);

            switch (rr) {
            case 0:
                memcpy(buffer + byte_index, test_frame_type_ack, sizeof(test_frame_type_ack));
                byte_index += sizeof(test_frame_type_ack);
                break;
            case 1:
                memcpy(buffer + byte_index, test_frame_type_stream_range_max, sizeof(test_frame_type_stream_range_max));
                byte_index += sizeof(test_frame_type_stream_range_max);
                break;
            case 2:
                memset(buffer + byte_index, 0, bytes_max - byte_index);
                byte_index = bytes_max;
                break;
            default:
                break;
            }
        }
        bytes_max = byte_index;

        if (test_skip_list[r].mpath == 0) {
            ret = parse_test_packet(qclient, (struct sockaddr*)&saddr, simulated_time,
                buffer, bytes_max, 3, &ack_needed, &err, test_skip_list[r].mpath);
        }
        if (ret != 0)
        {
            DBG_PRINTF("Skip packet <%d> fails, ret = %d\n", i, ret);
        } else {
            /* do the actual fuzz test */
            int suspended = debug_printf_reset(1);
            for (size_t j = 0; j < 100; j++) {
                skip_test_fuzz_packet(fuzz_buffer, buffer, bytes_max, &random_context);
                if (parse_test_packet(qclient, (struct sockaddr*) & saddr, simulated_time,
                    fuzz_buffer, bytes_max, 3, &ack_needed, &err, j%3) != 0) {
                    fuzz_fail++;
                }
                fuzz_count++;
            }
            (void)debug_printf_reset(suspended);
        }
    }

    if (ret == 0) {
        DBG_PRINTF("Fuzz skip test passes after %d trials, %d error detected\n",
            fuzz_count, fuzz_fail);
    }

    if (qclient != NULL) {
        picoquic_free(qclient);
    }

    return ret;
}

int frame_repeat_error_packet(picoquic_quic_t* qclient, struct sockaddr* saddr, uint64_t simulated_time,
    uint8_t* bytes, size_t bytes_max, int epoch, int mpath, parse_option_enum option_off, int expect_error)
{
    int ret = 0;
    picoquic_cnx_t* cnx = picoquic_create_cnx(qclient,
        picoquic_null_connection_id, picoquic_null_connection_id, saddr,
        simulated_time, 0, "test-sni", "test-alpn", 1);

    if (cnx == NULL) {
        DBG_PRINTF("%s", "Cannot create QUIC CNX context\n");
        ret = -1;
    }
    else {
        int do_not_detect_spurious = 0;
        int is_preemptive_needed = 0;
        int no_need_to_repeat = 0;
        int c_ret = 0;
        picoquic_packet_type_enum p_type;

        switch (epoch) {
        case picoquic_epoch_initial:
            p_type = picoquic_packet_initial;
            break;
        case picoquic_epoch_0rtt:
            p_type = picoquic_packet_0rtt_protected;
            break;
        case picoquic_epoch_handshake:
            p_type = picoquic_packet_handshake;
            break;
        default:
            p_type = picoquic_packet_1rtt_protected;
            break;
        }

        parse_test_packet_cnx_fix(cnx, simulated_time, epoch, mpath);
        parse_test_clear_option(cnx, option_off);

        c_ret = picoquic_check_frame_needs_repeat(cnx, bytes, bytes_max, p_type,
            &no_need_to_repeat, &do_not_detect_spurious, &is_preemptive_needed);
        
        if (expect_error && c_ret == 0 &&
            !no_need_to_repeat) {
            ret = -1;
        }

        if (!expect_error && c_ret != 0) {
            ret = -1;
        }

        picoquic_delete_cnx(cnx);
    }
    return ret;
}

int frames_repeat_test(void)
{
    int ret = 0;
    uint8_t buffer[PICOQUIC_MAX_PACKET_SIZE];
    uint64_t simulated_time = 0;
    picoquic_quic_t* qclient = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);
    struct sockaddr_in saddr = { 0 };

    if (qclient == NULL) {
        ret = -1;
    }
    else {
        /* Frames may be corrupted or injected when fuzzing, so also test with each option cleared */
        for (int option = parse_option_none; ret == 0 && option < parse_option_max; option++) {
            parse_option_enum option_off = (parse_option_enum)option;

            for (size_t i = 0; ret == 0 && i < nb_test_skip_list; i++) {
                size_t len = test_skip_list[i].len;
                uint64_t frame_type = 0;
                const uint8_t* type_byte = NULL;
                if ((type_byte = picoquic_frames_varint_decode(test_skip_list[i].val, test_skip_list[i].val + test_skip_list[i].len, &frame_type)) != NULL) {
                    memcpy(buffer, test_skip_list[i].val, len);
                    if (frame_repeat_error_packet(qclient, (struct sockaddr*)&saddr, simulated_time, buffer, len,
                        test_skip_list[i].epoch, test_skip_list[i].mpath, option_off, 0) != 0) {
                        DBG_PRINTF("Repeat check of frame <%s> fails, option %d off\n", test_skip_list[i].name, option);
                        ret = -1;
                    }
                    else if (len > 1 && !test_skip_list[i].is_pure_ack) {
                        switch (frame_type) {
                        case picoquic_frame_type_connection_close:
                        case picoquic_frame_type_application_close:
                        case picoquic_frame_type_new_token:
                        case picoquic_frame_type_bdp:
                            break;
                        default:
                            if (frame_repeat_error_packet(qclient, (struct sockaddr*)&saddr, simulated_time, buffer, len - 1,
                                test_skip_list[i].epoch, test_skip_list[i].mpath, option_off, 1) != 0) {
                                if (test_skip_list[i].nb_varints > 0) {
                                    /* Try again with shorter length */
                                    size_t type_len = type_byte - test_skip_list[i].val;
                                    if (frame_repeat_error_packet(qclient, (struct sockaddr*)&saddr, simulated_time, buffer, type_len,
                                        test_skip_list[i].epoch, test_skip_list[i].mpath, option_off, 1) != 0) {
                                        DBG_PRINTF("Repeat check of truncated <%s> fails, option %d off\n", test_skip_list[i].name, option);
                                        ret = -1;
                                    }
                                }
                                else {
                                    DBG_PRINTF("Repeat check of truncated <%s> fails, option %d off\n", test_skip_list[i].name, option);
                                    ret = -1;
                                }
                            }
                        }
                    }
                }
            }

            /* Feed the known-bad frames through the same path, to exercise the "parse error" branch of each picoquic_check_XXXX_needs_repeat function.
             * Some frame types are never content-checked by picoquic_check_frame_needs_repeat -- either because they are pure acks,
             * or because the "needs repeat" logic for that type does not parse the frame body. Skip those, as the truncation loop above does. */
            for (size_t i = 0; ret == 0 && i < nb_test_frame_error_list; i++) {
                size_t len = test_frame_error_list[i].len;
                uint64_t frame_type = 0;

                if (!test_frame_error_list[i].is_pure_ack &&
                    picoquic_frames_varint_decode(test_frame_error_list[i].val, test_frame_error_list[i].val + len, &frame_type) != NULL) {
                    switch (frame_type) {
                    case picoquic_frame_type_connection_close:
                    case picoquic_frame_type_application_close:
                    case picoquic_frame_type_new_token:
                    case picoquic_frame_type_bdp:
                    case picoquic_frame_type_max_streams_bidir:
                    case picoquic_frame_type_max_streams_unidir:
                        break;
                    default:
                        memcpy(buffer, test_frame_error_list[i].val, len);
                        if (frame_repeat_error_packet(qclient, (struct sockaddr*)&saddr, simulated_time, buffer, len,
                            test_frame_error_list[i].epoch, test_frame_error_list[i].mpath, option_off, 1) != 0) {
                            DBG_PRINTF("Repeat check of error frame <%s> fails, option %d off\n", test_frame_error_list[i].name, option);
                            ret = -1;
                        }
                        break;
                    }
                }
            }
        }
        picoquic_free(qclient);
    }
    return ret;
}

/* Use
* void picoquic_process_ack_of_frames(picoquic_cnx_t* cnx, picoquic_packet_t* p, 
*    int is_spurious, uint64_t current_time)
 */

void frame_init_test_packet(picoquic_packet_t* p, picoquic_cnx_t* cnx, int epoch, uint64_t simulated_time)
{
    memset(p, 0, sizeof(picoquic_packet_t));
    /* struct st_picoquic_packet_t* packet_next; */
    /* struct st_picoquic_packet_t* packet_previous; */
    p->send_path = cnx->path[0];
    p->sequence_number = 12345;
    p->send_time = simulated_time / 2;

    /*
    uint64_t delivered_prior;
    uint64_t delivered_time_prior;
    uint64_t delivered_sent_prior;
    uint64_t lost_prior;
    uint64_t inflight_prior;
    size_t data_repeat_frame;
    size_t data_repeat_index;
    */

    /*
    uint64_t data_repeat_priority;
    uint64_t data_repeat_stream_id;
    uint64_t data_repeat_stream_offset;
    size_t data_repeat_stream_data_length;
    */

    /*
    unsigned int is_evaluated : 1;
    unsigned int is_ack_eliciting : 1;
    unsigned int is_mtu_probe : 1;
    unsigned int is_multipath_probe : 1;
    unsigned int is_ack_trap : 1;
    unsigned int delivered_app_limited : 1;
    unsigned int is_preemptive_repeat : 1;
    unsigned int was_preemptively_repeated : 1;
    unsigned int is_queued_to_path : 1;
    unsigned int is_queued_for_retransmit : 1;
    unsigned int is_queued_for_spurious_detection : 1;
    unsigned int is_queued_for_data_repeat : 1;
    */
    p->checksum_overhead = 16;
        switch (epoch) {
        case picoquic_epoch_initial:
            p->ptype = picoquic_packet_initial;
            p->pc = picoquic_packet_context_initial;
            break;
        case picoquic_epoch_0rtt:
            p->ptype = picoquic_packet_0rtt_protected;
            p->pc = picoquic_packet_context_application;
            break;
        case picoquic_epoch_handshake:
            p->ptype = picoquic_packet_handshake;
            p->pc = picoquic_packet_context_handshake;
            break;
        default:
            p->ptype = picoquic_packet_1rtt_protected;
            p->pc = picoquic_packet_context_application;
            break;
        }
    if (p->ptype == picoquic_packet_1rtt_protected) {
        p->offset = 1 + 8 + 4;
    }
    else {
        p->offset = 1 + 1 + 8 + 1 + 8 + 2 + 4;
    }
}

int frame_ackack_error_packet(picoquic_quic_t* qclient, struct sockaddr* saddr, uint64_t simulated_time,
    picoquic_packet_t* p, size_t i, int v, int epoch, int mpath, parse_option_enum option_off, int * disconnected)
{
    int ret = 0;
    picoquic_cnx_t* cnx = picoquic_create_cnx(qclient,
        picoquic_null_connection_id, picoquic_null_connection_id, saddr,
        simulated_time, 0, "test-sni", "test-alpn", 1);

    if (cnx == NULL) {
        DBG_PRINTF("%s", "Cannot create QUIC CNX context\n");
        ret = -1;
    }
    else {
        int is_spurious = 0;
        size_t len;
        picoquic_state_enum previous_state;

        parse_test_packet_cnx_fix(cnx, simulated_time, epoch, mpath);
        parse_test_clear_option(cnx, option_off);
        frame_init_test_packet(p, cnx, epoch, simulated_time);
        len = create_test_varint_frame(p->bytes + p->offset, PICOQUIC_MAX_PACKET_SIZE, i, v);
        p->length = p->offset + len;

        previous_state = cnx->cnx_state;
        picoquic_process_ack_of_frames(cnx, p, is_spurious);
        *disconnected = (cnx->cnx_state != previous_state);

        picoquic_delete_cnx(cnx);
    }
    return ret;
}

int frames_ackack_error_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* qclient = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);
    struct sockaddr_in saddr = { 0 };
    picoquic_packet_t p;
    int nb_trials = 0;
    int nb_disconnected = 0;

    if (qclient == NULL) {
        ret = -1;
    }
    else {
        /* Frames may be corrupted or injected when fuzzing, so also test with each option cleared */
        for (int option = parse_option_none; ret == 0 && option < parse_option_max; option++) {
            for (size_t i = 0; ret == 0 && i < nb_test_skip_list; i++) {
                for (int v = 1; v <= test_skip_list[i].nb_varints; v++) {
                    int disconnected = 0;

                    frame_ackack_error_packet(qclient, (struct sockaddr*)&saddr, simulated_time, &p, i, v,
                        test_skip_list[i].epoch, test_skip_list[i].mpath, (parse_option_enum)option, &disconnected);
                    nb_trials++;
                    nb_disconnected += disconnected;
                }
            }
        }
        picoquic_free(qclient);
    }
    DBG_PRINTF("%d ackack trials, %d disconnections", nb_trials, nb_disconnected);

    return ret;
}

int frame_ackof_error_packet(picoquic_quic_t* qclient, struct sockaddr* saddr, uint64_t simulated_time,
    picoquic_packet_t* p, const uint8_t* bytes, size_t len, int epoch, int mpath, parse_option_enum option_off, int* disconnected)
{
    int ret = 0;
    picoquic_cnx_t* cnx = picoquic_create_cnx(qclient,
        picoquic_null_connection_id, picoquic_null_connection_id, saddr,
        simulated_time, 0, "test-sni", "test-alpn", 1);

    if (cnx == NULL) {
        DBG_PRINTF("%s", "Cannot create QUIC CNX context\n");
        ret = -1;
    }
    else {
        int is_spurious = 0;
        picoquic_state_enum previous_state;

        parse_test_packet_cnx_fix(cnx, simulated_time, epoch, mpath);
        parse_test_clear_option(cnx, option_off);
        frame_init_test_packet(p, cnx, epoch, simulated_time);
        memcpy(p->bytes + p->offset, bytes, len);
        p->length = p->offset + len;

        previous_state = cnx->cnx_state;
        picoquic_process_ack_of_frames(cnx, p, is_spurious);
        *disconnected = (cnx->cnx_state != previous_state);

        picoquic_delete_cnx(cnx);
    }
    return ret;
}

/* Feed complete, truncated (good frame minus one byte) and malformed frames directly to
 * picoquic_process_ack_of_frames, to exercise the "parse error" branch of each
 * picoquic_process_ack_of_XXXX_frame function. The function is void, so the only
 * observable outcomes are that it does not crash and does not spuriously change
 * the connection state. */
int frames_ackof_error_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* qclient = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);
    struct sockaddr_in saddr = { 0 };
    picoquic_packet_t p;
    int nb_trials = 0;
    int nb_disconnected = 0;

    if (qclient == NULL) {
        ret = -1;
    }
    else {
        /* Frames may be corrupted or injected when fuzzing, so also test with each option cleared */
        for (int option = parse_option_none; ret == 0 && option < parse_option_max; option++) {
            parse_option_enum option_off = (parse_option_enum)option;

            for (size_t i = 0; ret == 0 && i < nb_test_skip_list; i++) {
                int disconnected = 0;
                /* Full frame, as injected by a fuzzer when the option is not negotiated */
                if (frame_ackof_error_packet(qclient, (struct sockaddr*)&saddr, simulated_time, &p,
                    test_skip_list[i].val, test_skip_list[i].len,
                    test_skip_list[i].epoch, test_skip_list[i].mpath, option_off, &disconnected) != 0) {
                    ret = -1;
                }
                nb_trials++;
                nb_disconnected += disconnected;
                if (ret == 0 && test_skip_list[i].len > 1 && !test_skip_list[i].is_pure_ack) {
                    disconnected = 0;
                    if (frame_ackof_error_packet(qclient, (struct sockaddr*)&saddr, simulated_time, &p,
                        test_skip_list[i].val, test_skip_list[i].len - 1,
                        test_skip_list[i].epoch, test_skip_list[i].mpath, option_off, &disconnected) != 0) {
                        ret = -1;
                    }
                    nb_trials++;
                    nb_disconnected += disconnected;
                }
            }
            for (size_t i = 0; ret == 0 && i < nb_test_frame_error_list; i++) {
                int disconnected = 0;
                if (frame_ackof_error_packet(qclient, (struct sockaddr*)&saddr, simulated_time, &p,
                    test_frame_error_list[i].val, test_frame_error_list[i].len,
                    test_frame_error_list[i].epoch, test_frame_error_list[i].mpath, option_off, &disconnected) != 0) {
                    ret = -1;
                }
                nb_trials++;
                nb_disconnected += disconnected;
            }
        }
        picoquic_free(qclient);
    }
    DBG_PRINTF("%d ackof trials, %d disconnections", nb_trials, nb_disconnected);

    return ret;
}

int picoquic_check_reset_stream_at_needs_repeat(picoquic_cnx_t* cnx, const uint8_t* bytes, size_t bytes_size, int* no_need_to_repeat);

/* picoquic_check_reset_stream_at_needs_repeat has a "stream found" branch that only
 * a stream created and reset locally can reach -- check that it correctly distinguishes
 * a not-yet-acked reset, an already-acked reset, and a reset re-sent with a different
 * reliable_size (which makes the older repeat request obsolete). */
int reset_stream_at_needs_repeat_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* qclient = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);
    struct sockaddr_in saddr = { 0 };

    if (qclient == NULL) {
        ret = -1;
    }
    else {
        picoquic_cnx_t* cnx = picoquic_create_cnx(qclient,
            picoquic_null_connection_id, picoquic_null_connection_id, (struct sockaddr*)&saddr,
            simulated_time, 0, "test-sni", "test-alpn", 1);

        if (cnx == NULL) {
            ret = -1;
        }
        else {
            picoquic_stream_head_t* stream = picoquic_create_stream(cnx, 17);

            if (stream == NULL) {
                ret = -1;
            }
            else {
                int no_need_to_repeat = 0;

                /* Stream found, reliable_size matches the frame, reset not yet acked: must still be repeated. */
                stream->reliable_size = 13;
                stream->reset_acked = 0;
                if (picoquic_check_reset_stream_at_needs_repeat(cnx, test_frame_reset_stream_at,
                    sizeof(test_frame_reset_stream_at), &no_need_to_repeat) != 0 ||
                    no_need_to_repeat != 0) {
                    ret = -1;
                }

                /* Stream found, reliable_size matches, reset already acked by the peer: no need to repeat. */
                if (ret == 0) {
                    stream->reset_acked = 1;
                    no_need_to_repeat = 0;
                    if (picoquic_check_reset_stream_at_needs_repeat(cnx, test_frame_reset_stream_at,
                        sizeof(test_frame_reset_stream_at), &no_need_to_repeat) != 0 ||
                        no_need_to_repeat != 1) {
                        ret = -1;
                    }
                }

                /* Stream found, but reset again since with a different reliable_size: the old
                 * repeat request is obsolete. */
                if (ret == 0) {
                    stream->reliable_size = 5;
                    stream->reset_acked = 0;
                    no_need_to_repeat = 0;
                    if (picoquic_check_reset_stream_at_needs_repeat(cnx, test_frame_reset_stream_at,
                        sizeof(test_frame_reset_stream_at), &no_need_to_repeat) != 0 ||
                        no_need_to_repeat != 1) {
                        ret = -1;
                    }
                }
            }
            picoquic_delete_cnx(cnx);
        }
        picoquic_free(qclient);
    }
    return ret;
}

int picoquic_process_ack_of_reset_stream_at_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, size_t bytes_size, size_t* consumed);

/* picoquic_process_ack_of_reset_stream_at_frame only deletes the stream if it is fully
 * consumed (consumed_offset >= reliable_size); a freshly created stream, whose
 * consumed_offset is still 0, exercises the "keep it open" branch instead. */
int process_ack_of_reset_stream_at_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* qclient = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);
    struct sockaddr_in saddr = { 0 };

    if (qclient == NULL) {
        ret = -1;
    }
    else {
        picoquic_cnx_t* cnx = picoquic_create_cnx(qclient,
            picoquic_null_connection_id, picoquic_null_connection_id, (struct sockaddr*)&saddr,
            simulated_time, 0, "test-sni", "test-alpn", 1);

        if (cnx == NULL) {
            ret = -1;
        }
        else {
            picoquic_stream_head_t* stream = picoquic_create_stream(cnx, 17);

            if (stream == NULL) {
                ret = -1;
            }
            else {
                size_t consumed = 0;

                stream->reliable_size = 13;
                stream->reset_acked = 0;

                if (picoquic_process_ack_of_reset_stream_at_frame(cnx, test_frame_reset_stream_at,
                    sizeof(test_frame_reset_stream_at), &consumed) != 0 ||
                    consumed != sizeof(test_frame_reset_stream_at) ||
                    !stream->reset_acked ||
                    picoquic_find_stream(cnx, 17) != stream) {
                    ret = -1;
                }
            }
            picoquic_delete_cnx(cnx);
        }
        picoquic_free(qclient);
    }
    return ret;
}

int picoquic_check_stop_sending_needs_repeat(picoquic_cnx_t* cnx, const uint8_t* bytes, size_t bytes_size, int* no_need_to_repeat);

/* picoquic_check_stop_sending_needs_repeat has a "stream closed by peer" branch, reached
 * when fin_received or reset_received is set, that a fresh test stream never exercised. */
int stop_sending_needs_repeat_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* qclient = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);
    struct sockaddr_in saddr = { 0 };

    if (qclient == NULL) {
        ret = -1;
    }
    else {
        picoquic_cnx_t* cnx = picoquic_create_cnx(qclient,
            picoquic_null_connection_id, picoquic_null_connection_id, (struct sockaddr*)&saddr,
            simulated_time, 0, "test-sni", "test-alpn", 1);

        if (cnx == NULL) {
            ret = -1;
        }
        else {
            picoquic_stream_head_t* stream = picoquic_create_stream(cnx, 17);

            if (stream == NULL) {
                ret = -1;
            }
            else {
                int no_need_to_repeat = 0;

                /* Peer sent all its data (fin_received): no point repeating stop sending. */
                stream->fin_received = 1;
                if (picoquic_check_stop_sending_needs_repeat(cnx, test_frame_type_stop_sending,
                    sizeof(test_frame_type_stop_sending), &no_need_to_repeat) != 0 ||
                    no_need_to_repeat != 1) {
                    ret = -1;
                }

                /* Peer reset the stream (reset_received): same conclusion. */
                if (ret == 0) {
                    stream->fin_received = 0;
                    stream->reset_received = 1;
                    no_need_to_repeat = 0;
                    if (picoquic_check_stop_sending_needs_repeat(cnx, test_frame_type_stop_sending,
                        sizeof(test_frame_type_stop_sending), &no_need_to_repeat) != 0 ||
                        no_need_to_repeat != 1) {
                        ret = -1;
                    }
                }
            }
            picoquic_delete_cnx(cnx);
        }
        picoquic_free(qclient);
    }
    return ret;
}

/* Only the last ACK_FREQUENCY frame sent is repeated if lost; older ones are obsolete. */
int ack_frequency_needs_repeat_test(void)
{
    int ret = 0;
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = NULL;

    if (picoquic_test_set_minimal_cnx(&quic, &cnx) != 0) {
        ret = -1;
    }
    else {
        cnx->ack_frequency_sequence_local = 5;
    }

    for (uint64_t seq = 4; ret == 0 && seq <= 5; seq++) {
        uint8_t frame[32];
        uint8_t* bytes = frame;
        uint8_t* bytes_max = frame + sizeof(frame);
        int no_need_to_repeat = 0;
        int do_not_detect_spurious = 0;
        int is_preemptive_needed = 0;

        /* Type, sequence, ack eliciting threshold, max ack delay, reordering threshold */
        if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, picoquic_frame_type_ack_frequency)) == NULL ||
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, seq)) == NULL ||
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, 4)) == NULL ||
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, 25000)) == NULL ||
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, 1)) == NULL) {
            ret = -1;
        }
        else if (picoquic_check_frame_needs_repeat(cnx, frame, bytes - frame, picoquic_packet_1rtt_protected,
            &no_need_to_repeat, &do_not_detect_spurious, &is_preemptive_needed) != 0 ||
            no_need_to_repeat != (seq != cnx->ack_frequency_sequence_local)) {
            DBG_PRINTF("ACK_FREQUENCY seq %" PRIu64 ", last sent %" PRIu64 ": no need to repeat is %d",
                seq, cnx->ack_frequency_sequence_local, no_need_to_repeat);
            ret = -1;
        }
    }

    if (cnx != NULL) {
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/* A CRYPTO frame may only take ownership of the packet buffer if nothing but padding follows it */
typedef struct st_crypto_is_last_case_t {
    const char* name;
    uint8_t trailer[4];
    size_t trailer_length;
    unsigned int expect_taken;
} crypto_is_last_case_t;

static const crypto_is_last_case_t crypto_is_last_cases[] = {
    { "last_in_packet", { 0 }, 0, 1 },
    { "followed_by_padding", { 0, 0, 0 }, 3, 1 },
    { "followed_by_ping", { picoquic_frame_type_ping }, 1, 0 },
    { "followed_by_padding_ping", { 0, 0, picoquic_frame_type_ping }, 3, 0 }
};

static const size_t nb_crypto_is_last_cases = sizeof(crypto_is_last_cases) / sizeof(crypto_is_last_case_t);

int crypto_hs_is_last_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    struct sockaddr_in saddr = { 0 };
    const uint8_t crypto_frame[] = { picoquic_frame_type_crypto_hs, 0, 10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    picoquic_quic_t* qclient = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);

    if (qclient == NULL) {
        ret = -1;
    }

    for (size_t i = 0; ret == 0 && i < nb_crypto_is_last_cases; i++) {
        const crypto_is_last_case_t* c = &crypto_is_last_cases[i];
        picoquic_cnx_t* cnx = picoquic_create_cnx(qclient,
            picoquic_null_connection_id, picoquic_null_connection_id, (struct sockaddr*)&saddr,
            simulated_time, 0, "test-sni", "test-alpn", 1);
        picoquic_stream_data_node_t* received_data = picoquic_stream_data_node_alloc(qclient);

        if (cnx == NULL || received_data == NULL) {
            ret = -1;
        }
        else {
            /* The frames sit in the node's own buffer, as on the receive path */
            size_t length = sizeof(crypto_frame) + c->trailer_length;
            const uint8_t* bytes_next;

            memcpy(received_data->data, crypto_frame, sizeof(crypto_frame));
            memcpy(received_data->data + sizeof(crypto_frame), c->trailer, c->trailer_length);
            received_data->bytes = NULL;
            qclient->input_segment_node_taken = 0;

            bytes_next = picoquic_decode_crypto_hs_frame(cnx, received_data->data, received_data->data + length,
                received_data, picoquic_epoch_initial);

            if (bytes_next != received_data->data + sizeof(crypto_frame)) {
                DBG_PRINTF("crypto is_last <%s>: decode failed", c->name);
                ret = -1;
            }
            else if (qclient->input_segment_node_taken != c->expect_taken) {
                DBG_PRINTF("crypto is_last <%s>: node taken = %d, expected %d", c->name,
                    (int)qclient->input_segment_node_taken, (int)c->expect_taken);
                ret = -1;
            }
        }
        if (received_data != NULL && qclient->input_segment_node_taken == 0) {
            picoquic_stream_data_node_recycle(received_data);
        }
        qclient->input_segment_node_taken = 0;
        if (cnx != NULL) {
            picoquic_delete_cnx(cnx);
        }
    }

    if (qclient != NULL) {
        picoquic_free(qclient);
    }

    return ret;
}

/* A late ack of an OBSERVED_ADDRESS frame referencing a delete path must
* be consumed safely instead of dereferencing the now-absent path. */
int observed_address_ack_after_path_deleted_test(void)
{
    int ret = 0;
    /* OBSERVED_ADDRESS(v4) frame bytes, type already skipped: sequence(varint) + addr(4) + port(2). */
    uint8_t bytes[] = {
        0x80, 
        (uint8_t)((picoquic_frame_type_observed_address_v4>>16)&0xff),
        (uint8_t)((picoquic_frame_type_observed_address_v4 >> 8) & 0xff),
        (uint8_t)(picoquic_frame_type_observed_address_v4 & 0xff),
        1, 10, 0, 0, 1, 0x1F, 0x90 };
    size_t consumed = 0;
    int process_ret = picoquic_process_ack_of_observed_address_frame(NULL, bytes, sizeof(bytes),
        picoquic_frame_type_observed_address_v4, 4, &consumed);

    if (process_ret != 0) {
        DBG_PRINTF("Ack of observed address frame with a deleted path returned %d", process_ret);
        ret = -1;
    }
    else if (consumed != sizeof(bytes)) {
        DBG_PRINTF("Ack of observed address frame consumed %d bytes, expected %d",
            (int)consumed, (int)sizeof(bytes));
        ret = -1;
    }

    return ret;
}

picoquic_cnx_t * frames_format_test_get_cnx(picoquic_quic_t * qclient, struct sockaddr * saddr, picoquic_epoch_enum epoch, uint64_t simulated_time, int mpath)
{
    picoquic_cnx_t* cnx = picoquic_create_cnx(qclient,
        picoquic_null_connection_id, picoquic_null_connection_id, saddr,
        simulated_time, 0, "test-sni", "test-alpn", 1);

    if (cnx == NULL) {
        DBG_PRINTF("%s", "Cannot create QUIC CNX context\n");
    }
    else {
        parse_test_packet_cnx_fix(cnx, simulated_time, epoch, mpath);
    }
    return cnx;
}

/* Several public stream-mutation APIs share the same "stream not found" error path:
 * picoquic_find_stream returns NULL, and the function returns PICOQUIC_ERROR_INVALID_STREAM_ID
 * without touching anything else. None of them were ever exercised with a stream_id that
 * does not exist on the connection -- check them all in one pass. */
int stream_invalid_id_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* qclient = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);
    struct sockaddr_in saddr = { 0 };

    if (qclient == NULL) {
        ret = -1;
    }
    else {
        picoquic_cnx_t* cnx = frames_format_test_get_cnx(qclient, (struct sockaddr*)&saddr, picoquic_epoch_1rtt, simulated_time, 0);

        if (cnx == NULL) {
            ret = -1;
        }
        else {
            uint64_t stream_id = 4000; /* never created on this connection */

            if (picoquic_set_app_flow_control(cnx, stream_id, 1) != PICOQUIC_ERROR_INVALID_STREAM_ID) {
                ret = -1;
            }
            if (ret == 0 && picoquic_open_flow_control(cnx, stream_id, 1000) != PICOQUIC_ERROR_INVALID_STREAM_ID) {
                ret = -1;
            }
            if (ret == 0 && picoquic_reset_stream_at(cnx, stream_id, 0, 0) != PICOQUIC_ERROR_INVALID_STREAM_ID) {
                ret = -1;
            }
            if (ret == 0 && picoquic_stop_sending(cnx, stream_id, 0) != PICOQUIC_ERROR_INVALID_STREAM_ID) {
                ret = -1;
            }
            if (ret == 0 && picoquic_discard_stream(cnx, stream_id, 0) != PICOQUIC_ERROR_INVALID_STREAM_ID) {
                ret = -1;
            }
#ifdef PICOQUIC_WITH_DIRECT_RECEIVE
            if (ret == 0 && picoquic_mark_direct_receive_stream(cnx, stream_id, NULL, NULL) != PICOQUIC_ERROR_INVALID_STREAM_ID) {
                ret = -1;
            }
#endif
            picoquic_delete_cnx(cnx);
        }
        picoquic_free(qclient);
    }
    return ret;
}

static int stream_never_called_apis_test_cb(picoquic_cnx_t* UNUSED(cnx), uint64_t UNUSED(stream_id),
    uint8_t* UNUSED(bytes), size_t UNUSED(length),
    picoquic_call_back_event_t UNUSED(fin_or_event), void* UNUSED(callback_ctx), void* UNUSED(v_stream_ctx))
{
    return 0;
}

/* picoquic_mark_active_stream_v2, picoquic_set_default_priority and
 * picoquic_mark_high_priority_stream are never called anywhere in the test suite.
 * The latter is also the only function that ever sets cnx->high_priority_stream_id,
 * so exercising it incidentally covers the stream lookup guarded by that field
 * in the packet-preparation scheduler. */
int stream_never_called_apis_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* qclient = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);
    struct sockaddr_in saddr = { 0 };

    if (qclient == NULL) {
        ret = -1;
    }
    else {
        picoquic_cnx_t* cnx = frames_format_test_get_cnx(qclient, (struct sockaddr*)&saddr, picoquic_epoch_1rtt, simulated_time, 0);

        if (cnx == NULL) {
            ret = -1;
        }
        else {
            uint8_t default_priority_before = cnx->quic->default_stream_priority;
            uint8_t new_default_priority = (uint8_t)(default_priority_before + 1);

            picoquic_set_default_priority(cnx->quic, new_default_priority);
            if (cnx->quic->default_stream_priority != new_default_priority) {
                ret = -1;
            }

            if (ret == 0) {
                picoquic_stream_head_t* stream;
                cnx->callback_fn = stream_never_called_apis_test_cb;
                cnx->callback_ctx = NULL;
                if (picoquic_mark_active_stream_v2(cnx, 4004, 1) != 0 ||
                    (stream = picoquic_find_stream(cnx, 4004)) == NULL ||
                    !stream->is_active) {
                    ret = -1;
                }
            }

            if (ret == 0) {
                if (picoquic_mark_high_priority_stream(cnx, 4008, 1) != 0 ||
                    cnx->high_priority_stream_id != 4008) {
                    ret = -1;
                }
                else if (picoquic_mark_high_priority_stream(cnx, 4008, 0) != 0 ||
                    cnx->high_priority_stream_id != UINT64_MAX) {
                    ret = -1;
                }
            }
            picoquic_delete_cnx(cnx);
        }
        picoquic_free(qclient);
    }
    return ret;
}

/* picoquic_queue_paths_blocked_frame and picoquic_queue_path_cid_blocked_frame are not
 * called from any production code path yet -- the trigger logic for when to send these
 * multipath frames is a separate design question. Exercise them directly here so the
 * formatting and queuing code itself is covered. */
int queue_multipath_blocked_frames_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* qclient = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);
    struct sockaddr_in saddr = { 0 };

    if (qclient == NULL) {
        ret = -1;
    }
    else {
        picoquic_cnx_t* cnx = frames_format_test_get_cnx(qclient, (struct sockaddr*)&saddr, picoquic_epoch_1rtt, simulated_time, 1);

        if (cnx == NULL) {
            ret = -1;
        }
        else {
            if (picoquic_queue_paths_blocked_frame(cnx) != 0 || cnx->first_misc_frame == NULL) {
                ret = -1;
            }

            if (ret == 0) {
                picoquic_path_t* path_x = cnx->path[0];
                if (picoquic_queue_path_cid_blocked_frame(path_x) != 0 ||
                    !path_x->sending_path_cid_blocked_frame) {
                    ret = -1;
                }
            }

            if (ret == 0 && picoquic_queue_max_path_id_frame(cnx) != 0) {
                ret = -1;
            }
            picoquic_delete_cnx(cnx);
        }
        picoquic_free(qclient);
    }
    return ret;
}

const uint8_t* picoquic_skip_immediate_ack_frame(const uint8_t* bytes, const uint8_t* bytes_max);

/* picoquic_skip_immediate_ack_frame is a one-line pass-through (the frame carries no
 * payload beyond its type), but it was never actually reached by picoquic_skip_frame in
 * the test suite. Call it directly so the line is exercised regardless of dispatch. */
int skip_immediate_ack_frame_test(void)
{
    int ret = 0;
    uint8_t buffer[1] = { picoquic_frame_type_immediate_ack };
    const uint8_t* bytes_after = picoquic_skip_immediate_ack_frame(buffer, buffer + sizeof(buffer));

    if (bytes_after != buffer) {
        ret = -1;
    }
    return ret;
}

static size_t quicctx_never_called_apis_test_alpn_select(picoquic_quic_t* UNUSED(quic), ptls_iovec_t* UNUSED(list), size_t UNUSED(count))
{
    return 0;
}

int picoquic_register_net_id(picoquic_quic_t* quic, picoquic_cnx_t* cnx, picoquic_path_t* path_x);

/* Several small quicctx.c getters/setters (and picoquic_refresh_path_connection_id, whose own
 * wrapper logic around the well-tested picoquic_renew_path_connection_id was never itself
 * exercised) are never called anywhere in the test suite. Exercise them all in one pass. */
int quicctx_never_called_apis_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* qclient = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);
    struct sockaddr_in saddr = { 0 };

    if (qclient == NULL) {
        ret = -1;
    }
    else {
        picoquic_cnx_t* cnx = frames_format_test_get_cnx(qclient, (struct sockaddr*)&saddr, picoquic_epoch_1rtt, simulated_time, 0);

        if (cnx == NULL) {
            ret = -1;
        }
        else {
            uint64_t local_reason, remote_reason, local_app_reason, remote_app_reason;
            int dummy_ctx = 0;

            picoquic_default_quality_update(qclient, 100, 200);
            if (qclient->pacing_rate_update_delta != 100 || qclient->rtt_update_delta != 200) {
                ret = -1;
            }

            if (ret == 0) {
                picoquic_set_default_datagram_priority(qclient, 7);
                if (qclient->default_datagram_priority != 7) {
                    ret = -1;
                }
            }

            if (ret == 0) {
                qclient->cnx_in_progress = cnx;
                if (picoquic_get_cnx_in_progress(qclient) != cnx) {
                    ret = -1;
                }
                qclient->cnx_in_progress = NULL;
            }

            if (ret == 0) {
                picoquic_set_alpn_select_fn(qclient, quicctx_never_called_apis_test_alpn_select);
                if (qclient->alpn_select_fn != quicctx_never_called_apis_test_alpn_select) {
                    ret = -1;
                }
            }

            if (ret == 0) {
                cnx->local_error = 1;
                cnx->remote_error = 2;
                cnx->application_error = 3;
                cnx->remote_application_error = 4;
                picoquic_get_close_reasons(cnx, &local_reason, &remote_reason, &local_app_reason, &remote_app_reason);
                if (local_reason != 1 || remote_reason != 2 || local_app_reason != 3 || remote_app_reason != 4) {
                    ret = -1;
                }
            }

            if (ret == 0) {
                picoquic_set_rejected_version(cnx, 0x1a2a3a4a);
                if (cnx->desired_version != 0x1a2a3a4a || !cnx->do_version_negotiation) {
                    ret = -1;
                }
            }

            if (ret == 0) {
                if (picoquic_set_app_path_ctx(cnx, cnx->path[0]->unique_path_id, &dummy_ctx) != 0 ||
                    cnx->path[0]->app_path_ctx != &dummy_ctx) {
                    ret = -1;
                }
            }

            if (ret == 0) {
                picoquic_path_t* path_x = cnx->path[0];
                path_x->observed_addr_acked = 1;
                path_x->first_tuple->nb_observed_repeat = 3;
                picoquic_update_peer_addr(path_x, (struct sockaddr*)&saddr);
                if (path_x->observed_addr_acked != 0 || path_x->first_tuple->nb_observed_repeat != 0) {
                    ret = -1;
                }
            }

            if (ret == 0) {
                /* No stashed alternate CID is available on a freshly created connection, so this
                 * exercises the wrapper's own lookup/dispatch without needing extra state. */
                (void)picoquic_refresh_path_connection_id(cnx, cnx->path[0]->unique_path_id);
            }

            if (ret == 0) {
                /* picoquic_notify_destination_unreachable_by_cnxid: with an empty cnxid, it looks
                 * the connection up by net address and forwards to picoquic_set_path_challenge. */
                picoquic_connection_id_t empty_cid = picoquic_null_connection_id;

                (void)picoquic_register_net_id(qclient, cnx, cnx->path[0]);
                picoquic_notify_destination_unreachable_by_cnxid(qclient, &empty_cid, simulated_time,
                    (struct sockaddr*)&saddr, NULL, 0, 0);
                if (!cnx->path[0]->first_tuple->challenge_required) {
                    ret = -1;
                }
            }

            if (ret == 0) {
                /* picoquic_delete_issued_ticket is only reached when the ticket store evicts its
                 * oldest entry because the connection limit is exceeded. */
                if (picoquic_remember_issued_ticket(qclient, 1, simulated_time, 1000, NULL, 0) != 0) {
                    ret = -1;
                }
                else {
                    qclient->max_number_connections = 0;
                    if (picoquic_remember_issued_ticket(qclient, 2, simulated_time, 1000, NULL, 0) != 0 ||
                        qclient->table_issued_tickets_nb != 1) {
                        ret = -1;
                    }
                }
            }

            picoquic_delete_cnx(cnx);
        }
        picoquic_free(qclient);
    }
    return ret;
}


/* Sweep buffer sizes 0..needed so every chained bounds check gets its own failing size, not just one. */
#define FRAME_FORMAT_TEST(format_func, ...)                                                            \
    if (ret == 0) {                                                                                     \
        for (test_max = 0; test_max <= PICOQUIC_MAX_PACKET_SIZE; test_max++) {                           \
            bytes_max = buffer + test_max;                                                               \
            bytes = buffer;                                                                              \
            more_data = 0;                                                                               \
            is_pure_ack = 0;                                                                             \
            bytes = format_func(__VA_ARGS__);                                                            \
            if (bytes == NULL) {                                                                          \
                DBG_PRINTF("FRAME_FORMAT_TEST %s: bytes==NULL at test_max=%zu", #format_func, test_max);  \
                ret = -1;                                                                                 \
                break;                                                                                    \
            }                                                                                             \
            else if (bytes != buffer) {                                                                   \
                /* Frame was formatted: every smaller size up to here was correctly rejected. */           \
                break;                                                                                     \
            }                                                                                              \
            else if (!more_data) {                                                                         \
                DBG_PRINTF("FRAME_FORMAT_TEST %s: !more_data at test_max=%zu", #format_func, test_max);    \
                ret = -1;                                                                                  \
                break;                                                                                     \
            }                                                                                               \
        }                                                                                                   \
        if (ret == 0 && (bytes == buffer || test_max == 0)) {                                               \
            DBG_PRINTF("FRAME_FORMAT_TEST %s: never succeeded, test_max=%zu", #format_func, test_max);     \
            ret = -1;                                                                                       \
        }                                                                                                    \
    }

/* Declarations of format functions that are not already public. */
uint8_t* picoquic_format_retire_connection_id_frame(uint8_t* bytes, uint8_t* bytes_max, int* more_data, int* is_pure_ack,
    int is_mp, uint64_t unique_path_id, uint64_t sequence);
uint8_t* picoquic_format_new_token_frame(uint8_t* bytes, uint8_t* bytes_max, int* more_data, int* is_pure_ack,
    uint8_t* token, size_t token_length);
uint8_t* picoquic_format_data_blocked_frame(picoquic_cnx_t* cnx, uint8_t* bytes,
    uint8_t* bytes_max, int* more_data, int* is_pure_ack);
uint8_t* picoquic_format_stream_data_blocked_frame(uint8_t* bytes,
    uint8_t* bytes_max, int* more_data, int* is_pure_ack, picoquic_stream_head_t* stream);
uint8_t* picoquic_format_stream_blocked_frame(picoquic_cnx_t* cnx, uint8_t* bytes,
    uint8_t* bytes_max, int* more_data, int* is_pure_ack, picoquic_stream_head_t* stream);
uint8_t* picoquic_format_datagram_frame(uint8_t* bytes, uint8_t* bytes_max, int* more_data, int* is_pure_ack, size_t length, const uint8_t* src);
uint8_t* picoquic_format_path_available_or_backup_frame(
    uint8_t* bytes, const uint8_t* bytes_max, uint64_t frame_type,
    uint64_t path_id, uint64_t sequence, int * more_data);
uint8_t* picoquic_format_paths_blocked_frame(
    uint8_t* bytes, const uint8_t* bytes_max, uint64_t max_path_id, int* more_data);
uint8_t* picoquic_format_path_cid_blocked_frame(
    uint8_t* bytes, const uint8_t* bytes_max, uint64_t max_path_id, uint64_t next_sequence_number, int* more_data);
int picoquic_flow_control_check_stream_offset(picoquic_cnx_t* cnx, picoquic_stream_head_t* stream,
    uint64_t new_fin_offset);
void picoquic_signal_stream_reset(picoquic_cnx_t* cnx, picoquic_stream_head_t* stream);

int frames_format_test(void)
{
    int ret = 0;
    uint8_t buffer[PICOQUIC_MAX_PACKET_SIZE];
    uint8_t data[] = { 0xaa, 0xaa };
    uint8_t* bytes = NULL;
    uint8_t* bytes_max;
    int more_data;
    uint64_t current_time = 0;
    int is_pure_ack = 0;
    picoquic_stream_head_t* stream = NULL;
    size_t test_max;
    uint64_t simulated_time = 0;
    picoquic_quic_t* qclient = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);
    struct sockaddr_in saddr = { 0 };
    uint8_t addr_bytes[4] = { 1, 2, 3, 4 };
    picoquic_cnx_t* cnx;
    picoquic_local_cnxid_list_t* local_cnxid_list = NULL;
    picoquic_local_cnxid_t* l_cid = NULL;
    picoquic_misc_frame_header_t* misc_first = NULL;
    picoquic_misc_frame_header_t* misc_last = NULL;
    uint8_t misc_data[] = { 0xbb, 0xbb, 0xbb };
    picoquic_stream_queue_node_t* crypto_data = NULL;

    if (qclient == NULL) {
        ret = -1;
    }
    else {
        cnx = frames_format_test_get_cnx(qclient, (struct sockaddr *)&saddr, picoquic_epoch_1rtt, simulated_time, 1);
        if (cnx == NULL) {
            ret = -1;
        }
    }

    if (ret == 0)  {
        local_cnxid_list = cnx->first_local_cnxid_list;
        l_cid = picoquic_create_local_cnxid(cnx, local_cnxid_list->unique_path_id, NULL, current_time);
        picoquic_add_to_stream(cnx, 0, data, 2, 0);
        stream = picoquic_find_stream(cnx, 0);
        if (stream == NULL) {
            ret = -1;
        }
    }
    if (ret == 0) {
        stream->reset_requested = 1;
        FRAME_FORMAT_TEST(picoquic_format_reset_stream_frame, stream, bytes, bytes_max, &more_data, &is_pure_ack);
        stream->reset_requested = 0;
        FRAME_FORMAT_TEST(picoquic_format_reset_stream_at_frame, stream, bytes, bytes_max, &more_data, &is_pure_ack);
        /* crypto_hs_frame reads from the per-epoch TLS stream, not an application stream -- queue data there directly */
        crypto_data = (picoquic_stream_queue_node_t*)malloc(sizeof(picoquic_stream_queue_node_t));
        if (crypto_data == NULL) {
            ret = -1;
        }
        else {
            crypto_data->quic = qclient;
            crypto_data->next_stream_data = NULL;
            crypto_data->offset = 0;
            crypto_data->length = sizeof(data);
            crypto_data->bytes = (uint8_t*)malloc(sizeof(data));
            if (crypto_data->bytes == NULL) {
                free(crypto_data);
                ret = -1;
            }
            else {
                memcpy(crypto_data->bytes, data, sizeof(data));
                cnx->tls_stream[picoquic_epoch_1rtt].send_queue = crypto_data;
            }
        }
        FRAME_FORMAT_TEST(picoquic_format_crypto_hs_frame, &cnx->tls_stream[picoquic_epoch_1rtt], bytes, bytes_max, &more_data, &is_pure_ack);
        FRAME_FORMAT_TEST(picoquic_format_max_data_frame, cnx, bytes, bytes_max, &more_data, &is_pure_ack, 12345);
        FRAME_FORMAT_TEST(picoquic_format_new_connection_id_frame, cnx, local_cnxid_list, bytes, bytes_max, &more_data, &is_pure_ack, l_cid);
        FRAME_FORMAT_TEST(picoquic_format_retire_connection_id_frame, bytes, bytes_max, &more_data, &is_pure_ack, 1, 0, 17);
        FRAME_FORMAT_TEST(picoquic_format_new_token_frame, bytes, bytes_max, &more_data, &is_pure_ack, data, 2);
        stream->stop_sending_requested = 1;
        FRAME_FORMAT_TEST(picoquic_format_stop_sending_frame, stream, bytes, bytes_max, &more_data, &is_pure_ack);
        stream->stop_sending_requested = 0;
        stream->stop_sending_sent = 0;
        FRAME_FORMAT_TEST(picoquic_format_data_blocked_frame, cnx, bytes, bytes_max, &more_data, &is_pure_ack);
        FRAME_FORMAT_TEST(picoquic_format_stream_data_blocked_frame, bytes, bytes_max, &more_data, &is_pure_ack, stream);
        stream->stream_data_blocked_sent = 0;
        FRAME_FORMAT_TEST(picoquic_format_stream_blocked_frame, cnx, bytes, bytes_max, &more_data, &is_pure_ack, stream);
        cnx->stream_blocked_bidir_sent = 0;
        FRAME_FORMAT_TEST(picoquic_format_connection_close_frame, cnx, bytes, bytes_max, &more_data, &is_pure_ack);
        FRAME_FORMAT_TEST(picoquic_format_application_close_frame, cnx, bytes, bytes_max, &more_data, &is_pure_ack);
        FRAME_FORMAT_TEST(picoquic_format_max_stream_data_frame, cnx, stream, bytes, bytes_max, &more_data, &is_pure_ack, 100000000);
        FRAME_FORMAT_TEST(picoquic_format_path_challenge_frame, bytes, bytes_max, &more_data, &is_pure_ack, 0xaabbccddeeff0011ull);
        FRAME_FORMAT_TEST(picoquic_format_path_response_frame, bytes, bytes_max, &more_data, &is_pure_ack, 0xaabbccddeeff0011ull);
        FRAME_FORMAT_TEST(picoquic_format_datagram_frame, bytes, bytes_max, &more_data, &is_pure_ack, 2, data);
        FRAME_FORMAT_TEST(picoquic_format_ack_frequency_frame, cnx, bytes, bytes_max, &more_data);
        FRAME_FORMAT_TEST(picoquic_format_immediate_ack_frame, bytes, bytes_max, &more_data);
        FRAME_FORMAT_TEST(picoquic_format_time_stamp_frame, cnx, buffer, bytes_max, &more_data, simulated_time);
        FRAME_FORMAT_TEST(picoquic_format_path_abandon_frame, bytes, bytes_max, &more_data, 1, 3);
        FRAME_FORMAT_TEST(picoquic_format_path_available_or_backup_frame, bytes, bytes_max, picoquic_frame_type_path_available, 1, 17, &more_data);
        FRAME_FORMAT_TEST(picoquic_format_max_path_id_frame, bytes, bytes_max, 123, &more_data);
        FRAME_FORMAT_TEST(picoquic_format_paths_blocked_frame, bytes, bytes_max, 123, &more_data);
        FRAME_FORMAT_TEST(picoquic_format_path_cid_blocked_frame, bytes, bytes_max, 123, 0, &more_data);
        FRAME_FORMAT_TEST(picoquic_format_observed_address_frame, bytes, bytes_max, picoquic_frame_type_observed_address_v4, 13, addr_bytes, 4433, &more_data);
        if (picoquic_queue_misc_or_dg_frame(cnx, &misc_first, &misc_last, misc_data, sizeof(misc_data), 0, picoquic_packet_context_application) != 0) {
            ret = -1;
        }
        FRAME_FORMAT_TEST(picoquic_format_first_misc_or_dg_frame, bytes, bytes_max, &more_data, &is_pure_ack, misc_first, &misc_first, &misc_last);
    }

    if (qclient != NULL) {
        picoquic_free(qclient);
    }

    return ret;
}

/* picoquic never sends past a limit its peer advertised, so a picoquic-to-picoquic exchange
 * never reaches either violation branch below -- exercise both directly instead. */
int flow_control_check_stream_offset_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    uint8_t data[] = { 0xaa, 0xaa };
    picoquic_quic_t* qclient = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);
    struct sockaddr_in saddr = { 0 };
    picoquic_cnx_t* cnx = NULL;
    picoquic_stream_head_t* stream = NULL;

    if (qclient == NULL) {
        ret = -1;
    }
    else {
        cnx = frames_format_test_get_cnx(qclient, (struct sockaddr*)&saddr, picoquic_epoch_1rtt, simulated_time, 0);
        if (cnx == NULL) {
            ret = -1;
        }
    }

    if (ret == 0) {
        picoquic_add_to_stream(cnx, 0, data, 2, 0);
        stream = picoquic_find_stream(cnx, 0);
        if (stream == NULL) {
            ret = -1;
        }
    }

    if (ret == 0) {
        /* Baseline: within both limits, so the offset is accepted and accounting is updated. */
        stream->maxdata_local = 1000;
        stream->fin_offset = 0;
        cnx->maxdata_local = 1000;
        cnx->offset_received = 0;

        if (picoquic_flow_control_check_stream_offset(cnx, stream, 100) != 0 ||
            stream->fin_offset != 100 || cnx->offset_received != 100) {
            ret = -1;
        }
    }

    if (ret == 0) {
        /* Per-stream limit exceeded: new_fin_offset > stream->maxdata_local. */
        stream->maxdata_local = 500;
        cnx->cnx_state = picoquic_state_ready;
        cnx->local_error = 0;

        if (picoquic_flow_control_check_stream_offset(cnx, stream, 2000) != PICOQUIC_ERROR_DETECTED ||
            cnx->local_error != PICOQUIC_TRANSPORT_FLOW_CONTROL_ERROR) {
            ret = -1;
        }
    }

    if (ret == 0) {
        /* Under the per-stream limit but over the connection-wide limit -- the overflow-safe subtraction arm. */
        stream->maxdata_local = 1000000;
        stream->fin_offset = 100;
        cnx->maxdata_local = 200;
        cnx->offset_received = 150;
        cnx->cnx_state = picoquic_state_ready;
        cnx->local_error = 0;

        if (picoquic_flow_control_check_stream_offset(cnx, stream, 250) != PICOQUIC_ERROR_DETECTED ||
            cnx->local_error != PICOQUIC_TRANSPORT_FLOW_CONTROL_ERROR) {
            ret = -1;
        }
    }

    if (ret == 0) {
        /* Under the per-stream limit, but this single update alone exceeds the whole connection's budget. */
        stream->maxdata_local = 1000000;
        stream->fin_offset = 0;
        cnx->maxdata_local = 100;
        cnx->offset_received = 0;
        cnx->cnx_state = picoquic_state_ready;
        cnx->local_error = 0;

        if (picoquic_flow_control_check_stream_offset(cnx, stream, 500) != PICOQUIC_ERROR_DETECTED ||
            cnx->local_error != PICOQUIC_TRANSPORT_FLOW_CONTROL_ERROR) {
            ret = -1;
        }
    }

    if (qclient != NULL) {
        picoquic_free(qclient);
    }

    return ret;
}

static int signal_stream_reset_test_nb_reset_calls = 0;
static int signal_stream_reset_test_should_fail = 0;

static int signal_stream_reset_test_cb(picoquic_cnx_t* UNUSED(cnx), uint64_t UNUSED(stream_id),
    uint8_t* UNUSED(bytes), size_t UNUSED(length),
    picoquic_call_back_event_t fin_or_event, void* UNUSED(callback_ctx), void* UNUSED(v_stream_ctx))
{
    int ret = 0;
    if (fin_or_event == picoquic_callback_stream_reset) {
        signal_stream_reset_test_nb_reset_calls++;
        ret = signal_stream_reset_test_should_fail;
    }
    return ret;
}

/* picoquic_signal_stream_reset has branches no other test reaches: a redundant second signal
 * on an already-signalled stream, undelivered bytes exceeding offset_received, and the
 * callback returning an error -- exercise all three directly. */
int signal_stream_reset_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    uint8_t data[] = { 0xaa, 0xaa, 0xaa, 0xaa };
    picoquic_quic_t* qclient = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);
    struct sockaddr_in saddr = { 0 };
    picoquic_cnx_t* cnx = NULL;
    picoquic_stream_head_t* stream = NULL;

    if (qclient == NULL) {
        ret = -1;
    }
    else {
        cnx = frames_format_test_get_cnx(qclient, (struct sockaddr*)&saddr, picoquic_epoch_1rtt, simulated_time, 0);
        if (cnx == NULL) {
            ret = -1;
        }
        else {
            picoquic_set_callback(cnx, signal_stream_reset_test_cb, NULL);
        }
    }

    if (ret == 0) {
        /* Baseline: callback succeeds, the stream is marked signalled. */
        picoquic_add_to_stream(cnx, 0, data, sizeof(data), 0);
        stream = picoquic_find_stream(cnx, 0);
        if (stream == NULL) {
            ret = -1;
        }
        else {
            signal_stream_reset_test_nb_reset_calls = 0;
            picoquic_signal_stream_reset(cnx, stream);
            if (!stream->reset_signalled || signal_stream_reset_test_nb_reset_calls != 1) {
                ret = -1;
            }
        }
    }

    if (ret == 0) {
        /* Redundant second signal on the same stream: the guard must suppress the callback call. */
        picoquic_signal_stream_reset(cnx, stream);
        if (signal_stream_reset_test_nb_reset_calls != 1) {
            ret = -1;
        }
    }

    if (ret == 0) {
        /* The undelivered bytes count as received, but never past offset_received, which is left unchanged. */
        picoquic_add_to_stream(cnx, 8, data, sizeof(data), 0);
        stream = picoquic_find_stream(cnx, 8);
        if (stream == NULL) {
            ret = -1;
        }
        else {
            stream->consumed_offset = 100;
            stream->fin_offset = 500;
            cnx->offset_received = 300; /* less than the 400 undelivered bytes */
            cnx->data_received = 0;
            signal_stream_reset_test_nb_reset_calls = 0;
            picoquic_signal_stream_reset(cnx, stream);
            if (cnx->offset_received != 300 || cnx->data_received != 300 || !stream->reset_signalled ||
                signal_stream_reset_test_nb_reset_calls != 1) {
                ret = -1;
            }
        }
    }

    if (ret == 0) {
        /* The callback returning an error must raise a connection error. */
        picoquic_add_to_stream(cnx, 12, data, sizeof(data), 0);
        stream = picoquic_find_stream(cnx, 12);
        if (stream == NULL) {
            ret = -1;
        }
        else {
            cnx->cnx_state = picoquic_state_ready;
            cnx->local_error = 0;
            signal_stream_reset_test_should_fail = 1;
            picoquic_signal_stream_reset(cnx, stream);
            signal_stream_reset_test_should_fail = 0;
            if (!stream->reset_signalled || cnx->local_error != PICOQUIC_TRANSPORT_INTERNAL_ERROR) {
                ret = -1;
            }
        }
    }

    if (qclient != NULL) {
        picoquic_free(qclient);
    }

    return ret;
}

/* Verifying that the final offset of data frames sent with FIN set is consistent with
* the final offset value received in previous reset or reset at frames. */
static int stream_fin_after_reset_one(picoquic_quic_t* qclient, struct sockaddr* saddr,
    int is_reset_at, int first_has_fin, uint8_t fin_end, uint64_t expected_err)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    uint8_t data[] = { 0xaa, 0xaa, 0xaa, 0xaa };
    uint8_t first_frame[] = {
        (uint8_t)(first_has_fin ? 0x0f : 0x0e), 0, 0, (uint8_t)(first_has_fin ? 8 : 4),
        0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa };
    uint8_t reset_frame[] = { picoquic_frame_type_reset_stream, 0, 0, 8 };
    uint8_t reset_at_frame[] = { picoquic_frame_type_reset_stream_at, 0, 0, 8, 4 };
    uint8_t last_frame[] = { 0x0f, 0, 4, (uint8_t)(fin_end - 4), 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa };
    size_t first_length = (first_has_fin) ? sizeof(first_frame) : sizeof(first_frame) - 4;
    picoquic_cnx_t* cnx = frames_format_test_get_cnx(qclient, saddr, picoquic_epoch_1rtt, simulated_time, 0);
    picoquic_stream_head_t* stream = NULL;

    if (cnx == NULL) {
        ret = -1;
    }
    else {
        cnx->cnx_state = picoquic_state_ready;
        cnx->is_reset_stream_at_enabled = 1;
        cnx->maxdata_local = 1000;
        picoquic_add_to_stream(cnx, 0, data, sizeof(data), 0);
        if ((stream = picoquic_find_stream(cnx, 0)) == NULL) {
            ret = -1;
        }
        else {
            stream->maxdata_local = 1000;
            cnx->local_error = 0;
            if (picoquic_decode_frames(cnx, cnx->path[0], first_frame, first_length, NULL, picoquic_epoch_1rtt,
                NULL, NULL, 0, 0, NULL, simulated_time) != 0 ||
                picoquic_decode_frames(cnx, cnx->path[0], (is_reset_at) ? reset_at_frame : reset_frame,
                    (is_reset_at) ? sizeof(reset_at_frame) : sizeof(reset_frame), NULL, picoquic_epoch_1rtt,
                    NULL, NULL, 0, 0, NULL, simulated_time) != 0 ||
                cnx->local_error != 0 || picoquic_find_stream(cnx, 0) != stream || !stream->reset_received) {
                DBG_PRINTF("Setup failed, reset_at: %d, first_fin: %d, error 0x%" PRIx64, is_reset_at, first_has_fin, cnx->local_error);
                ret = -1;
            }
            else {
                int decode_ret = picoquic_decode_frames(cnx, cnx->path[0], last_frame, 4 + (size_t)(fin_end - 4), NULL,
                    picoquic_epoch_1rtt, NULL, NULL, 0, 0, NULL, simulated_time);
                if (cnx->local_error != expected_err || (expected_err == 0 && decode_ret != 0)) {
                    DBG_PRINTF("Reset_at: %d, first_fin: %d, fin_end: %d, error 0x%" PRIx64 " instead of 0x%" PRIx64,
                        is_reset_at, first_has_fin, fin_end, cnx->local_error, expected_err);
                    ret = -1;
                }
            }
        }
        picoquic_delete_cnx(cnx);
    }
    return ret;
}

int stream_fin_after_reset_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* qclient = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);
    struct sockaddr_in saddr = { 0 };
    const uint8_t fin_end[3] = { 6, 8, 10 };
    const uint64_t expected_err[3] = { PICOQUIC_TRANSPORT_FINAL_OFFSET_ERROR, 0, PICOQUIC_TRANSPORT_FINAL_OFFSET_ERROR };

    if (qclient == NULL) {
        ret = -1;
    }
    else {
        for (int is_reset_at = 0; ret == 0 && is_reset_at < 2; is_reset_at++) {
            for (int first_has_fin = 0; ret == 0 && first_has_fin < 2; first_has_fin++) {
                for (int i = 0; ret == 0 && i < 3; i++) {
                    ret = stream_fin_after_reset_one(qclient, (struct sockaddr*)&saddr, is_reset_at, first_has_fin,
                        fin_end[i], expected_err[i]);
                }
            }
        }
        picoquic_free(qclient);
    }
    return ret;
}

/* Receive 10 bytes on stream 0, then a RESET_STREAM or RESET_STREAM_AT with the given final size. */
static int stream_reset_below_received_one(picoquic_quic_t* qclient, struct sockaddr* saddr,
    int is_reset_at, uint8_t final_size, uint64_t expected_err)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    uint8_t data[] = { 0xaa, 0xaa, 0xaa, 0xaa };
    uint8_t data_frame[] = { 0x0e, 0, 0, 10, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa };
    uint8_t reset_frame[] = { picoquic_frame_type_reset_stream, 0, 0, final_size };
    uint8_t reset_at_frame[] = { picoquic_frame_type_reset_stream_at, 0, 0, final_size, 4 };
    picoquic_cnx_t* cnx = frames_format_test_get_cnx(qclient, saddr, picoquic_epoch_1rtt, simulated_time, 0);
    picoquic_stream_head_t* stream = NULL;

    if (cnx == NULL) {
        ret = -1;
    }
    else {
        cnx->cnx_state = picoquic_state_ready;
        cnx->is_reset_stream_at_enabled = 1;
        cnx->maxdata_local = 1000;
        picoquic_add_to_stream(cnx, 0, data, sizeof(data), 0);
        if ((stream = picoquic_find_stream(cnx, 0)) == NULL) {
            ret = -1;
        }
        else {
            stream->maxdata_local = 1000;
            cnx->local_error = 0;
            if (picoquic_decode_frames(cnx, cnx->path[0], data_frame, sizeof(data_frame), NULL, picoquic_epoch_1rtt,
                NULL, NULL, 0, 0, NULL, simulated_time) != 0 || cnx->local_error != 0) {
                DBG_PRINTF("Setup failed, error 0x%" PRIx64, cnx->local_error);
                ret = -1;
            }
            else {
                int decode_ret = picoquic_decode_frames(cnx, cnx->path[0], (is_reset_at) ? reset_at_frame : reset_frame,
                    (is_reset_at) ? sizeof(reset_at_frame) : sizeof(reset_frame), NULL, picoquic_epoch_1rtt,
                    NULL, NULL, 0, 0, NULL, simulated_time);
                if (cnx->local_error != expected_err || (expected_err == 0 && decode_ret != 0)) {
                    DBG_PRINTF("Reset_at: %d, final_size: %d, error 0x%" PRIx64 " instead of 0x%" PRIx64,
                        is_reset_at, final_size, cnx->local_error, expected_err);
                    ret = -1;
                }
            }
        }
        picoquic_delete_cnx(cnx);
    }
    return ret;
}

/* A reset final size below the data already received is a FINAL_SIZE_ERROR. */
int stream_reset_below_received_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* qclient = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);
    struct sockaddr_in saddr = { 0 };
    const uint8_t final_size[3] = { 8, 10, 12 };
    const uint64_t expected_err[3] = { PICOQUIC_TRANSPORT_FINAL_OFFSET_ERROR, 0, 0 };

    if (qclient == NULL) {
        ret = -1;
    }
    else {
        for (int is_reset_at = 0; ret == 0 && is_reset_at < 2; is_reset_at++) {
            for (int i = 0; ret == 0 && i < 3; i++) {
                ret = stream_reset_below_received_one(qclient, (struct sockaddr*)&saddr, is_reset_at,
                    final_size[i], expected_err[i]);
            }
        }
        picoquic_free(qclient);
    }
    return ret;
}

/* Decode two frames on a new client connection; report the MAX_STREAMS credit returned for remote unidir streams and the error. */
static int stream_two_frames_one(picoquic_quic_t* qclient, struct sockaddr* saddr, const uint8_t* f1, size_t l1,
    const uint8_t* f2, size_t l2, uint64_t* credit, uint64_t* err)
{
    int ret = 0;
    picoquic_cnx_t* cnx = frames_format_test_get_cnx(qclient, saddr, picoquic_epoch_1rtt, 0, 0);

    if (cnx == NULL) {
        ret = -1;
    }
    else {
        uint64_t before = cnx->max_streams_unidir_local_computed;

        cnx->cnx_state = picoquic_state_ready;
        cnx->maxdata_local = 1000;
        cnx->local_error = 0;
        (void)picoquic_decode_frames(cnx, cnx->path[0], f1, l1, NULL, picoquic_epoch_1rtt, NULL, NULL, 0, 0, NULL, 0);
        if (cnx->local_error == 0) {
            (void)picoquic_decode_frames(cnx, cnx->path[0], f2, l2, NULL, picoquic_epoch_1rtt, NULL, NULL, 0, 0, NULL, 0);
        }
        *credit = cnx->max_streams_unidir_local_computed - before;
        *err = cnx->local_error;
        picoquic_delete_cnx(cnx);
    }
    return ret;
}

/* A FIN below the data already received is a FINAL_SIZE_ERROR (RFC 9000 4.5); a FIN at or above it is not. */
int stream_fin_below_received_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* qclient = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time, &simulated_time, NULL, NULL, 0);
    struct sockaddr_in saddr = { 0 };
    const uint8_t data10[] = { 0x0e, 3, 0, 10, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa };
    const uint8_t fin8[] = { 0x0f, 3, 4, 4, 0xaa, 0xaa, 0xaa, 0xaa };
    const uint8_t fin10[] = { 0x0f, 3, 10, 0 };
    const uint8_t fin12[] = { 0x0f, 3, 10, 2, 0xaa, 0xaa };
    const uint8_t* fin_frame[3] = { fin8, fin10, fin12 };
    const size_t fin_length[3] = { sizeof(fin8), sizeof(fin10), sizeof(fin12) };
    const uint64_t expected_err[3] = { PICOQUIC_TRANSPORT_FINAL_OFFSET_ERROR, 0, 0 };

    if (qclient == NULL) {
        ret = -1;
    }
    else {
        for (int i = 0; ret == 0 && i < 3; i++) {
            uint64_t credit = 0;
            uint64_t err = 0;
            ret = stream_two_frames_one(qclient, (struct sockaddr*)&saddr, data10, sizeof(data10),
                fin_frame[i], fin_length[i], &credit, &err);
            if (ret == 0 && err != expected_err[i]) {
                DBG_PRINTF("FIN case %d: error 0x%" PRIx64 " instead of 0x%" PRIx64, i, err, expected_err[i]);
                ret = -1;
            }
        }
        picoquic_free(qclient);
    }
    return ret;
}

#ifdef PICOQUIC_WITH_DIRECT_RECEIVE
static int stream_fin_after_reset_direct_cb(picoquic_cnx_t* UNUSED(cnx), uint64_t UNUSED(stream_id), int fin,
    const uint8_t* UNUSED(bytes), uint64_t UNUSED(offset), size_t UNUSED(length), void* UNUSED(direct_receive_ctx))
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(cnx);
    UNREFERENCED_PARAMETER(stream_id);
    UNREFERENCED_PARAMETER(bytes);
    UNREFERENCED_PARAMETER(offset);
    UNREFERENCED_PARAMETER(length);
    UNREFERENCED_PARAMETER(direct_receive_ctx);
#endif
    return (fin) ? PICOQUIC_STREAM_RECEIVE_COMPLETE : 0;
}

/* A direct receive callback may return RECEIVE_COMPLETE for a FIN that follows a reset with the same final size. */
int stream_fin_after_reset_direct_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* qclient = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time, &simulated_time, NULL, NULL, 0);
    struct sockaddr_in saddr = { 0 };
    uint8_t data[] = { 0xaa, 0xaa, 0xaa, 0xaa };
    const uint8_t reset8[] = { picoquic_frame_type_reset_stream, 0, 0, 8 };
    const uint8_t fin8[] = { 0x0f, 0, 0, 8, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa };
    picoquic_cnx_t* cnx = NULL;

    if (qclient == NULL ||
        (cnx = frames_format_test_get_cnx(qclient, (struct sockaddr*)&saddr, picoquic_epoch_1rtt, simulated_time, 0)) == NULL) {
        ret = -1;
    }
    else {
        cnx->cnx_state = picoquic_state_ready;
        cnx->maxdata_local = 1000;
        cnx->local_error = 0;
        if (picoquic_add_to_stream(cnx, 0, data, sizeof(data), 0) != 0 ||
            picoquic_mark_direct_receive_stream(cnx, 0, stream_fin_after_reset_direct_cb, NULL) != 0) {
            ret = -1;
        }
        else {
            picoquic_find_stream(cnx, 0)->maxdata_local = 1000;
            (void)picoquic_decode_frames(cnx, cnx->path[0], reset8, sizeof(reset8), NULL, picoquic_epoch_1rtt, NULL, NULL, 0, 0, NULL, 0);
            (void)picoquic_decode_frames(cnx, cnx->path[0], fin8, sizeof(fin8), NULL, picoquic_epoch_1rtt, NULL, NULL, 0, 0, NULL, 0);
            if (cnx->local_error != 0) {
                DBG_PRINTF("FIN after reset with direct receive: error 0x%" PRIx64, cnx->local_error);
                ret = -1;
            }
        }
    }
    if (cnx != NULL) {
        picoquic_delete_cnx(cnx);
    }
    if (qclient != NULL) {
        picoquic_free(qclient);
    }
    return ret;
}
#endif

/* Passing a NULL callback at quic creation, client cnx creation, or in the setters must never store NULL. */
int null_callback_setters_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    struct sockaddr_in saddr = { 0 };
    picoquic_cnx_t* cnx = NULL;
    picoquic_quic_t* quic = picoquic_create(8, NULL, NULL, NULL, NULL, NULL,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);

    saddr.sin_family = AF_INET;
    saddr.sin_port = htons(4443);

    if (quic == NULL) {
        ret = -1;
    }
    else if (picoquic_get_default_callback_function(quic) == NULL) {
        DBG_PRINTF("%s", "picoquic_create stored a NULL default callback");
        ret = -1;
    }
    else {
        cnx = picoquic_create_client_cnx(quic, (struct sockaddr*)&saddr, simulated_time, 0,
            PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, NULL, NULL);
        if (cnx == NULL) {
            ret = -1;
        }
        else if (picoquic_get_callback_function(cnx) == NULL) {
            DBG_PRINTF("%s", "picoquic_create_client_cnx stored a NULL callback");
            ret = -1;
        }
    }

    if (ret == 0) {
        picoquic_set_callback(cnx, signal_stream_reset_test_cb, NULL);
        picoquic_set_callback(cnx, NULL, NULL);
        if (picoquic_get_callback_function(cnx) == NULL ||
            picoquic_get_callback_function(cnx) == signal_stream_reset_test_cb) {
            DBG_PRINTF("%s", "picoquic_set_callback did not replace NULL with the dummy callback");
            ret = -1;
        }
    }

    if (ret == 0) {
        picoquic_set_default_callback(quic, signal_stream_reset_test_cb, NULL);
        picoquic_set_default_callback(quic, NULL, NULL);
        if (picoquic_get_default_callback_function(quic) == NULL ||
            picoquic_get_default_callback_function(quic) == signal_stream_reset_test_cb) {
            DBG_PRINTF("%s", "picoquic_set_default_callback did not replace NULL with the dummy callback");
            ret = -1;
        }
    }

    if (ret == 0) {
        /* A client cnx created with a NULL callback inherits the default callback */
        picoquic_cnx_t* cnx2;
        picoquic_set_default_callback(quic, signal_stream_reset_test_cb, NULL);
        cnx2 = picoquic_create_client_cnx(quic, (struct sockaddr*)&saddr, simulated_time, 0,
            PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, NULL, NULL);
        if (cnx2 == NULL) {
            ret = -1;
        }
        else {
            if (picoquic_get_callback_function(cnx2) != signal_stream_reset_test_cb) {
                DBG_PRINTF("%s", "picoquic_create_client_cnx did not inherit the default callback");
                ret = -1;
            }
            picoquic_delete_cnx(cnx2);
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

void picoquic_textlog_frames(FILE* F, uint64_t cnx_id64, uint8_t* bytes, size_t length);
void picoquic_binlog_frames(FILE* F, uint8_t* bytes, size_t length);

static char const* log_test_file = "log_test.txt";
static char const* log_error_test_file = "log_error_test.txt";
static char const* log_fuzz_test_file = "log_fuzz_test.txt";
static char const* log_packet_test_file = "log_packet_test.txt";
static char const* binlog_test_file = "01020304.client.log";
static char const* binlog_error_test_file = "binlog_error_test.txt";
static char const* binlog_fuzz_test_file = "binlog_fuzz_test.log";
static char const* qlog_test_file = "01020304.qlog";

#define LOG_TEST_REF "picoquictest" PICOQUIC_FILE_SEPARATOR "log_test_ref.txt"
#define BINLOG_TEST_REF "picoquictest" PICOQUIC_FILE_SEPARATOR "binlog_ref.log"
#define QLOG_TEST_REF "picoquictest" PICOQUIC_FILE_SEPARATOR "binlog_ref.qlog"

int picoquic_compare_lines(char const* b1, char const* b2)
{
    while (*b1 != 0 && *b2 != 0) {
        if (*b1 != *b2) {
            break;
        }
        b1++;
        b2++;
    }

    while (*b1 == '\n' || *b1 == '\r') {
        b1++;
    }

    while (*b2 == '\n' || *b2 == '\r') {
        b2++;
    }

    return (*b1 == 0 && *b2 == 0) ? 0 : -1;
}

int picoquic_compare_text_files(char const * fname1, char const * fname2, FILE * F1, FILE * F2)
{
    int ret = 0;
    int nb_line = 0;

    char buffer1[256];
    char buffer2[256];

    while (ret == 0 && fgets(buffer1, sizeof(buffer1), F1) != NULL) {
        nb_line++;
        if (fgets(buffer2, sizeof(buffer2), F2) == NULL) {
            /* F2 is too short */
            DBG_PRINTF("File %s is shorter than %s\n", fname2, fname1);
            DBG_PRINTF("    Missing line %d: %s", nb_line, buffer1);
            ret = -1;
        } else {
            ret = picoquic_compare_lines(buffer1, buffer2);
            if (ret != 0)
            {
                DBG_PRINTF("File %s differs %s at line %d\n",
                    fname2, fname1, nb_line);
                DBG_PRINTF("    Got: %s", buffer1);
                DBG_PRINTF("    Vs:  %s", buffer2);
            }
        }
    }

    if (ret == 0 && fgets(buffer2, sizeof(buffer2), F2) != NULL) {
        /* F2 is too long */
        DBG_PRINTF("File %s is longer than %s\n", fname2, fname1);
        DBG_PRINTF("    Extra line %d: %s", nb_line+1, buffer2);
        ret = -1;
    }

    return ret;
}

static int picoquic_compare_binary_files(char const* fname1, char const* fname2, FILE* f1, FILE* f2)
{
    int more_data = 0;
    int ret = 0;

    do
    {
        uint8_t buffer1[256];
        uint8_t buffer2[256];
        size_t len1 = fread(buffer1, 1, sizeof(buffer1), f1);
        size_t len2 = fread(buffer2, 1, sizeof(buffer2), f2);

        if (ret == 0 && len1 != len2) {
            DBG_PRINTF("Length %s=%zu, %s=%zu", fname1, len1, fname2, len2);
            ret = -1;
        }
        if (ret == 0 && memcmp(buffer1, buffer2, len1) != 0) {
            DBG_PRINTF("Content does not match for  %s, %s", fname1, fname2);
            ret = -1;
        }

        more_data = len1 == sizeof(buffer1);

    } while (ret == 0 && more_data);

    return ret;
}

int picoquic_test_compare_files(char const* fname1, char const* fname2, const char* mode,
    int (*compare)(char const* fname1, char const* fname2, FILE* f1, FILE* f2))
{
    FILE* f1 = picoquic_file_open(fname1, mode);
    FILE* f2 = picoquic_file_open(fname2, mode);
    int ret = 0;

    if (f1 == NULL || f2 == NULL) {
        DBG_PRINTF("Cannot open file %s\n", f1 == NULL ? fname1 : fname2);
        ret = -1;
    }
    else {
        ret = compare(fname1, fname2, f1, f2);
    }

    (void)picoquic_file_close(f1);
    (void)picoquic_file_close(f2);

    return ret;
}

int picoquic_test_compare_text_files(char const* fname1, char const* fname2)
{
    return picoquic_test_compare_files(fname1, fname2, "r", picoquic_compare_text_files);
}

int picoquic_test_compare_binary_files(char const* fname1, char const* fname2)
{
    return picoquic_test_compare_files(fname1, fname2, "rb", picoquic_compare_binary_files);
}

/* picoquic_compare_binary_files used an invalid "%z" printf conversion (a length modifier
 * with no type character) to report a length mismatch, which crashed instead of reporting
 * a clean failure. Verify both a length mismatch and a same-length content mismatch are
 * now reported correctly. */
int binlog_compare_mismatch_test(void)
{
    int ret = 0;
    static char const* file_a = "binlog_compare_mismatch_a.bin";
    static char const* file_b = "binlog_compare_mismatch_b.bin";
    uint8_t data_16[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    uint8_t data_16_diff[16] = { 0xff, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    uint8_t data_8[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    FILE* F;

    if ((F = picoquic_file_open(file_a, "wb")) == NULL || fwrite(data_16, 1, sizeof(data_16), F) != sizeof(data_16)) {
        ret = -1;
    }
    if (F != NULL) {
        (void)picoquic_file_close(F);
    }

    if (ret == 0) {
        /* Different length: must be reported as a mismatch, not crash. */
        if ((F = picoquic_file_open(file_b, "wb")) == NULL || fwrite(data_8, 1, sizeof(data_8), F) != sizeof(data_8)) {
            ret = -1;
        }
        if (F != NULL) {
            (void)picoquic_file_close(F);
        }
        if (ret == 0 && picoquic_test_compare_binary_files(file_a, file_b) == 0) {
            DBG_PRINTF("%s", "Files of different length should not compare equal.\n");
            ret = -1;
        }
    }

    if (ret == 0) {
        /* Same length, different content: must also be reported as a mismatch. */
        if ((F = picoquic_file_open(file_b, "wb")) == NULL || fwrite(data_16_diff, 1, sizeof(data_16_diff), F) != sizeof(data_16_diff)) {
            ret = -1;
        }
        if (F != NULL) {
            (void)picoquic_file_close(F);
        }
        if (ret == 0 && picoquic_test_compare_binary_files(file_a, file_b) == 0) {
            DBG_PRINTF("%s", "Files with different content should not compare equal.\n");
            ret = -1;
        }
    }

    return ret;
}

uint64_t picoquic_sum_text_file(char const* fname)
{
    uint64_t sum = 0x10000000000ull;
    FILE* F = picoquic_file_open(fname, "rt");
    if (F != NULL) {
        uint8_t buf[512];
        size_t nb_read;
        while ((nb_read = fread(buf, 1, 512, F)) > 0) {
            for (size_t i = 0; i < nb_read; i++) {
                sum += buf[i];
            }
        }
        F = picoquic_file_close(F);
    }
    return sum;
}

uint8_t log_test_ticket[] = {
    0x00, 0x00, 0x01, 0x68, 0x87, 0x88, 0x91, 0x60,
    0x00, 0x17, 0x13, 0x02, 0x00, 0x00, 0x3d, 0x00,
    0x00, 0x1c, 0x20, 0x3f, 0xc0, 0x96, 0x0b, 0x08,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x20, 0x70, 0x95, 0x61, 0xe2, 0xaa, 0x2b,
    0x6d, 0x59, 0x20, 0x6f, 0xbe, 0x00, 0xa5, 0x2f,
    0x1d, 0x2f, 0x59, 0x36, 0xb1, 0x65, 0x6a, 0xc4,
    0xdb, 0xb5, 0xde, 0x20, 0x3c, 0x85, 0x74, 0xf4,
    0xe8, 0x97, 0x00, 0x08, 0x00, 0x2a, 0x00, 0x04,
    0xff, 0xff, 0xff, 0xff, 0x00, 0x30, 0xc1, 0xcd,
    0xe8, 0x9f, 0x4c, 0x9d, 0x7c, 0x58, 0x14, 0xd6,
    0x09, 0xb7, 0xac, 0x01, 0xe1, 0xcb, 0xca, 0x4e,
    0x9c, 0xb6, 0x72, 0x72, 0x21, 0xa4, 0xd8, 0x58,
    0x3d, 0xf5, 0x58, 0x1e, 0x7d, 0x2a, 0x22, 0x38,
    0xa4, 0x00, 0xa0, 0xae, 0x08, 0x61, 0xb2, 0xa7,
    0x08, 0xab, 0xe5, 0xe2, 0xd4, 0x16 };

static const picoquic_connection_id_t logger_test_cid =
{ { 11, 12, 13, 14, 15, 16, 17, 18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 8 };

static uint8_t logger_ini_packet[] = {
    picoquic_frame_type_crypto_hs,
    0,
    0x10,
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
    0, 0, 0, 0, 0, 0
};

static uint8_t logger_hnds_packet[] = {
    1,
    picoquic_frame_type_crypto_hs,
    0,
    0x10,
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF
};

static uint8_t logger_0rtt_packet[] = {
    picoquic_frame_type_stream_range_min | 2, 0x00, 0x40, 7,
    1, 2, 3, 4, 5, 6, 7
};

static uint8_t logger_1rtt_packet[] = {
    picoquic_frame_type_ack,
    0xC0, 0, 0, 1, 2, 3, 4, 5,
    0x44, 0,
    2,
    5,
    0, 0,
    5, 12
};

static uint8_t logger_vnego_packet[] = {
    1, 2, 3, 4, 5, 6, 7, 8, 
};

static uint8_t logger_retry_packet[] = {
    31, 32, 33, 34, 35, 36, 37, 38, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
};

typedef struct st_logger_sample_packet_t {
    picoquic_packet_type_enum p_type;
    size_t p_size;
    uint8_t * p_bytes;
} logger_sample_packet_t;

#define LOGGER_SAMPLE_PACKET( p_type, p_sample ) { p_type, sizeof(p_sample), p_sample }

static const logger_sample_packet_t logger_sample_packets[] = {
    LOGGER_SAMPLE_PACKET(picoquic_packet_initial, logger_ini_packet),
    LOGGER_SAMPLE_PACKET(picoquic_packet_handshake, logger_hnds_packet),
    LOGGER_SAMPLE_PACKET(picoquic_packet_0rtt_protected, logger_0rtt_packet),
    LOGGER_SAMPLE_PACKET(picoquic_packet_1rtt_protected, logger_1rtt_packet),
    LOGGER_SAMPLE_PACKET(picoquic_packet_version_negotiation, logger_vnego_packet),
    LOGGER_SAMPLE_PACKET(picoquic_packet_retry, logger_retry_packet),
};

static size_t nb_logger_sample_packets = sizeof(logger_sample_packets) / sizeof(logger_sample_packet_t);


void logger_test_packets(picoquic_cnx_t* cnx)
{
    uint64_t current_time = 1234567890ull;
    picoquic_connection_id_t srce_cnx_id = { { 0 }, 0 };
    struct st_picoquic_packet_header_t ph = { 0 };

    for (size_t i = 0; i < nb_logger_sample_packets; i++) {
        memset(&ph, 0, sizeof(struct st_picoquic_packet_header_t));

        ph.ptype = logger_sample_packets[i].p_type;
        ph.dest_cnx_id = logger_test_cid;
        ph.srce_cnx_id = srce_cnx_id;
        ph.pn64 = i;
        ph.pn = (uint32_t)i;
        ph.payload_length = logger_sample_packets[i].p_size;

        picoquic_log_packet(cnx, cnx->path[0], (int)i & 1, current_time, &ph,
            logger_sample_packets[i].p_bytes, logger_sample_packets[i].p_size);

    }

    /* Report that a packet was dropped due to padding error */
    memset(&ph, 0, sizeof(struct st_picoquic_packet_header_t));
    picoquic_log_dropped_packet(cnx, cnx->path[0], &ph, 543,
        PICOQUIC_ERROR_PADDING_PACKET, NULL, current_time);
    /* Report that a packet was dropped due to non error */
    ph.ptype = picoquic_packet_initial;
    ph.dest_cnx_id = logger_test_cid;
    ph.srce_cnx_id = srce_cnx_id;
    ph.pn64 = 123456;
    ph.pn = (uint32_t)123456;
    ph.payload_length = 227;
    picoquic_log_dropped_packet(cnx, cnx->path[0], &ph, 227,
        PICOQUIC_ERROR_AEAD_CHECK, NULL, current_time);
}

void logger_test_pdus(picoquic_quic_t* quic, picoquic_cnx_t* cnx)
{
    uint64_t current_time = cnx->start_time + 12345000;
    uint64_t val64 = 0x123456789abcdef0ull;
    struct sockaddr_in6 s6_1 = { 0 };
    struct sockaddr_in6 s6_2 = { 0 };
    struct sockaddr_in s4_1 = { 0 };
    struct sockaddr_in s4_2 = { 0 };

    s6_1.sin6_family = AF_INET6;
    s6_1.sin6_port = htons(443);
    memset(&s6_1.sin6_addr, 0x20, 16);
    s6_2.sin6_family = AF_INET6;
    s6_2.sin6_port = htons(12345);
    memset(&s6_2.sin6_addr, 0x20, 2);
    memset(((uint8_t*)&s6_2.sin6_addr)+14, 0xFF, 2);
    s4_1.sin_family = AF_INET;
    s4_1.sin_port = htons(443);
    memset(&s4_1.sin_addr, 0x01, 4);
    s4_2.sin_family = AF_INET;
    s4_2.sin_port = htons(12345);
    memset(&s4_2.sin_addr, 0x22, 4);


    picoquic_log_pdu(cnx, 1, current_time,
        (struct sockaddr*)&s6_1, (struct sockaddr*)&s6_2, 1234, 0, 0);
    picoquic_log_pdu(cnx, 0, current_time,
        (struct sockaddr*)&s4_1, (struct sockaddr*)&s4_2, 55, 0, 0);

    picoquic_log_quic_pdu(quic, 0, current_time, val64,
        (struct sockaddr*)&s6_2, (struct sockaddr*)&s6_1, 1234);
    picoquic_log_quic_pdu(quic, 1, current_time, val64,
        (struct sockaddr*)&s4_2, (struct sockaddr*)&s4_1, 55);
}


int logger_test(void)
{
    FILE* F = NULL;
    int ret = 0;
    uint8_t buffer[PICOQUIC_MAX_PACKET_SIZE];
    uint8_t fuzz_buffer[PICOQUIC_MAX_PACKET_SIZE];
    uint64_t random_context = 0xF00BAB;
    struct sockaddr_in6 saddr = { 0 };
    picoquic_cnx_t * cnx = NULL;
    picoquic_quic_t * quic = NULL;
    uint64_t simulated_time = 123456789;
    uint64_t running_sum = 0;

    quic = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);

    saddr.sin6_family = AF_INET6;
    saddr.sin6_port = 443;
    memset(&saddr.sin6_addr, 0x20, 16);

    if (quic == NULL) {
        DBG_PRINTF("%s", "Cannot create QUIC context\n");
        ret = -1;
    }
    else if ((cnx = picoquic_create_cnx(quic, logger_test_cid, logger_test_cid, (struct sockaddr*)&saddr,
        simulated_time, 0, "test-sni", "test-alpn", 1)) == NULL) {
        DBG_PRINTF("%s", "Cannot create CNX context\n");
        ret = -1;
    }
    else if (picoquic_set_textlog(quic, log_test_file) != 0) {
        DBG_PRINTF("failed to open file:%s\n", log_test_file);
        ret = -1;
    }
    else {
        /* Peeking inside the logging API to extract F_log, as the unit tests bypass the API */
        FILE* F_log = (FILE*) quic->log_params[0];
        for (size_t i = 0; i < nb_test_skip_list; i++) {
            picoquic_textlog_frames(F_log, 0, test_skip_list[i].val, test_skip_list[i].len);
        }
        /* Also log a one-byte-short version of each good frame, to exercise the
         * "ran out of bytes mid-parse" branch of each per-frame-type text log
         * function -- same truncation idiom already used by frames_repeat_test. */
        for (size_t i = 0; i < nb_test_skip_list; i++) {
            if (test_skip_list[i].len > 1 && !test_skip_list[i].is_pure_ack) {
                picoquic_textlog_frames(F_log, 0, test_skip_list[i].val, test_skip_list[i].len - 1);
            }
        }
        for (size_t i = 0; i < nb_test_frame_error_list; i++) {
            picoquic_textlog_frames(F_log, 0, test_frame_error_list[i].val, test_frame_error_list[i].len);
        }
        fprintf(F_log, "\n");
        /* hack: set the parameter cnx->log_ctx[0], because the connection was not set 
         * properly, and because we are only logging with text_log */
        cnx->log_ctx[0] = F_log;
        picoquic_log_tls_ticket(cnx,
            log_test_ticket, (uint16_t) sizeof(log_test_ticket));

        picoquic_log_app_message(cnx, "%s.", "This is an app message test");
        picoquic_log_app_message(cnx, "This is app message test #%d, severity %d.", 1, 2);

        fprintf(F_log, "\n");
        logger_test_packets(cnx);
        logger_test_pdus(quic, cnx);

        /* Exercise buffered-packet, packet-lost, quic-level app-message, and flush
         * logging, which were previously never called by any test. */
        picoquic_log_buffered_packet(cnx, cnx->path[0], picoquic_packet_initial, simulated_time);
        picoquic_log_packet_lost(cnx, cnx->path[0], picoquic_packet_1rtt_protected, 42,
            "test_trigger", (picoquic_connection_id_t*)&logger_test_cid, 123, simulated_time);
        picoquic_log_context_free_app_message(quic, &logger_test_cid,
            "Context free app message test #%d.", 1);
        picoquic_log_flush(cnx);

        (void)picoquic_file_close(F_log);
        /* Manually remove the reference to the text log in the QUIC context
        * so as to not interfere with the next tests
        */
        cnx->log_ctx[0] = NULL;
        quic->log_fns[0] = NULL;
        quic->log_params[0] = NULL;
    }

    if (ret == 0) {
        char log_test_ref[512];

        ret = picoquic_get_input_path(log_test_ref, sizeof(log_test_ref), picoquic_solution_dir, LOG_TEST_REF);

        if (ret != 0) {
            DBG_PRINTF("%s", "Cannot set the log ref file name.\n");
        }
        else {
            ret = picoquic_test_compare_text_files(log_test_file, log_test_ref);
        }
    }

    /* Create a set of randomized packets. Verify that they can be logged without
     * causing the dreaded "Unknown frame" message */

    for (size_t i = 0; ret == 0 && i < 100; i++) {
        char log_line[1024];
        size_t bytes_max = format_random_packet(buffer, sizeof(buffer), &random_context, -1);
        FILE* F_log = NULL;

        if (picoquic_set_textlog(quic, log_packet_test_file) != 0) {
            DBG_PRINTF("failed to open file:%s\n", log_packet_test_file);
            ret = -1;
        }
        else {
            F_log = (FILE*)quic->log_params[0];
            ret &= fprintf(F_log, "Log packet test #%d\n", (int)i);
            picoquic_textlog_frames(F_log, 0, buffer, bytes_max);
            F_log = picoquic_file_close(F_log);
            cnx->log_ctx[0] = NULL;
            quic->log_fns[0] = NULL;
            quic->log_params[0] = NULL;
        }

        if ((F = picoquic_file_open(log_packet_test_file, "r")) == NULL) {
            DBG_PRINTF("failed to open file:%s\n", log_packet_test_file);
            ret = PICOQUIC_ERROR_INVALID_FILE;
            break;
        } else {
            while (fgets(log_line, (int)sizeof(log_line), F) != NULL) {
                /* skip blanks */
                size_t byte_index = 0;

                while (byte_index < sizeof(log_line) &&
                    (log_line[byte_index] == ' ' || log_line[byte_index] == '\t')) {
                    byte_index++;
                }

                if (byte_index + 7u < sizeof(log_line) &&
                    memcmp(&log_line[byte_index], "Unknown", 7) == 0)
                {
                    DBG_PRINTF("Packet log test #%d failed, unknown frame.\n", (int)i);
                    ret = -1;
                    break;
                }
            }
            (void)picoquic_file_close(F);
        }
    }

    /* Log a series of known bad packets  */
    for (size_t i = 0; ret == 0 && i < nb_test_frame_error_list; i++) {
        for (int sharp_end = 0; ret == 0 && sharp_end < 2; sharp_end++) {
            uint8_t extra_bytes[4] = { 0, 0, 0, 0 };
            size_t bytes_max = 0;
            FILE* F_log = NULL;

            if (picoquic_set_textlog(quic, log_error_test_file) != 0) {
                DBG_PRINTF("failed to open file:%s\n", log_error_test_file);
                ret = -1;
                break;
            }
            F_log = (FILE*)quic->log_params[0];
            fprintf(F_log, "Running_sum: %" PRIx64 "\n", running_sum);
            memcpy(buffer, test_frame_error_list[i].val, test_frame_error_list[i].len);
            bytes_max = test_frame_error_list[i].len;
            if (test_frame_error_list[i].must_be_last == 0 && sharp_end == 0) {
                /* add some padding to check that the end of frame is detected properly */
                memcpy(buffer + bytes_max, extra_bytes, sizeof(extra_bytes));
                bytes_max += sizeof(extra_bytes);
            }

            picoquic_textlog_frames(F_log, 0, buffer, bytes_max);


            F_log = picoquic_file_close(F_log);
            cnx->log_ctx[0] = NULL;
            quic->log_fns[0] = NULL;
            quic->log_params[0] = NULL;
            running_sum += picoquic_sum_text_file(log_error_test_file);
        }
    }

    /* Do a minimal fuzz test */
    for (size_t i = 0; ret == 0 && i < 100; i++) {
        size_t bytes_max = format_random_packet(buffer, sizeof(buffer), &random_context, -1);
        FILE* F_log = NULL;

        if (picoquic_set_textlog(quic, log_fuzz_test_file) != 0) {
            DBG_PRINTF("failed to open file:%s\n", log_fuzz_test_file);
            ret = PICOQUIC_ERROR_INVALID_FILE;
            break;
        }
        F_log = (FILE*)quic->log_params[0];
        ret &= (fprintf(F_log, "Log fuzz test #%d, sum: %" PRIx64 "\n",
            (int)i, running_sum) > 0);
        picoquic_textlog_frames(F_log, 0, buffer, bytes_max);

        /* Attempt to log fuzzed packets, and hope nothing crashes */
        for (size_t j = 0; j < 100; j++) {
            ret &= fprintf(F_log, "Log fuzz test #%d, packet %d\n", (int)i, (int)j);
            fflush(F_log);
            skip_test_fuzz_packet(fuzz_buffer, buffer, bytes_max, &random_context);
            picoquic_textlog_frames(F_log, 0, fuzz_buffer, bytes_max);
        }
        F_log = picoquic_file_close(F_log);
        cnx->log_ctx[0] = NULL;
        quic->log_fns[0] = NULL;
        quic->log_params[0] = NULL;
        running_sum += picoquic_sum_text_file(log_fuzz_test_file);
    }

    if (quic != NULL) {
        picoquic_free(quic);
    }

    return ret;
}

// Test of binary logs.

void binlog_new_connection(picoquic_cnx_t* cnx, void* log_param, void** log_ctx);

void binlog_packet(FILE* f, const picoquic_connection_id_t* cid, uint64_t path_id, int receiving, uint64_t current_time,
    const picoquic_packet_header* ph, const uint8_t* bytes, size_t bytes_max);

/* picoquic_log_app_message_v takes a va_list directly and has no internal caller of its
 * own -- picoquic_log_app_message (the variadic public entry point, already exercised
 * elsewhere) builds the va_list itself and calls this. Give it one here too. */
static void binlog_test_app_message_v(picoquic_cnx_t* cnx, const char* fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    picoquic_log_app_message_v(cnx, fmt, args);
    va_end(args);
}

/* Exercise binlog/qlog event kinds that no earlier test ever produced: pdu, packet
 * lost/dropped/buffered, alpn/param update, congestion control dump, and the
 * version-negotiation/retry packet-payload rendering (a single opaque blob, unlike
 * the TLV frame sequence of a regular packet). */
static void binlog_test_extra_events(picoquic_cnx_t* cnx, const picoquic_connection_id_t* dcid, uint64_t current_time)
{
    struct sockaddr_in addr_peer4;
    struct sockaddr_in addr_local4;
    struct sockaddr_in6 addr_peer6;
    struct sockaddr_in6 addr_local6;
    picoquic_packet_header ph;
    static const uint8_t alpn_bytes[] = { 't', 'e', 's', 't', '-', 'a', 'l', 'p', 'n' };
    static const uint8_t vn_versions[] = { 0, 0, 0, 1, 0xff, 0, 0, 0x1d };
    /* The last version has only 1 byte. */
    static const uint8_t vn_versions_truncated[] = { 0, 0, 0, 1, 0xff, 0, 0, 0x1d, 0xa1 };
    /* A token of 8 bytes and an integrity tag of 16 bytes. */
    static const uint8_t retry_content[] = { 1, 2, 3, 4, 5, 6, 7, 8,
        0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf };
    static const uint8_t fake_ticket_bytes[] = { 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7 };

    memset(&addr_peer4, 0, sizeof(addr_peer4));
    addr_peer4.sin_family = AF_INET;
    addr_peer4.sin_port = htons(4433);
    memset(&addr_peer4.sin_addr, 0x30, sizeof(addr_peer4.sin_addr));
    memset(&addr_local4, 0, sizeof(addr_local4));
    addr_local4.sin_family = AF_INET;
    addr_local4.sin_port = htons(4433);
    memset(&addr_local4.sin_addr, 0x31, sizeof(addr_local4.sin_addr));

    memset(&addr_peer6, 0, sizeof(addr_peer6));
    addr_peer6.sin6_family = AF_INET6;
    addr_peer6.sin6_port = htons(4433);
    memset(&addr_peer6.sin6_addr, 0x30, sizeof(addr_peer6.sin6_addr));
    memset(&addr_local6, 0, sizeof(addr_local6));
    addr_local6.sin6_family = AF_INET6;
    addr_local6.sin6_port = htons(4433);
    memset(&addr_local6.sin6_addr, 0x31, sizeof(addr_local6.sin6_addr));

    /* One PDU of each family: bytewrite_addr now writes a protocol-defined marker (4 or
     * 6), not the platform's raw sa_family_t, so both are safe to log to a reference
     * file compared byte-for-byte across platforms -- see bytestream.c. */
    picoquic_log_pdu(cnx, 1, current_time, (struct sockaddr*)&addr_peer4, (struct sockaddr*)&addr_local4, 1200, 0, 0);
    picoquic_log_pdu(cnx, 1, current_time, (struct sockaddr*)&addr_peer6, (struct sockaddr*)&addr_local6, 1200, 0, 0);

    picoquic_log_packet_lost(cnx, cnx->path[0], picoquic_packet_1rtt_protected, 42,
        "test_trigger", (picoquic_connection_id_t*)dcid, 123, current_time);

    memset(&ph, 0, sizeof(ph));
    ph.ptype = picoquic_packet_initial;
    ph.dest_cnx_id = *dcid;
    picoquic_log_dropped_packet(cnx, cnx->path[0], &ph, 227, PICOQUIC_ERROR_AEAD_CHECK, NULL, current_time);

    picoquic_log_buffered_packet(cnx, cnx->path[0], picoquic_packet_initial, current_time);

    picoquic_log_negotiated_alpn(cnx, 1, NULL, 0, alpn_bytes, sizeof(alpn_bytes), NULL, 0);
    picoquic_log_transport_extension(cnx, 1, 0, NULL);

    cnx->path[0]->is_cc_data_updated = 1;
    picoquic_log_cc_dump(cnx, current_time);

    picoquic_log_tls_ticket(cnx, (uint8_t*)fake_ticket_bytes, (uint16_t)sizeof(fake_ticket_bytes));
    binlog_test_app_message_v(cnx, "extra event test message #%d", 1);

    memset(&ph, 0, sizeof(ph));
    ph.ptype = picoquic_packet_version_negotiation;
    ph.dest_cnx_id = *dcid;
    ph.payload_length = sizeof(vn_versions);
    binlog_packet((FILE*)cnx->log_ctx[0], dcid, 0, 0, current_time, &ph, vn_versions, sizeof(vn_versions));

    memset(&ph, 0, sizeof(ph));
    ph.ptype = picoquic_packet_retry;
    ph.dest_cnx_id = *dcid;
    ph.payload_length = sizeof(retry_content);
    binlog_packet((FILE*)cnx->log_ctx[0], dcid, 0, 0, current_time, &ph, retry_content, sizeof(retry_content));

    memset(&ph, 0, sizeof(ph));
    ph.ptype = picoquic_packet_version_negotiation;
    ph.dest_cnx_id = *dcid;
    ph.payload_length = sizeof(vn_versions_truncated);
    binlog_packet((FILE*)cnx->log_ctx[0], dcid, 0, 0, current_time, &ph, vn_versions_truncated, sizeof(vn_versions_truncated));

    /* A retry packet with only the integrity tag. */
    memset(&ph, 0, sizeof(ph));
    ph.ptype = picoquic_packet_retry;
    ph.dest_cnx_id = *dcid;
    ph.payload_length = sizeof(retry_content) - 8;
    binlog_packet((FILE*)cnx->log_ctx[0], dcid, 0, 0, current_time, &ph, retry_content + 8, sizeof(retry_content) - 8);

    picoquic_log_flush(cnx);
}

int binlog_test(void)
{
    uint8_t buffer[PICOQUIC_MAX_PACKET_SIZE];
    uint8_t fuzz_buffer[PICOQUIC_MAX_PACKET_SIZE];
    uint64_t random_context = 0xF00BAB;
    int ret = 0;

    const picoquic_connection_id_t initial_cid = {
        { 1, 2, 3, 4 }, 4
    };

    const picoquic_connection_id_t dest_cid = {
        { 5, 6, 7, 8 }, 4
    };

    char log_test_ref[512];
    int ret_bin = picoquic_get_input_path(log_test_ref, sizeof(log_test_ref), picoquic_solution_dir, BINLOG_TEST_REF);

    char qlog_test_ref[512];
    int ret_qlog = picoquic_get_input_path(qlog_test_ref, sizeof(qlog_test_ref), picoquic_solution_dir, QLOG_TEST_REF);

    uint64_t simulated_time = 0;
    picoquic_quic_t* quic = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);

    if (quic == NULL) {
        DBG_PRINTF("%s", "Cannot create QUIC context\n");
        ret = -1;
    } else if (ret_bin != 0 || ret_qlog != 0) {
        DBG_PRINTF("%s", "Cannot set the log ref file name.\n");
        ret = -1;
    }
    else {
        picoquic_set_binlog(quic, ".");        
        (void)picoquic_set_default_spinbit_policy(quic, picoquic_spinbit_null);

        struct sockaddr_in saddr;
        memset(&saddr, 0, sizeof(struct sockaddr_in));
        picoquic_cnx_t* cnx = picoquic_create_cnx(quic, initial_cid, dest_cid, (struct sockaddr*) & saddr,
            simulated_time, 0, "test-sni", "test-alpn", 1);

        if (cnx == NULL) {
            DBG_PRINTF("%s", "Cannot create QUIC CNX context\n");
            ret = -1;
        }
        else {
            picoquic_log_new_connection(cnx);
            /* Log of good packets */
            for (size_t i = 0; i < nb_test_skip_list; i++) {

                picoquic_packet_header ph;
                memset(&ph, 0, sizeof(ph));

                ph.ptype = picoquic_packet_1rtt_protected;
                ph.pn64 = i;
                ph.dest_cnx_id = initial_cid;
                ph.srce_cnx_id = dest_cid;

                ph.offset = 0;
                ph.payload_length = test_skip_list[i].len;

                binlog_packet((FILE*)cnx->log_ctx[0], &initial_cid, 0, 0, 0, &ph, test_skip_list[i].val, test_skip_list[i].len);
            }
            /* Log a one-byte-short version of each good frame, to exercise the "ran out
             * of bytes mid-parse" branch of each per-frame-type binlog write function --
             * same truncation idiom already used by frames_repeat_test. */
            for (size_t i = 0; i < nb_test_skip_list; i++) {
                if (test_skip_list[i].len > 1 && !test_skip_list[i].is_pure_ack) {
                    picoquic_packet_header ph;
                    memset(&ph, 0, sizeof(ph));

                    ph.ptype = picoquic_packet_1rtt_protected;
                    ph.pn64 = i;
                    ph.dest_cnx_id = initial_cid;
                    ph.srce_cnx_id = dest_cid;

                    ph.offset = 0;
                    ph.payload_length = test_skip_list[i].len - 1;

                    binlog_packet((FILE*)cnx->log_ctx[0], &initial_cid, 0, 0, 0, &ph, test_skip_list[i].val, test_skip_list[i].len - 1);
                }
            }
            /* Log of bad backets */
            for (size_t i = 0; i < nb_test_frame_error_list; i++) {
                picoquic_packet_header ph;
                memset(&ph, 0, sizeof(ph));

                ph.ptype = picoquic_packet_1rtt_protected;
                ph.pn64 = i;
                ph.dest_cnx_id = initial_cid;
                ph.srce_cnx_id = dest_cid;

                ph.offset = 0;
                ph.payload_length = test_frame_error_list[i].len;

                binlog_packet((FILE*)cnx->log_ctx[0], &initial_cid, 0, 0, 0, &ph, test_frame_error_list[i].val, test_frame_error_list[i].len);
            }
            binlog_test_extra_events(cnx, &initial_cid, simulated_time);
            picoquic_delete_cnx(cnx);
        }
    }

    picoquic_free(quic);

    if (ret == 0) {
        ret_bin = picoquic_test_compare_binary_files(binlog_test_file, log_test_ref);
        if (ret_bin != 0) {
            DBG_PRINTF("%s", "Unexpected content in binary log file.\n");
        }

        /* Convert to QLOG and verify */
        uint64_t log_time = 0;
        uint16_t flags;
        FILE* f_binlog = picoquic_open_cc_log_file_for_read(binlog_test_file, &flags, &log_time);
        
        ret = qlog_convert(&initial_cid, f_binlog, binlog_test_file, NULL, ".", flags);
        if (ret != 0) {
            DBG_PRINTF("%s", "Cannot convert the binary log into QLOG.\n");
        } else {
            /* A text diff against the reference file cannot catch a bug baked into the
             * reference file itself (e.g. a frame-rendering off-by-one), so also check
             * the generated file is structurally valid JSON. */
            ret_qlog = picoquic_check_json_well_formed(qlog_test_file);
            if (ret_qlog != 0) {
                DBG_PRINTF("%s", "Generated QLOG file is not well-formed JSON.\n");
            }
            /* When changing the reference QLOG file please verify the new file at:
                https://qvis.edm.uhasselt.be/#/files */
            if (ret_qlog == 0) {
                ret_qlog = picoquic_test_compare_text_files(qlog_test_file, qlog_test_ref);
                if (ret_qlog != 0) {
                    DBG_PRINTF("%s", "Unexpected content in QLOG log file.\n");
                }
            }
        }

        if (ret_bin != 0 || ret_qlog != 0) {
            ret = -1;
        }
    }


    /* Log a series of known bad packets  */
    for (size_t i = 0; ret == 0 && i < nb_test_frame_error_list; i++) {
        for (int sharp_end = 0; ret == 0 && sharp_end < 2; sharp_end++) {
            uint8_t extra_bytes[4] = { 0, 0, 0, 0 };
            size_t bytes_max = 0;
            FILE* F = NULL;

            if ((F = picoquic_file_open(binlog_error_test_file, "wb")) == NULL) {
                DBG_PRINTF("failed to open file:%s\n", binlog_error_test_file);
                ret = PICOQUIC_ERROR_INVALID_FILE;
                break;
            }

            memcpy(buffer, test_frame_error_list[i].val, test_frame_error_list[i].len);
            bytes_max = test_frame_error_list[i].len;
            if (test_frame_error_list[i].must_be_last == 0 && sharp_end == 0) {
                /* add some padding to check that the end of frame is detected properly */
                memcpy(buffer + bytes_max, extra_bytes, sizeof(extra_bytes));
                bytes_max += sizeof(extra_bytes);
            }

            picoquic_binlog_frames(F, buffer, bytes_max);

            (void)picoquic_file_close(F);
        }
    }

    /* Do a minimal fuzz test */
    for (size_t i = 0; ret == 0 && i < 100; i++) {
        size_t bytes_max = format_random_packet(buffer, sizeof(buffer), &random_context, -1);
        FILE* F;

        if ((F = picoquic_file_open(binlog_fuzz_test_file, "wb")) == NULL) {
            DBG_PRINTF("failed to open file:%s\n", log_fuzz_test_file);
            ret = PICOQUIC_ERROR_INVALID_FILE;
            break;
        }

        picoquic_binlog_frames(F, buffer, bytes_max);

        /* Attempt to log fuzzed packets, and hope nothing crashes */
        for (size_t j = 0; j < 100; j++) {
            fflush(F);
            skip_test_fuzz_packet(fuzz_buffer, buffer, bytes_max, &random_context);
            picoquic_binlog_frames(F, fuzz_buffer, bytes_max);
        }
        (void)picoquic_file_close(F);
    }

    return ret;
}

#define UNIFIED_LOG_MULTI_TEXT_FILE "unified_log_multi_backend_test.txt"

/* Every picoquic_log_* dispatcher in unified_log.c fans out to each registered backend
 * via a loop over PICOQUIC_MAX_LOG_FUNCTIONS slots (for (i=0; i<MAX; i++) { if
 * (registered) {...} else break; }). Every test so far registers exactly one backend at
 * a time, so the "a second slot is also registered and gets invoked" branch was never
 * taken anywhere in that file. Register binlog and textlog together on the same
 * connection and replay the same event sequence already verified, per backend
 * individually, by binlog_test -- the point here is the fan-out itself, not re-checking
 * each backend's own rendering, so no new golden file is needed. */
int unified_log_multi_backend_test(void)
{
    int ret = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    uint64_t simulated_time = 0;
    struct sockaddr_in saddr;
    const picoquic_connection_id_t initial_cid = {
        { 7, 7, 7, 7 }, 4
    };

    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family = AF_INET;

    quic = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);

    if (quic == NULL) {
        ret = -1;
    }
    else if (picoquic_set_binlog(quic, ".") != 0 ||
        picoquic_set_textlog(quic, UNIFIED_LOG_MULTI_TEXT_FILE) != 0) {
        ret = -1;
    }
    else if ((cnx = picoquic_create_cnx(quic, initial_cid, picoquic_null_connection_id,
        (struct sockaddr*)&saddr, simulated_time, 0, "test-sni", "test-alpn", 1)) == NULL) {
        ret = -1;
    }
    else {
        picoquic_log_new_connection(cnx);

        if (cnx->log_ctx[0] == NULL || cnx->log_ctx[1] == NULL) {
            DBG_PRINTF("%s", "Expected two simultaneously registered log backends.");
            ret = -1;
        }
        else {
            binlog_test_extra_events(cnx, &initial_cid, simulated_time);
        }

        picoquic_log_close_connection(cnx);
        picoquic_delete_cnx(cnx);
    }

    if (quic != NULL) {
        picoquic_free(quic);
    }

    return ret;
}

/* Basic test of connection ID stash, part of migration support  */
static const picoquic_remote_cnxid_t stash_test_case[] = {
    { NULL,  1,{ { 0, 1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 4 },
{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
0 /* nb_path_references */, 0 /* needs_removal */, 0 /* retire_sent */, 0 /* retire_acked */, { 0 } },
{ NULL,  2,{ { 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 4 },
{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 },
0 /* nb_path_references */, 0 /* needs_removal */, 0 /* retire_sent */, 0 /* retire_acked */, { 0 } },
{ NULL,  3,{ { 2, 3, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 4 },
{ 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17 },
0 /* nb_path_references */, 0 /* needs_removal */, 0 /* retire_sent */, 0 /* retire_acked */, { 0 } }
};

static const picoquic_connection_id_t stash_test_init_local =
    { { 11, 11, 11, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 4 };

static const picoquic_connection_id_t stash_test_init_remote =
{ { 99, 99, 99, 99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 4 };

static const size_t nb_stash_test_case = sizeof(stash_test_case) / sizeof(picoquic_remote_cnxid_t);

static int cnxid_stash_compare(int test_mode, picoquic_remote_cnxid_t * stashed, size_t i)
{
    int ret = 0;

    if (stashed == NULL) {
        DBG_PRINTF("Test %d, cannot dequeue cnxid %d.\n", test_mode, i);
        ret = -1;
    }
    else if (stashed->sequence != stash_test_case[i].sequence) {
        DBG_PRINTF("Test %d, cnxid %d, sequence %d instead of %d.\n", test_mode, i,
            stashed->sequence, stash_test_case[i].sequence);
        ret = -1;
    }
    else if (picoquic_compare_connection_id(&stashed->cnx_id, &stash_test_case[i].cnx_id) != 0) {
        DBG_PRINTF("Test %d, cnxid %d, CNXID values do not match.\n", test_mode, i);
        ret = -1;
    }
    else if (memcmp(&stashed->reset_secret, &stash_test_case[i].reset_secret, PICOQUIC_RESET_SECRET_SIZE) != 0) {
        DBG_PRINTF("Test %d, cnxid %d, secrets do not match.\n", test_mode, i);
        ret = -1;
    }

    return ret;
}

int cnxid_stash_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    struct sockaddr_in saddr;
    picoquic_quic_t * qclient = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);


    memset(&saddr, 0, sizeof(struct sockaddr_in));
    if (qclient == NULL) {
        DBG_PRINTF("%s", "Cannot create QUIC context\n");
        ret = -1;
    }

    /* First test: enqueue and dequeue immediately */
    /* Second test: enqueue all and then dequeue - verify order */
    /* Third test: enqueue all and then delete the connection */
    for (int test_mode = 0; ret == 0 && test_mode < 3; test_mode++) {
        picoquic_cnx_t * cnx = picoquic_create_cnx(qclient,
            picoquic_null_connection_id, picoquic_null_connection_id, (struct sockaddr *) &saddr,
            simulated_time, 0, "test-sni", "test-alpn", 1);

        picoquic_remote_cnxid_t * stashed = NULL;

        if (cnx == NULL) {
            DBG_PRINTF("%s", "Cannot create QUIC CNX context\n");
            ret = -1;
        } else {
            /* init the various connection id to a length compatible with test */
            cnx->path[0]->first_tuple->p_local_cnxid->cnx_id = stash_test_init_local;
            cnx->path[0]->first_tuple->p_remote_cnxid->cnx_id = stash_test_init_remote;
        }

        for (size_t i = 0; ret == 0 && i < nb_stash_test_case; i++) {
            uint64_t transport_error = picoquic_stash_remote_cnxid(cnx, 0, 0,
                stash_test_case[i].sequence, stash_test_case[i].cnx_id.id_len,
                stash_test_case[i].cnx_id.id, stash_test_case[i].reset_secret, &stashed);
            if (transport_error != 0) {
                DBG_PRINTF("Test %d, cannot stash cnxid %d, err 0x%" PRIx64 ".\n", test_mode, i, transport_error);
                ret = -1;
            } else {
                if (stashed == NULL) {
                    DBG_PRINTF("Test %d, cannot stash cnxid %d (duplicate).\n", test_mode, i);
                    ret = -1;
                }
                else if (test_mode == 0) {
                    stashed = picoquic_obtain_stashed_cnxid(cnx, 0);
                    stashed->nb_path_references++;
                    ret = cnxid_stash_compare(test_mode, stashed, i);
                }
            }
        }

        /* Dequeue all in mode 1, verify order */
        if (test_mode == 1) {
            for (size_t i = 0; ret == 0 && i < nb_stash_test_case; i++) {
                stashed = picoquic_obtain_stashed_cnxid(cnx, 0);
                stashed->nb_path_references++;
                ret = cnxid_stash_compare(test_mode, stashed, i);
            }
        }

        /* Verify nothing left in queue in mode 0, 1 */
        if (test_mode < 2) {
            stashed = picoquic_obtain_stashed_cnxid(cnx, 0);
            if (stashed != NULL) {
                DBG_PRINTF("Test %d, unexpected cnxid left, #%d.\n", test_mode, (int)stashed->sequence);
                ret = -1;
            }
        }

        /* Delete the connecton and free the stash */
        picoquic_delete_cnx(cnx);
    }

    if (qclient != NULL) {
        picoquic_free(qclient);
    }

    return ret;
}

int new_cnxid_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    struct sockaddr_in saddr;
    picoquic_quic_t * qclient = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);
    picoquic_cnx_t * cnx = NULL;
    uint8_t frame_buffer[256];
    size_t consumed = 0;

    memset(&saddr, 0, sizeof(struct sockaddr_in));
    saddr.sin_family = AF_INET;
    saddr.sin_port = 1000;

    if (qclient == NULL) {
        DBG_PRINTF("%s", "Cannot create QUIC context\n");
        ret = -1;
    } else {
        cnx = picoquic_create_cnx(qclient,
            picoquic_null_connection_id, picoquic_null_connection_id, (struct sockaddr *) &saddr,
            simulated_time, 0, "test-sni", "test-alpn", 1);

        if (cnx == NULL) {
            DBG_PRINTF("%s", "Cannot create QUIC CNX context\n");
            ret = -1;
        }
        else {
            /* Create a new local CID */
            picoquic_local_cnxid_t* local_cid = picoquic_create_local_cnxid(cnx, 0, NULL, simulated_time);
            picoquic_local_cnxid_list_t* local_cid_list = cnx->first_local_cnxid_list;
            
            if (local_cid == NULL || local_cid_list == NULL) {
                DBG_PRINTF("%s", "Cannot create local cnxid\n");
                ret = -1;
            }

            if (local_cid_list->nb_local_cnxid != 2) {
                DBG_PRINTF("Expected 2 CID, got %d\n", local_cid_list->nb_local_cnxid);
                ret = -1;
            }
            else if (local_cid_list->local_cnxid_first == NULL || local_cid_list->local_cnxid_first->next == NULL) {
                DBG_PRINTF("%s", "Pointer to CID is NULL in cnx context\n");
                ret = -1;
            }

            if (ret == 0) {
                int more_data = 0;
                int is_pure_ack = 1;
                uint8_t* bytes_next = picoquic_format_new_connection_id_frame(cnx, local_cid_list, frame_buffer, frame_buffer + sizeof(frame_buffer),
                    &more_data, &is_pure_ack, local_cid);

                consumed = bytes_next - frame_buffer;

                if (consumed == 0) {
                    ret = -1;
                    DBG_PRINTF("Cannot encode new connection ID frame, ret = %x\n", ret);
                }
            }

            if (ret == 0) {
                size_t skipped = 0;
                int pure_ack = 0;

                ret = picoquic_skip_frame(frame_buffer, sizeof(frame_buffer), &skipped, &pure_ack);

                if (ret != 0) {
                    DBG_PRINTF("Cannot skip connection ID frame, ret = %x\n", ret);
                }
                else if (skipped != consumed) {
                    DBG_PRINTF("Skipped %d bytes instead of %d\n", (int)skipped, (int)consumed);
                    ret = -1;
                }
                else if (pure_ack != 0) {
                    DBG_PRINTF("Pure ACK = %d instead of 0\n", (int)pure_ack);
                    ret = -1;
                }
            }
            /* Delete the connecton and free the stash */
            picoquic_delete_cnx(cnx);
        }

        picoquic_free(qclient);
    }

    return ret;
}

/*
 * Test the copy for retransmit function
 */

#define SPLIT_FRAME_TEST_SOURCE_CONTENT_67 \
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, \
   11, 12, 13, 14, 15, 16, 17, 18, 19, 20, \
   21, 22, 23, 24, 25, 26, 27, 28, 29, 30, \
   31, 32, 33, 34, 35, 36, 37, 38, 39, 40, \
   41, 42, 43, 44, 45, 46, 47, 48, 49, 50, \
   51, 52, 53, 54, 55, 56, 57, 58, 59, 60, \
   61, 62, 63, 64, 65, 66, 67

#define SPLIT_FRAME_TEST_SOURCE_CONTENT_INIT_32 \
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, \
   11, 12, 13, 14, 15, 16, 17, 18, 19, 20, \
   21, 22, 23, 24, 25, 26, 27, 28, 29, 30, \
   31, 32

#define SPLIT_FRAME_TEST_SOURCE_CONTENT_LAST_35 \
   33, 34, 35, 36, 37, 38, 39, 40, \
   41, 42, 43, 44, 45, 46, 47, 48, 49, 50, \
   51, 52, 53, 54, 55, 56, 57, 58, 59, 60, \
   61, 62, 63, 64, 65, 66, 67

#define COPY_PACKET_CID_DEST 1,2,3,4,5,6,7,8

#define SIZEOF_CID_DEST 8

#define COPY_PACKET_HEADER_1RTT 0x43, COPY_PACKET_CID_DEST, 0, 0, 0, 1

#define SIZEOF_1RTT_HEADER (SIZEOF_CID_DEST + 5)

#define SPLIT_FRAME_TEST_SOURCE_68_77 68,69,70,71,72,73,74,75,76,77

static uint8_t ct_stream0_data[] = { SPLIT_FRAME_TEST_SOURCE_CONTENT_67, SPLIT_FRAME_TEST_SOURCE_68_77 };

static uint8_t ct_test_packet1[] = {
    COPY_PACKET_HEADER_1RTT,
    picoquic_frame_type_stream_range_min | 2, 0x00, 0x40, 67,
    SPLIT_FRAME_TEST_SOURCE_CONTENT_67
};

static uint8_t ct_test_packet2[] = {
    COPY_PACKET_HEADER_1RTT,
    picoquic_frame_type_stream_range_min, 0x00,
    SPLIT_FRAME_TEST_SOURCE_CONTENT_67 };

static uint8_t ct_test_packet3[] = {
    COPY_PACKET_HEADER_1RTT,
    picoquic_frame_type_stream_range_min, 0x00,
    SPLIT_FRAME_TEST_SOURCE_CONTENT_67, SPLIT_FRAME_TEST_SOURCE_68_77
};

static uint8_t ct_test_packet4[] = {
    COPY_PACKET_HEADER_1RTT,
    picoquic_frame_type_stream_range_min | 6, 0x00, 0x40, 67, 0x0A,
    SPLIT_FRAME_TEST_SOURCE_68_77,
    picoquic_frame_type_stream_range_min, 0x00,
    SPLIT_FRAME_TEST_SOURCE_CONTENT_67
};

uint8_t ct_test_packet4_first_frame[] = {
    picoquic_frame_type_stream_range_min | 6, 0x00, 0x40, 67, 0x0A,
    SPLIT_FRAME_TEST_SOURCE_68_77 };

static uint8_t ct_test_packet5[] = {
    COPY_PACKET_HEADER_1RTT,
    picoquic_frame_type_stream_range_min | 6, 0x00, 0x40, 67, 0x0A,
    SPLIT_FRAME_TEST_SOURCE_68_77,
    picoquic_frame_type_stream_range_min | 2, 0x00, 0x40, 67,
    SPLIT_FRAME_TEST_SOURCE_CONTENT_67
};

static uint8_t ct_test_packet6[] = {
    COPY_PACKET_HEADER_1RTT,
    picoquic_frame_type_stream_range_min | 6, 0x00, 0x40, 67, 0x0A,
    SPLIT_FRAME_TEST_SOURCE_68_77,
    picoquic_frame_type_stream_range_min, 0x00,
    SPLIT_FRAME_TEST_SOURCE_CONTENT_INIT_32
};

static uint8_t ct_test_mtu_probe[] = {
    COPY_PACKET_HEADER_1RTT,
    picoquic_frame_type_ping,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
};

static uint8_t ct_test_ack[] = {
    COPY_PACKET_HEADER_1RTT,
    picoquic_frame_type_ack,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
};

typedef struct st_copy_retransmit_test_case_t {
    uint8_t* packet;
    uint32_t packet_length;
    uint32_t offset;
    int is_mtu_probe;
    int is_ack_trap;
    size_t copy_max;
    uint8_t* b1_expected;
    size_t b1_length;
    size_t b1_offset;
    uint8_t* b2_expected;
    size_t b2_length;
    uint8_t* b3_expected;
    size_t b3_length;
    int is_pure_ack_expected;
} copy_retransmit_test_case_t;

static copy_retransmit_test_case_t copy_retransmit_case[] = {
    {
        ct_test_packet1,
        (uint32_t) sizeof(ct_test_packet1),
        (uint32_t) SIZEOF_1RTT_HEADER,
        0,
        0,
        PICOQUIC_MAX_PACKET_SIZE,
        ct_test_packet1,
        (uint32_t) SIZEOF_1RTT_HEADER,
        (uint32_t) SIZEOF_1RTT_HEADER,
        ct_test_packet1 + SIZEOF_1RTT_HEADER,
        sizeof(ct_test_packet1) - SIZEOF_1RTT_HEADER,
        NULL,
        0,
        0
    },
    {
        ct_test_packet2,
        (uint32_t)sizeof(ct_test_packet2),
        (uint32_t) SIZEOF_1RTT_HEADER,
        0,
        0,
        PICOQUIC_MAX_PACKET_SIZE,
        ct_test_packet1,
        (uint32_t)SIZEOF_1RTT_HEADER,
        (uint32_t) SIZEOF_1RTT_HEADER,
        ct_test_packet2 + SIZEOF_1RTT_HEADER,
        sizeof(ct_test_packet2) - SIZEOF_1RTT_HEADER,
        NULL,
        0,
        0
    },
    {
        ct_test_packet2,
        (uint32_t)sizeof(ct_test_packet2),
        (uint32_t) SIZEOF_1RTT_HEADER,
        0,
        0,
        (uint32_t) sizeof(ct_test_packet2),
        ct_test_packet2,
        (uint32_t)SIZEOF_1RTT_HEADER,
        (uint32_t) SIZEOF_1RTT_HEADER,
        ct_test_packet2 + SIZEOF_1RTT_HEADER,
        sizeof(ct_test_packet2) - SIZEOF_1RTT_HEADER,
        NULL,
        0,
        0
    },
    {
        ct_test_packet3,
        (uint32_t) sizeof(ct_test_packet3),
        (uint32_t) SIZEOF_1RTT_HEADER,
        0,
        0,
        (uint32_t) sizeof(ct_test_packet3),
        ct_test_packet3,
        (uint32_t)SIZEOF_1RTT_HEADER,
        (uint32_t) SIZEOF_1RTT_HEADER,
        ct_test_packet3 + SIZEOF_1RTT_HEADER,
        sizeof(ct_test_packet3) - SIZEOF_1RTT_HEADER,
        NULL,
        0,
        0
    },
    {
        ct_test_packet4,
        (uint32_t) sizeof(ct_test_packet4),
        (uint32_t) SIZEOF_1RTT_HEADER,
        0,
        0,
        (uint32_t) sizeof(ct_test_packet4),
        ct_test_packet4,
        (uint32_t)SIZEOF_1RTT_HEADER,
        (uint32_t) SIZEOF_1RTT_HEADER,
        ct_test_packet4_first_frame,
        sizeof(ct_test_packet4_first_frame),
        NULL,
        0,
        0
    },
    {
        ct_test_packet4,
        (uint32_t) sizeof(ct_test_packet4),
        (uint32_t) SIZEOF_1RTT_HEADER,
        0,
        0,
        PICOQUIC_MAX_PACKET_SIZE,
        ct_test_packet5,
        (uint32_t)SIZEOF_1RTT_HEADER,
        (uint32_t) SIZEOF_1RTT_HEADER,
        ct_test_packet4_first_frame,
        sizeof(ct_test_packet4_first_frame),
        NULL,
        0,
        0
    },
    {
        ct_test_packet4,
        (uint32_t) sizeof(ct_test_packet4),
        (uint32_t) SIZEOF_1RTT_HEADER,
        0,
        0,
        (uint32_t) sizeof(ct_test_packet6),
        ct_test_packet6,
        (uint32_t)SIZEOF_1RTT_HEADER,
        (uint32_t) SIZEOF_1RTT_HEADER,
        ct_test_packet4_first_frame,
        sizeof(ct_test_packet4_first_frame),
        NULL,
        0,
        0
    },
    {
        ct_test_mtu_probe,
        (uint32_t) sizeof(ct_test_mtu_probe),
        (uint32_t) SIZEOF_1RTT_HEADER,
        1,
        0,
        PICOQUIC_MAX_PACKET_SIZE,
        NULL, 0, 0,
        NULL, 0,
        NULL, 0,
        1
    },
    {
        ct_test_ack,
        (uint32_t)sizeof(ct_test_ack),
        (uint32_t)SIZEOF_1RTT_HEADER,
        0,
        1,
        (uint32_t)SIZEOF_1RTT_HEADER,
        NULL, 0, 0,
        NULL, 0,
        NULL, 0,
        1
    },
    {
        NULL,
        0,
        0,
        0,
        1,
        PICOQUIC_MAX_PACKET_SIZE,
        NULL, 0, 0,
        NULL, 0,
        NULL, 0,
        1
    }
};

size_t nb_copy_retransmit_case = sizeof(copy_retransmit_case) / sizeof(copy_retransmit_test_case_t);

int test_copy_for_retransmit(void)
{
    picoquic_quic_t * qtest = NULL;
    picoquic_cnx_t * cnx = NULL;
    int ret = 0;
    picoquic_packet_t old_p;
    uint8_t new_bytes[PICOQUIC_MAX_PACKET_SIZE];
    size_t length = 0;
    int packet_is_pure_ack = 0;
    int do_not_detect_spurious = 1;
    uint64_t simulated_time = 0;
    struct sockaddr_in saddr;

    memset(&saddr, 0, sizeof(struct sockaddr_in));

    /* Initialize the connection context */
    qtest = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);
    if (qtest == NULL) {
        DBG_PRINTF("%s", "Cannot create QUIC context\n");
        ret = -1;
    }

    /* Perform the tests */
    for (size_t i = 0; ret == 0 && i < nb_copy_retransmit_case; i++) {
        int add_to_data_repeat_queue = 0;

        cnx = picoquic_create_cnx(qtest,
            picoquic_null_connection_id, picoquic_null_connection_id, (struct sockaddr *) &saddr,
            simulated_time, 0, "test-sni", "test-alpn", 1);

        if (cnx == NULL) {
            DBG_PRINTF("%s", "Cannot create QUIC CNX context\n");
            ret = -1;
            break;
        }
        /* Initialize stream 0 */
        if ((ret = picoquic_add_to_stream(cnx, 0, ct_stream0_data, sizeof(ct_stream0_data), 0)) != 0) {
            DBG_PRINTF("%s", "Cannot initialize stream 0\n");
            ret = -1;
            break;
        }

        /* Initialize the old packet */
        memset(&old_p, 0, sizeof(picoquic_packet_t));
        if (copy_retransmit_case[i].packet_length > 0) {
            memcpy(old_p.bytes, copy_retransmit_case[i].packet, copy_retransmit_case[i].packet_length);
            old_p.length = copy_retransmit_case[i].packet_length;
        }
        old_p.offset = copy_retransmit_case[i].offset;
        old_p.is_mtu_probe = copy_retransmit_case[i].is_mtu_probe;
        old_p.is_ack_trap = copy_retransmit_case[i].is_ack_trap;
        old_p.send_path = cnx->path[0];

        length = copy_retransmit_case[i].b1_offset;

        ret = picoquic_copy_before_retransmit(&old_p, cnx, new_bytes,
            copy_retransmit_case[i].copy_max,
            &packet_is_pure_ack,
            &do_not_detect_spurious, 0,
            &length,
            &add_to_data_repeat_queue);

        if (ret != 0) {
            DBG_PRINTF("Cannot perform copy for test[%d]\n", i);
        } else if (packet_is_pure_ack != copy_retransmit_case[i].is_pure_ack_expected) {
            /* Check whether pure ack matches expectation */
            DBG_PRINTF("Is pure ack mismatch on test[%d], got %d\n", i,
                packet_is_pure_ack);
            ret = -1;
        }
        else if (!packet_is_pure_ack) {
            /* Compare bytes and length to expected */
            if (length != copy_retransmit_case[i].b1_length) {
                DBG_PRINTF("Length mismatch on test[%d], got %d vs %d\n", i,
                    packet_is_pure_ack, length,
                    copy_retransmit_case[i].b1_length);
                ret = -1;
            }
            else if (memcmp(new_bytes + copy_retransmit_case[i].b1_offset,
                copy_retransmit_case[i].b1_expected + copy_retransmit_case[i].b1_offset,
                length - copy_retransmit_case[i].b1_offset) != 0) {
                DBG_PRINTF("Value mismatch on test[%d]\n", i);
                ret = -1;
            }
            else {
                if (copy_retransmit_case[i].b2_expected == NULL) {
                    if (add_to_data_repeat_queue) {
                        DBG_PRINTF("Unexpected stream frame in test[%d]\n", i);
                        ret = -1;
                    }
                }
                else if (!add_to_data_repeat_queue) {
                    DBG_PRINTF("Missing stream frame in test[%d]\n", i);
                    ret = -1;
                }

                if (ret == 0) {
                    if (copy_retransmit_case[i].b3_expected == NULL) {
                        if (cnx->first_misc_frame != NULL) {
                            DBG_PRINTF("Unexpected misc frame in test[%d]\n", i);
                            ret = -1;
                        }
                    }
                    else if (cnx->first_misc_frame == NULL) {
                        DBG_PRINTF("Missing misc frame in test[%d]\n", i);
                        ret = -1;
                    }
                    else if (copy_retransmit_case[i].b3_length != cnx->first_misc_frame->length) {
                        DBG_PRINTF("Mismatching misc frame lenght in test[%d]\n", i);
                        ret = -1;
                    }
                    else if (memcmp(((uint8_t*)cnx->first_misc_frame) + sizeof(picoquic_misc_frame_header_t),
                        copy_retransmit_case[i].b3_expected, cnx->first_misc_frame->length) != 0) {
                        DBG_PRINTF("Mismatching misc frame in test[%d]\n", i);
                        ret = -1;
                    }
                }
            }
        }
        /* Free the extra frames */
        if (cnx != NULL) {
            picoquic_delete_cnx(cnx);
        }
    }

    /* Free the connection context */
    if (qtest != NULL) {
        picoquic_free(qtest);
    }
    return ret;
}


/* Test the formatting of frames queued in retransmit packets.
 * We assume an API that looks inside the queued packet, find the
 * next stream frame, and copy the next data for that frame.
 * We need to consider the following cases:
 * 
 * 1- Just one data frame in the packet, and it fits.
 * 2- Data frame does not fit in the packet, can only
 *    encode the first bytes, update the index.
 * 3- First bytes of data frame already sent, the
 *    reminder fits, send it all.
 * 4- First bytes of data frame already sent, the
 *    reminder does not fit, send first bytes only.
 * 5- Zero data, but need to send the FIN bit.
 * Add: same as 3..5, but without explicit length.
 * Add: same as 3..4, but FIN bit
 * Add: same as 3..4, no length, FIN bit.
 * Add: variants in which the outgoing frame must
 * use zero-length encoding.
 * Add: variants in which the outgoing frame must
 * use zero-length encoding and one extra pad byte.
 */

static size_t dataqueue_prepare_packet(
    picoquic_packet_t* packet, int has_length, int has_fin,
    uint64_t stream_id, uint64_t offset, size_t frame_data_length)
{
    uint8_t* bytes = packet->bytes;
    uint8_t* bytes_max = bytes + sizeof(packet->bytes);
    size_t copied_index;

    memset(packet, 0, sizeof(picoquic_packet_t));
    packet->offset = 12;
    packet->data_repeat_frame = 17;
    packet->data_repeat_index = 17;
    bytes += packet->data_repeat_frame;
    *bytes = picoquic_frame_type_stream_range_min;
    if (has_length) {
        *bytes |= 2;
    }
    if (has_fin) {
        *bytes |= 1;
    }
    *bytes++ |= 4;
    bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream_id);
    bytes = picoquic_frames_varint_encode(bytes, bytes_max, offset);
    if (has_length) {
        bytes = picoquic_frames_varint_encode(bytes, bytes_max, frame_data_length);
    }
    copied_index =  packet->data_repeat_frame + (bytes - (packet->bytes + packet->data_repeat_frame));
    for (size_t i = 0; i < frame_data_length; i++) {
        *bytes++ = (uint8_t)(i + 1);
    }
    packet->length = bytes - packet->bytes;

    return copied_index;
}

static int dataqueue_prepare_test(int basic_case, int has_length, int has_fin,
    picoquic_packet_t* packet,
    size_t * next_frame, size_t * next_index, size_t * buffer_size, size_t * frame_length,
    uint8_t* data, size_t length_max)
{
    int ret = 0;
    /* Prepare the packet header before the call.
     *  -1: point to frame. If "no length", set length at final byte.
     *      If length, add padding.
     *      next frame and index point after the length.
     *  -2: same as 1. Must limit the available buffer size.
     *      next frame pointer unchanged, index after sent byte.
     *  -3: init same as 1. Index before points to data.
     *      next frame and index point after the length.
     *      datasize must be limited.
     *  -4: init same as 1. Index before points to data.
     *      Must limit the available buffer size.
     *      next frame pointer unchanged, index after sent byte.
     *  -5: init just a header. either last byte or not.
     * 
     */
    uint8_t* bytes;
    uint8_t* bytes_max;
    uint8_t* frame_data;
    uint64_t offset = 1023;
    uint64_t copied_index = 0;
    uint64_t copied_offset = offset;
    uint64_t stream_id = 8;
    size_t frame_data_length = 2 * 65;
    size_t copied_length;
    size_t extra_byte = 0;
    int copied_fin = has_fin;
    int constrained_buffer = 0;

    if (basic_case == 5) {
        frame_data_length = 0;
    }

    copied_index = dataqueue_prepare_packet(packet, has_length, has_fin,
        stream_id, offset, frame_data_length);
    frame_data = packet->bytes + copied_index;

    switch (basic_case) {
    case 2:
        copied_length = frame_data_length/2;
        *next_frame = packet->data_repeat_frame;
        *next_index = (frame_data + copied_length) - packet->bytes;
        copied_fin = 0;
        constrained_buffer = 1;
        break;
    case 3:
        packet->data_repeat_index = (frame_data + frame_data_length/2) - packet->bytes;
        copied_index += frame_data_length/2;
        copied_offset += frame_data_length/2;
        copied_length = frame_data_length - frame_data_length/2;
        *next_frame = packet->length;
        *next_index = packet->length;
        break;
    case 4:
        constrained_buffer = 1;
        copied_length = frame_data_length;
        *next_frame = packet->length;
        *next_index = packet->length;
        break;
    case 6:
        constrained_buffer = 1;
        copied_length = frame_data_length;
        *next_frame = packet->length;
        *next_index = packet->length;
        extra_byte = 1;
        break;
    case 1:
    default:
        copied_length = frame_data_length;
        *next_frame = packet->length;
        *next_index = packet->length;
        break;
    }

    /* Prepare the outcoming buffer: */
    *buffer_size = 0;
    *frame_length = 0;
    bytes = data;
    bytes_max = data + length_max;
    ret = -1;
    if (bytes + extra_byte < bytes_max) {
        if (extra_byte) {
            *bytes++ = 0;
        }
        *bytes = picoquic_frame_type_stream_range_min;
        if (!constrained_buffer) {
            /* Use length encoding */
            *bytes |= 2;
        }
        if (copied_fin) {
            *bytes |= 1;
        }
        *bytes++ |= 4;
        if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream_id)) != NULL &&
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, copied_offset)) != NULL) {
            if (!constrained_buffer) {
                bytes = picoquic_frames_varint_encode(bytes, bytes_max, copied_length);
            }
        }
        if (bytes != NULL && bytes + copied_length < bytes_max) {
            memcpy(bytes, packet->bytes + copied_index, copied_length);
            bytes += copied_length;
            ret = 0;
        }
        else {
            bytes = NULL;
            ret = -1;
        }
    }
    if (ret == 0){
        *frame_length = bytes - data;
        if (!constrained_buffer) {
            for (int i = 0; i < 4 && bytes < bytes_max; i++) {
                *bytes++ = 1; /* add a ping frame... */
            }
        }
        *buffer_size = bytes - data;
    }

    return ret;
}

static size_t dataqueue_verify_test(picoquic_packet_t* packet,
    size_t next_frame, size_t next_index, size_t frame_length,
    uint8_t* data, uint8_t *output, size_t output_length)
{
    int ret = 0;
    if (packet->data_repeat_frame != next_frame) {
        DBG_PRINTF("Expected frame at %zu, got %zu", packet->data_repeat_frame, next_frame);
        ret = -1;
    }
    else if (packet->data_repeat_index != next_index) {
        DBG_PRINTF("Expected index at %zu, got %zu", packet->data_repeat_index, next_index);
        ret = -1;
    }
    else if (output_length != frame_length) {
        DBG_PRINTF("Expected frame length %zu, got %zu", frame_length, output_length);
        ret = -1;
    }
    else if (memcmp(data, output, output_length) != 0) {
        DBG_PRINTF("%s", "Produced frame does not match");
        ret = -1;
    }
    return ret;
}

int dataqueue_copy_test(void)
{
    int ret = 0;
    picoquic_packet_t packet;
    uint8_t data[1536];
    uint8_t output[1536];
    size_t length_max = 1536;

    for (int case_opt = 0; ret == 0 && case_opt < 5; case_opt++) {
        int has_length = (case_opt & 1) == 0;
        int has_fin = (case_opt & 2) == 2;

        for (int basic_case = 1; ret == 0 && basic_case <= 6; basic_case++) {
            size_t next_frame = 0;
            size_t next_index = 0;
            size_t buffer_size = 0;
            size_t frame_length = 0;

            ret = dataqueue_prepare_test(basic_case, has_length, has_fin, &packet,
                &next_frame, &next_index, &buffer_size, &frame_length, data, length_max);

            if (ret != 0) {
                DBG_PRINTF("Prepare test fails for case %d, option &x", basic_case, case_opt);
                ret = -1;
            }
            else {
                uint8_t* next_byte = picoquic_copy_stream_frame_for_retransmit(
                    NULL, &packet, output, output + buffer_size);
                if (next_byte == NULL) {
                    DBG_PRINTF("Copy stream frame fails for case %d, option &x", basic_case, case_opt);
                    ret = -1;
                }
                else
                {
                    size_t output_length = next_byte - output;
                    if (dataqueue_verify_test(&packet, next_frame, next_index, frame_length, data, output, output_length) != 0) {
                        if (frame_length >= PICOQUIC_MIN_STREAM_DATA_FRAGMENT || output_length != 0) {
                            DBG_PRINTF("Verify data fails for case %d, option &x", basic_case, case_opt);
                            ret = -1;
                        }
                    }
                }
            }
        }
    }

    return ret;
}

/* Test the API picoquic_copy_stream_frames_for_retransmit
* Create a connection.
* Create a data queue packet with 256 bytes of data.
* First call: buffer size < min size. Expect "more data" to
* be set, but no data sent. ACK only is expected.
* Second call: buffer size < packet size. Expect buffer to
* be filled with data. More data should be set. ACK only = 0.
* Third call: large buffer size. Expect large packet. More data
* should not be set. ACK only = 0. 
* Fourth call: large buffer size. Expect no data, more data=0,
* ACK only = 1.
* Add another packet in the queue, or maybe two.
* Clean everything. The ASAN/UBSAN run will detect any memory leak.
 */

int dataqueue_packet_test_iterate(int test_id, picoquic_cnx_t* cnx, size_t buffer_size, int expect_data, int expect_more_data, int expect_is_pure_ack)
{
    int ret = 0;
    uint8_t buffer[PICOQUIC_MAX_PACKET_SIZE];
    int more_data = 0;
    int is_pure_ack = 1;
    int try_again = 0;
    uint8_t* next_bytes = picoquic_copy_stream_frames_for_retransmit(cnx, NULL, buffer, buffer + buffer_size, UINT64_MAX, &more_data, &is_pure_ack, &try_again);

    if (next_bytes == NULL) {
        DBG_PRINTF("Test %d, returns NULL", test_id);
        ret = -1;
    }
    else {
        int has_data = next_bytes > buffer;

        if (has_data && !expect_data) {
            DBG_PRINTF("Test %d, got data, not expected", test_id);
            ret = -1;
        } else if (!has_data && expect_data) {
            DBG_PRINTF("Test %d, no data, some expected", test_id);
            ret = -1;
        } else if (more_data && !expect_more_data) {
            DBG_PRINTF("Test %d, more data not expected", test_id);
            ret = -1;
        }  else if (!more_data && expect_more_data) {
            DBG_PRINTF("Test %d, more data expected", test_id);
            ret = -1;
        } else if (is_pure_ack && !expect_is_pure_ack) {
            DBG_PRINTF("Test %d, unexpected pure ACK", test_id);
            ret = -1;
        } else if (!is_pure_ack && expect_is_pure_ack) {
            DBG_PRINTF("Test %d, pure ACK expected", test_id);
            ret = -1;
        }
    }
    return ret;
}

int dataqueue_packet_test(void)
{
    picoquic_quic_t* qtest = NULL;
    picoquic_cnx_t* cnx = NULL;
    int ret = 0;
    uint64_t simulated_time = 0;
    struct sockaddr_in saddr;

    memset(&saddr, 0, sizeof(struct sockaddr_in));

    /* Initialize the connection context */
    if (ret == 0) {
        qtest = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
            NULL, NULL, NULL, NULL, simulated_time,
            &simulated_time, NULL, NULL, 0);
        if (qtest == NULL) {
            DBG_PRINTF("%s", "Cannot create QUIC context\n");
            ret = -1;
        }
        else {
            cnx = picoquic_create_cnx(qtest,
                picoquic_null_connection_id, picoquic_null_connection_id, (struct sockaddr*) & saddr,
                simulated_time, 0, "test-sni", "test-alpn", 1);

            if (cnx == NULL) {
                ret = -1;
            }
            else {
                /* Create stream 0 so the later tests succeed */
                uint8_t new_bytes[256];
                memset(new_bytes, 0, sizeof(new_bytes));
                if ((ret = picoquic_add_to_stream(cnx, 0, new_bytes, sizeof(new_bytes), 0)) != 0) {
                    DBG_PRINTF("%s", "Cannot initialize stream 0\n");
                    ret = -1;
                }
            }
        }
    }

    if (ret == 0) {
        /* Create a packet and chain it to the data queue */
        picoquic_packet_t* packet = picoquic_create_packet(qtest);
        if (packet == NULL) {
            ret = -1;
        }
        else {
            (void)dataqueue_prepare_packet(packet, 1, 0, 0, 0, 256);
            picoquic_queue_data_repeat_packet(cnx, packet);
        }
    }

    if (ret == 0 &&
        (ret = dataqueue_packet_test_iterate(1, cnx, 2, 0, 1, 1)) == 0 &&
        (ret = dataqueue_packet_test_iterate(2, cnx, 128, 0, 1, 1)) == 0 &&
        (ret = dataqueue_packet_test_iterate(3, cnx, 1024, 1, 0, 0)) == 0) {
        ret = dataqueue_packet_test_iterate(4, cnx, 1024, 0, 0, 1);
    }

    if (ret == 0) {
        /* Create a packet and chain it to the data queue */
        picoquic_packet_t* packet = picoquic_create_packet(qtest);
        if (packet == NULL) {
            ret = -1;
        }
        else {
            (void)dataqueue_prepare_packet(packet, 1, 0, 0, 0, 256);
            picoquic_dequeue_data_repeat_packet(cnx, packet);
        }
    }

    /* Free the connection context */
    if (cnx != NULL) {
        picoquic_delete_cnx(cnx);
    }

    if (qtest != NULL) {
        picoquic_free(qtest);
    }
    return ret;
}

/* Queue lost data of stream 12, which no longer exists, then prepare stream data and datagrams.
 * If has_ready_stream, stream 8 has data at the default priority and must be sent.
 * If not, nothing is sent and no_data_to_send is set. In both cases the lost data is dropped. */
static int dataqueue_dead_stream_one(int has_ready_stream)
{
    picoquic_quic_t* qtest = NULL;
    picoquic_cnx_t* cnx = NULL;
    int ret = 0;
    uint64_t simulated_time = 0;
    struct sockaddr_in saddr;

    memset(&saddr, 0, sizeof(struct sockaddr_in));
    qtest = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time, &simulated_time, NULL, NULL, 0);
    if (qtest == NULL || (cnx = picoquic_create_cnx(qtest, picoquic_null_connection_id, picoquic_null_connection_id,
        (struct sockaddr*)&saddr, simulated_time, 0, "test-sni", "test-alpn", 1)) == NULL) {
        DBG_PRINTF("%s", "Cannot create the connection");
        ret = -1;
    }
    else {
        cnx->maxdata_remote = 0x10000;
        cnx->max_streams_bidir_remote = 16;
    }

    if (ret == 0 && has_ready_stream) {
        uint8_t data[256];
        picoquic_stream_head_t* stream;

        memset(data, 8, sizeof(data));
        if ((ret = picoquic_add_to_stream(cnx, 8, data, sizeof(data), 1)) != 0 ||
            (stream = picoquic_find_stream(cnx, 8)) == NULL) {
            DBG_PRINTF("%s", "Cannot create stream 8");
            ret = -1;
        }
        else {
            stream->maxdata_remote = 0x10000;
            picoquic_update_output_stream(cnx, stream);
        }
    }

    if (ret == 0) {
        picoquic_packet_t* packet = picoquic_create_packet(qtest);

        if (packet == NULL || picoquic_find_stream(cnx, 12) != NULL) {
            DBG_PRINTF("%s", "Cannot create the lost packet, or stream 12 exists");
            ret = -1;
        }
        else {
            (void)dataqueue_prepare_packet(packet, 1, 0, 12, 0, 256);
            picoquic_queue_data_repeat_packet(cnx, packet);
            if (cnx->queue_data_repeat_tree.size != 1) {
                DBG_PRINTF("%s", "The lost packet is not queued");
                ret = -1;
            }
        }
    }

    if (ret == 0) {
        uint8_t buffer[PICOQUIC_MAX_PACKET_SIZE];
        uint8_t* bytes_next;
        int more_data = 0;
        int is_pure_ack = 1;
        int no_data_to_send = 0;
        uint64_t stream_id = UINT64_MAX;
        uint64_t offset = 0;
        size_t data_length = 0;
        size_t consumed = 0;
        int fin = 0;

        bytes_next = picoquic_prepare_stream_and_datagrams(cnx, cnx->path[0], buffer, buffer + 1200, 1, UINT64_MAX,
            &more_data, &is_pure_ack, &no_data_to_send, &ret);
        if (ret != 0 || bytes_next == NULL) {
            DBG_PRINTF("Prepare fails, ret = %d", ret);
            ret = -1;
        }
        else if (cnx->queue_data_repeat_tree.size != 0) {
            DBG_PRINTF("%s", "The lost data of stream 12 is still queued");
            ret = -1;
        }
        else if (!has_ready_stream && (bytes_next != buffer || !no_data_to_send)) {
            DBG_PRINTF("Without ready stream, %zu bytes sent, no_data_to_send = %d", (size_t)(bytes_next - buffer), no_data_to_send);
            ret = -1;
        }
        else if (has_ready_stream && (bytes_next == buffer ||
            picoquic_parse_stream_header(buffer, bytes_next - buffer, &stream_id, &offset, &data_length, &fin, &consumed) != 0 ||
            stream_id != 8 || data_length != 256 || !fin)) {
            DBG_PRINTF("Stream 8 not sent: %zu bytes, stream %" PRIu64 ", length %zu",
                (size_t)(bytes_next - buffer), stream_id, data_length);
            ret = -1;
        }
    }

    if (cnx != NULL) {
        picoquic_delete_cnx(cnx);
    }
    if (qtest != NULL) {
        picoquic_free(qtest);
    }
    return ret;
}

int dataqueue_dead_stream_test(void)
{
    int ret = dataqueue_dead_stream_one(1);

    if (ret == 0) {
        ret = dataqueue_dead_stream_one(0);
    }
    return ret;
}

/* Prepare a packet with lost data of stream 0 (urgent) and stream 4 (less urgent), and new data of stream 0.
 * All the data of stream 0 must be sent before that of stream 4. If not, and if that packet is lost, the
 * last frame of stream 0 is only repeated after the frame of stream 4. */
#define DATAQUEUE_PRIORITY_LOST_OFFSET 5000

int dataqueue_priority_test(void)
{
    const struct { uint64_t stream_id; uint64_t offset; } expected[3] = {
        { 0, DATAQUEUE_PRIORITY_LOST_OFFSET }, { 0, 0 }, { 4, DATAQUEUE_PRIORITY_LOST_OFFSET } };
    picoquic_quic_t* qtest = NULL;
    picoquic_cnx_t* cnx = NULL;
    int ret = 0;
    uint64_t simulated_time = 0;
    uint8_t data[200];
    struct sockaddr_in saddr;

    memset(&saddr, 0, sizeof(struct sockaddr_in));
    memset(data, 1, sizeof(data));
    qtest = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time, &simulated_time, NULL, NULL, 0);
    if (qtest == NULL || (cnx = picoquic_create_cnx(qtest, picoquic_null_connection_id, picoquic_null_connection_id,
        (struct sockaddr*)&saddr, simulated_time, 0, "test-sni", "test-alpn", 1)) == NULL) {
        DBG_PRINTF("%s", "Cannot create the connection");
        ret = -1;
    }
    else {
        cnx->maxdata_remote = 0x10000;
        cnx->max_streams_bidir_remote = 16;
    }

    for (uint64_t stream_id = 0; ret == 0 && stream_id <= 4; stream_id += 4) {
        picoquic_stream_head_t* stream = NULL;
        picoquic_packet_t* packet = picoquic_create_packet(qtest);

        if (packet == NULL ||
            picoquic_set_stream_priority(cnx, stream_id, (stream_id == 0) ? 4 : 8) != 0 ||
            (stream = picoquic_find_stream(cnx, stream_id)) == NULL) {
            DBG_PRINTF("Cannot prepare stream %" PRIu64, stream_id);
            ret = -1;
        }
        else {
            stream->maxdata_remote = 0x10000;
            (void)dataqueue_prepare_packet(packet, 1, 0, stream_id, DATAQUEUE_PRIORITY_LOST_OFFSET, 100);
            picoquic_queue_data_repeat_packet(cnx, packet);
            if (stream_id == 0) {
                ret = picoquic_add_to_stream(cnx, stream_id, data, sizeof(data), 0);
            }
        }
    }

    if (ret == 0) {
        uint8_t buffer[PICOQUIC_MAX_PACKET_SIZE];
        uint8_t* bytes = buffer;
        uint8_t* bytes_next;
        int more_data = 0;
        int is_pure_ack = 1;
        int no_data_to_send = 0;

        bytes_next = picoquic_prepare_stream_and_datagrams(cnx, cnx->path[0], buffer, buffer + 1200, 1, UINT64_MAX,
            &more_data, &is_pure_ack, &no_data_to_send, &ret);
        for (int i = 0; ret == 0 && i < 3; i++) {
            uint64_t stream_id = UINT64_MAX;
            uint64_t offset = 0;
            size_t data_length = 0;
            size_t consumed = 0;
            int fin = 0;

            if (bytes >= bytes_next ||
                picoquic_parse_stream_header(bytes, bytes_next - bytes, &stream_id, &offset, &data_length, &fin, &consumed) != 0 ||
                stream_id != expected[i].stream_id || offset != expected[i].offset) {
                DBG_PRINTF("Frame %d: stream %" PRIu64 ", offset %" PRIu64 ", expected %" PRIu64 ", %" PRIu64,
                    i, stream_id, offset, expected[i].stream_id, expected[i].offset);
                ret = -1;
            }
            else {
                bytes += consumed + data_length;
            }
        }
    }

    if (cnx != NULL) {
        picoquic_delete_cnx(cnx);
    }
    if (qtest != NULL) {
        picoquic_free(qtest);
    }
    return ret;
}

/* Check that the data repeat queue is ordered by priority, stream id, offset, and longest length first */
typedef struct st_dataqueue_order_spec_t {
    uint64_t stream_id;
    uint64_t offset;
    size_t length;
} dataqueue_order_spec_t;

int dataqueue_order_test(void)
{
    picoquic_quic_t* qtest = NULL;
    picoquic_cnx_t* cnx = NULL;
    int ret = 0;
    uint64_t simulated_time = 0;
    struct sockaddr_in saddr;
    /* Stream 4 is more urgent than stream 0 */
    const dataqueue_order_spec_t inserted[] = {
        { 0, 1000, 100 }, { 4, 500, 100 }, { 0, 0, 50 }, { 0, 0, 200 }, { 4, 0, 100 } };
    const dataqueue_order_spec_t expected[] = {
        { 4, 0, 100 }, { 4, 500, 100 }, { 0, 0, 200 }, { 0, 0, 50 }, { 0, 1000, 100 } };
    const size_t nb_specs = sizeof(inserted) / sizeof(dataqueue_order_spec_t);

    memset(&saddr, 0, sizeof(struct sockaddr_in));

    qtest = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);
    if (qtest == NULL) {
        DBG_PRINTF("%s", "Cannot create QUIC context");
        ret = -1;
    }
    else {
        cnx = picoquic_create_cnx(qtest,
            picoquic_null_connection_id, picoquic_null_connection_id, (struct sockaddr*)&saddr,
            simulated_time, 0, "test-sni", "test-alpn", 1);
        if (cnx == NULL) {
            ret = -1;
        }
        else {
            uint8_t new_bytes[256];
            memset(new_bytes, 0, sizeof(new_bytes));
            if (picoquic_add_to_stream(cnx, 0, new_bytes, sizeof(new_bytes), 0) != 0 ||
                picoquic_add_to_stream(cnx, 4, new_bytes, sizeof(new_bytes), 0) != 0 ||
                picoquic_set_stream_priority(cnx, 4, 2) != 0) {
                DBG_PRINTF("%s", "Cannot initialize streams 0 and 4");
                ret = -1;
            }
        }
    }

    for (size_t i = 0; ret == 0 && i < nb_specs; i++) {
        picoquic_packet_t* packet = picoquic_create_packet(qtest);
        if (packet == NULL) {
            ret = -1;
        }
        else {
            (void)dataqueue_prepare_packet(packet, 1, 0, inserted[i].stream_id, inserted[i].offset, inserted[i].length);
            picoquic_queue_data_repeat_packet(cnx, packet);
            if (!packet->is_queued_for_data_repeat) {
                DBG_PRINTF("Packet %zu not queued", i);
                ret = -1;
            }
        }
    }

    for (size_t i = 0; ret == 0 && i < nb_specs; i++) {
        picoquic_packet_t* packet = picoquic_first_data_repeat_packet(cnx, NULL);
        if (packet == NULL) {
            DBG_PRINTF("Queue empty at rank %zu", i);
            ret = -1;
        }
        else if (packet->data_repeat_stream_id != expected[i].stream_id ||
            packet->data_repeat_stream_offset != expected[i].offset ||
            packet->data_repeat_stream_data_length != expected[i].length) {
            DBG_PRINTF("Rank %zu: got stream %" PRIu64 ", offset %" PRIu64 ", length %zu",
                i, packet->data_repeat_stream_id, packet->data_repeat_stream_offset,
                packet->data_repeat_stream_data_length);
            ret = -1;
        }
        else {
            picoquic_dequeue_data_repeat_packet(cnx, packet);
        }
    }

    if (ret == 0 && picoquic_first_data_repeat_packet(cnx, NULL) != NULL) {
        DBG_PRINTF("%s", "Queue not empty after dequeuing all packets");
        ret = -1;
    }

    if (cnx != NULL) {
        picoquic_delete_cnx(cnx);
    }

    if (qtest != NULL) {
        picoquic_free(qtest);
    }
    return ret;
}

/* Mark an urgent stream or datagram as ready, but send nothing when polled. Verify that the
 * less urgent data is not forgotten: there is more data to send, and the next call sends it. */
static int dataqueue_declined_callback(picoquic_cnx_t* UNUSED(cnx), uint64_t UNUSED(stream_id), uint8_t* bytes, size_t UNUSED(length),
    picoquic_call_back_event_t fin_or_event, void* callback_ctx, void* UNUSED(stream_ctx))
{
    int* nb_declined = (int*)callback_ctx;

    if (fin_or_event == picoquic_callback_prepare_datagram) {
        (void)picoquic_provide_datagram_buffer_ex(bytes, 0, picoquic_datagram_not_active);
        *nb_declined += 1;
    }
    else if (fin_or_event == picoquic_callback_prepare_to_send) {
        *nb_declined += 1;
    }
    return 0;
}

typedef enum {
    dataqueue_declined_new = 0,
    dataqueue_declined_repeat,
    dataqueue_declined_datagram
} dataqueue_declined_enum;

static int dataqueue_declined_test_one(int is_datagram_declined, dataqueue_declined_enum pending, uint64_t max_priority, int is_pinned, int is_expected)
{
    picoquic_quic_t* qtest = NULL;
    picoquic_cnx_t* cnx = NULL;
    picoquic_stream_head_t* stream = NULL;
    picoquic_path_t* path_x = NULL;
    int ret = 0;
    int nb_declined = 0;
    uint64_t simulated_time = 0;
    uint8_t data[100];
    struct sockaddr_in saddr;

    memset(&saddr, 0, sizeof(struct sockaddr_in));
    memset(data, 1, sizeof(data));
    qtest = picoquic_create(8, NULL, NULL, NULL, NULL, dataqueue_declined_callback,
        &nb_declined, NULL, NULL, NULL, simulated_time, &simulated_time, NULL, NULL, 0);
    if (qtest == NULL || (cnx = picoquic_create_cnx(qtest, picoquic_null_connection_id, picoquic_null_connection_id,
        (struct sockaddr*)&saddr, simulated_time, 0, "test-sni", "test-alpn", 1)) == NULL) {
        DBG_PRINTF("%s", "Cannot create the connection");
        ret = -1;
    }
    else {
        cnx->maxdata_remote = 0x10000;
        cnx->max_streams_bidir_remote = 16;
        cnx->remote_parameters.max_datagram_frame_size = 1200;
        picoquic_set_datagram_priority(cnx, (is_datagram_declined) ? 4 : 8);

        for (uint64_t stream_id = 0; ret == 0 && stream_id <= 4; stream_id += 4) {
            if ((ret = picoquic_set_stream_priority(cnx, stream_id, (stream_id == 0) ? 4 : 8)) == 0) {
                if ((stream = picoquic_find_stream(cnx, stream_id)) == NULL) {
                    ret = -1;
                }
                else {
                    stream->maxdata_remote = 0x10000;
                }
            }
        }
    }

    if (ret == 0) {
        path_x = cnx->path[0];
        if (is_pinned) {
            /* The less urgent stream can only be sent on the second path */
            cnx->is_multipath_enabled = 1;
            if (picoquic_create_path(cnx, simulated_time, NULL, (struct sockaddr*)&saddr, 0, 1) != 1) {
                ret = -1;
            }
            else {
                ret = picoquic_set_stream_path_affinity(cnx, 4, 1);
                path_x = cnx->path[1];
            }
        }
    }

    if (ret == 0) {
        if (pending == dataqueue_declined_new) {
            ret = picoquic_add_to_stream(cnx, 4, data, sizeof(data), 0);
        }
        else if (pending == dataqueue_declined_datagram) {
            ret = picoquic_queue_datagram_frame(cnx, sizeof(data), data);
        }
        else {
            picoquic_packet_t* packet = picoquic_create_packet(qtest);

            if (packet == NULL) {
                ret = -1;
            }
            else {
                (void)dataqueue_prepare_packet(packet, 1, 0, 4, 0, sizeof(data));
                picoquic_queue_data_repeat_packet(cnx, packet);
            }
        }
    }

    if (ret == 0) {
        ret = (is_datagram_declined) ? picoquic_mark_datagram_ready(cnx, 1) : picoquic_mark_active_stream(cnx, 0, 1, NULL);
    }

    for (int i = 0; ret == 0 && i < 2; i++) {
        uint8_t buffer[PICOQUIC_MAX_PACKET_SIZE];
        int more_data = 0;
        int is_pure_ack = 1;
        int no_data_to_send = 0;
        uint8_t* bytes_next = picoquic_prepare_stream_and_datagrams(cnx, (i == 0) ? cnx->path[0] : path_x, buffer, buffer + 1200, 1, max_priority,
            &more_data, &is_pure_ack, &no_data_to_send, &ret);
        int is_sent = (bytes_next > buffer);

        if (ret != 0 || nb_declined != 1 || is_sent != (i == 1 && is_expected) || more_data != (i == 0)) {
            DBG_PRINTF("Datagram declined: %d, pending: %d, pinned: %d, call %d, declined %d, sent %d, more data %d",
                is_datagram_declined, pending, is_pinned, i, nb_declined, is_sent, more_data);
            ret = -1;
        }
    }

    if (cnx != NULL) {
        picoquic_delete_cnx(cnx);
    }
    if (qtest != NULL) {
        picoquic_free(qtest);
    }
    return ret;
}

int dataqueue_declined_test(void)
{
    int ret = dataqueue_declined_test_one(1, dataqueue_declined_new, UINT64_MAX, 0, 1);

    if (ret == 0) {
        ret = dataqueue_declined_test_one(1, dataqueue_declined_repeat, UINT64_MAX, 0, 1);
    }
    if (ret == 0) {
        ret = dataqueue_declined_test_one(0, dataqueue_declined_repeat, UINT64_MAX, 0, 1);
    }
    if (ret == 0) {
        ret = dataqueue_declined_test_one(0, dataqueue_declined_datagram, UINT64_MAX, 0, 1);
    }
    if (ret == 0) {
        ret = dataqueue_declined_test_one(1, dataqueue_declined_new, UINT64_MAX, 1, 1);
    }
    if (ret == 0) {
        ret = dataqueue_declined_test_one(1, dataqueue_declined_repeat, UINT64_MAX, 1, 1);
    }
    if (ret == 0) {
        /* The less urgent data is not allowed to bypass congestion control */
        ret = dataqueue_declined_test_one(1, dataqueue_declined_repeat, 6, 0, 0);
    }
    return ret;
}

/* Testing the sending of blocked frames */
struct st_stream_blocked_test_t {
    uint64_t stream_id;
    int is_id_blocked;
    int is_data_blocked;
    int is_client;
    int expect_bidir_blocked;
    int expect_unidir_blocked;
    int expect_data_blocked;
};

static const struct st_stream_blocked_test_t stream_blocked_test[] = {
    { 4, 1, 0, 1, 1, 0, 0},
    { 4, 1, 1, 0, 0, 0, 1},
    { 4, 0, 1, 0, 0, 0, 1}
};

static const size_t nb_stream_blocked_test = sizeof(stream_blocked_test) / sizeof(struct st_stream_blocked_test_t);

int send_stream_blocked_test_one(const struct st_stream_blocked_test_t * test)
{
    int ret = 0;
    uint8_t buf[1024];
    uint8_t bytes[1024];
    uint64_t simulated_time = 0;
    picoquic_quic_t* quic = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);
    picoquic_cnx_t * cnx = NULL;
    struct sockaddr_storage addr;
    picoquic_stream_head_t* stream = NULL;

    if (quic == NULL) {
        ret = -1;
    }
    else {
        ret = picoquic_store_text_addr(&addr, "10.0.0.1", 1234);
        if (ret == 0) {
            cnx = picoquic_create_client_cnx(quic, (struct sockaddr*) & addr, simulated_time, 0, PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN, NULL, NULL);
            if (cnx == NULL) {
                ret = -1;
            }
        }
    }

    if (ret == 0) {
        /* Setup the initial conditions */
        if (!test->is_client) {
            cnx->client_mode = 0;
        }
        if (test->is_id_blocked) {
            cnx->remote_parameters.initial_max_streams_bidi = 1;
            cnx->remote_parameters.initial_max_streams_uni = 0;
        }
        else {
            cnx->remote_parameters.initial_max_streams_bidi = 64;
            cnx->remote_parameters.initial_max_streams_uni = 64;
        }

        cnx->max_streams_bidir_remote = 
            cnx->remote_parameters.initial_max_streams_bidi;
        cnx->max_streams_unidir_remote = 
            cnx->remote_parameters.initial_max_streams_uni;

        if (test->is_data_blocked) {
            cnx->remote_parameters.initial_max_stream_data_bidi_local = 0;
            cnx->remote_parameters.initial_max_stream_data_bidi_remote = 0;
            cnx->remote_parameters.initial_max_stream_data_uni = 0;
            cnx->remote_parameters.initial_max_data = PICOQUIC_DEFAULT_0RTT_WINDOW;
        }
        else {
            cnx->remote_parameters.initial_max_stream_data_bidi_local = 100000;
            cnx->remote_parameters.initial_max_stream_data_bidi_remote = 100000;
            cnx->remote_parameters.initial_max_stream_data_uni = 100000;
            cnx->remote_parameters.initial_max_data = 1000000;
        }
        cnx->maxdata_remote = cnx->remote_parameters.initial_max_data;

        /* Create the stream so it picks the required parameters */
        stream = picoquic_create_stream(cnx, test->stream_id);
        if (stream != NULL) {
            memset(buf, 0, sizeof(buf));
            ret = picoquic_add_to_stream(cnx, test->stream_id, buf, sizeof(buf), 0);
        }
        if (stream == NULL) {
            DBG_PRINTF("Could not find stream #%d", (int)test->stream_id);
            ret = -1;
        }
        if (ret == 0) {
            /* Call the blocked frame API */
            uint8_t* bytes_next;
            int is_pure_ack = 1;
            int more_data = 0;

            bytes_next = picoquic_format_one_blocked_frame(cnx, bytes, bytes + sizeof(bytes), &more_data, &is_pure_ack, stream);

            if (bytes_next != bytes && (is_pure_ack || more_data)) {
                DBG_PRINTF("Error formatting blocked frames, stream: %" PRIu64", length: %zu, more: %d, pure ack: %d",
                    test->stream_id, bytes_next - bytes, more_data, is_pure_ack);
                ret = -1;
            }
        }

        if (ret == 0 &&
            test->expect_bidir_blocked != cnx->stream_blocked_bidir_sent){
            DBG_PRINTF("Stream blocked bidir: %d vs %d", test->expect_bidir_blocked, cnx->stream_blocked_bidir_sent);
            ret = -1;
        }

        if (ret == 0 &&
            test->expect_unidir_blocked != cnx->stream_blocked_unidir_sent) {
            DBG_PRINTF("Stream blocked bidir: %d vs %d", test->expect_unidir_blocked, cnx->stream_blocked_unidir_sent);
            ret = -1;
        }

        if (ret == 0 &&
            test->expect_data_blocked != stream->stream_data_blocked_sent) {
            DBG_PRINTF("Stream data blocked: %d vs %d", test->expect_data_blocked, stream->stream_data_blocked_sent);
            ret = -1;
        }

    }
    

    if (quic != NULL) {
        picoquic_free(quic);
    }

    return ret;
}

int send_stream_blocked_test(void)
{
    int ret = 0;

    for (size_t i = 0; ret == 0 && i < nb_stream_blocked_test; i++) {
        if ((ret = send_stream_blocked_test_one(&stream_blocked_test[i])) != 0) {
            DBG_PRINTF("Stream blocked test %d failed", (int)i);
        }
    }

    return ret;
}

int picoquic_queue_network_input(picoquic_quic_t * quic, picosplay_tree_t* tree, uint64_t consumed_offset,
    uint64_t stream_ofs, const uint8_t* bytes, size_t length, int is_last_frame, picoquic_stream_data_node_t* received_data, int* new_data_available,
    uint64_t* nb_bytes_queued);

int64_t picoquic_stream_data_node_compare(void* l, void* r);
picosplay_node_t* picoquic_stream_data_node_create(void* value);
void picoquic_stream_data_node_delete(void* tree, picosplay_node_t* node);
void* picoquic_stream_data_node_value(picosplay_node_t* node);

int queue_network_input_test(void)
{
    int ret = 0;

    uint64_t simulated_time = 0;
    picoquic_quic_t* quic = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);

    const size_t expected_length[3] = { 4, 2, 4 };
    const uint8_t expected[3][4] = {
        { 0, 1, 2, 3 },
        { 4, 5 },
        { 6, 7, 8, 9 }
    };

    const uint8_t data[10] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    int new_data_available = 0;

    picosplay_tree_t* tree = picosplay_new_tree(
        picoquic_stream_data_node_compare,
        picoquic_stream_data_node_create,
        picoquic_stream_data_node_delete,
        picoquic_stream_data_node_value);

    if (quic == NULL || tree == NULL) {
        ret = -1;
    }

    /* Fill 0..3 */
    if (ret == 0) {
        new_data_available = 0;
        if ((ret = picoquic_queue_network_input(quic, tree, 0, 0, data, 4, 1, NULL,
            &new_data_available, NULL)) != 0) {
            DBG_PRINTF("picoquic_queue_network_input(0, 0, 4) failed (%d)", ret);
        }
        else if (new_data_available == 0) {
            DBG_PRINTF("new_data_available doesn't signal new data (%d)", new_data_available);
            ret = 1;
        }
    }

    /* Fill 6..9 */
    if (ret == 0) {
        new_data_available = 0;
        if ((ret = picoquic_queue_network_input(quic, tree, 0, 6, data + 6, 4, 1, NULL, &new_data_available, NULL)) != 0) {
            DBG_PRINTF("picoquic_queue_network_input(0, 6, 4) failed (%d)", ret);
        } else if (new_data_available == 0) {
            DBG_PRINTF("new_data_available doesn't signal new data (%d)", new_data_available);
            ret = 1;
        }
    }

    /* Fill the gap from 4..5 with a chunk from 2..7 */
    if (ret == 0) {
        new_data_available = 0;
        if ((ret = picoquic_queue_network_input(quic, tree, 0, 2, data + 2, 6, 1, NULL, &new_data_available, NULL)) != 0) {
            DBG_PRINTF("picoquic_queue_network_input(0, 2, 6) failed (%d)", ret);
        } else if (new_data_available == 0) {
            DBG_PRINTF("new_data_available signals new data (%d)", new_data_available);
            ret = 1;
        }
    }

    /* No new data delivered by chunk 2..7 */
    if (ret == 0) {
        new_data_available = 0;
        if ((ret = picoquic_queue_network_input(quic, tree, 0, 2, data, 6, 1, NULL, &new_data_available, NULL)) != 0) {
            DBG_PRINTF("picoquic_queue_network_input(0, 2, 6) failed (%d)", ret);
        }

        if (new_data_available != 0) {
            DBG_PRINTF("new_data_available signals new data (%d)", new_data_available);
            ret = 1;
        }
    }

    if (ret == 0) {
        picoquic_stream_data_node_t* next = (picoquic_stream_data_node_t*)picosplay_first(tree);
        for (int i = 0; i < 3; ++i) {
            if (next == NULL) {
                DBG_PRINTF("tree does not contain enough data (%d chunks vs 3 exptected)", i);
                ret = 1;
                break;
            }
            else {
                if (expected_length[i] != next->length
                    || memcmp(next->bytes, expected[i], next->length) != 0) {
                    DBG_PRINTF("tree does not contain correct data (length: %zu vs %zu expected)", next->length, expected_length[i]);
                    ret = 1;
                    break;
                }
            }
            next = (picoquic_stream_data_node_t*)picosplay_next(&next->stream_data_node);
        }
    }

    if (tree != NULL) {
        picosplay_empty_tree(tree);
        free(tree);
    }

    if (quic != NULL) {
        picoquic_free(quic);
    }

    return ret;
}

#define QLOG_OVERFLOW_REF "picoquictest" PICOQUIC_FILE_SEPARATOR "app_msg_overflow_ref.qlog"
static char const* qlog_overflow_bin = "0809000102030405.client.log";
static char const* qlog_overflow_file = "0809000102030405.qlog";

int app_message_overflow_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_cnx_t* cnx = NULL;
    struct sockaddr_storage addr;
    const picoquic_connection_id_t initial_cid = { { 8, 9, 0, 1, 2, 3, 4, 5 }, 8 };
    const picoquic_connection_id_t dest_cid = { { 16, 17, 18, 19, 20, 21, 22, 23 }, 8 };
    char qlog_test_ref[512];
    int ret_qlog = picoquic_get_input_path(qlog_test_ref, sizeof(qlog_test_ref),
        picoquic_solution_dir, QLOG_OVERFLOW_REF);
    picoquic_quic_t* quic = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);

    if (quic == NULL || ret_qlog != 0) {
        ret = -1;
    }
    else {
        picoquic_set_binlog(quic, ".");
        ret = picoquic_store_text_addr(&addr, "10.0.0.1", 1234);
        if (ret == 0) {
            cnx = picoquic_create_cnx(quic, initial_cid, dest_cid, (struct sockaddr*) & addr,
                simulated_time, 0, "test-sni", "test-alpn", 1);
            if (cnx == NULL) {
                ret = -1;
            }
            else {
                picoquic_log_new_connection(cnx);
            }
        }
    }
    if (ret == 0) {
        char test[BYTESTREAM_MAX_BUFFER_SIZE];

        memset(test, 'x', sizeof(test) - 3);
        test[sizeof(test) - 3] = '!';
        test[sizeof(test) - 2] = 0;

        for (int i = 0; i < 16; i++) {
            picoquic_log_app_message(cnx, "s:%s", &test[15 - i]);
        }

        picoquic_delete_cnx(cnx);
    }

    picoquic_free(quic);

    if (ret == 0) {
        /* Convert to QLOG and verify */
        uint64_t log_time = 0;
        uint16_t flags = 0;
        FILE* f_binlog = picoquic_open_cc_log_file_for_read(qlog_overflow_bin, &flags, &log_time);

        if (f_binlog == NULL) {
            DBG_PRINTF("Cannot open binlog file: %s.", qlog_overflow_bin);
            ret = -1;
        }
        else {
            ret = qlog_convert(&initial_cid, f_binlog, qlog_overflow_file, NULL, ".", flags);
            if (ret != 0) {
                DBG_PRINTF("%s", "Cannot convert the binary log into QLOG.\n");
            }
            else {
                ret = picoquic_test_compare_text_files(qlog_overflow_file, qlog_test_ref);
                if (ret != 0) {
                    DBG_PRINTF("%s", "Unexpected content in QLOG log file.\n");
                }
            }
            picoquic_file_close(f_binlog);
        }
    }

    return ret;
}

/* Testing the ack of stream functions
 *
 * Initialize streams in the application context 
 *
 * For a set of received packets, initialize sack list by running 
 * static int picoquic_process_ack_of_stream_frame(picoquic_cnx_t* cnx, uint8_t* bytes,
 *  size_t bytes_max, size_t* consumed)
 * Then, for a series of frames, verify that expected frames are not set to be repeated,
 * and that non expected frames are, using calls to:
 * - int picoquic_check_frame_needs_repeat(picoquic_cnx_t* cnx, const uint8_t* bytes,
 *       size_t bytes_max, int* no_need_to_repeat)
 * This is implemented by having two sets of packets:
 * - packets that contain frames and are acknowledged.
 * - packets that contain frames and are not yet acknowledged.
 * Test cases shall include:
 * - Single frame from start to FIN (stream 0)
 * - FIN only frame with offset 0 (stream 4)
 * - FIN only frame with large offset (stream 8)
 * - Regular frame offset 0, no specified length (stream 8)
 * - Regular frame offset 0, specified length (stream 12)
 * - Regular frame offset N, specified length (stream 12)
 * - Regular frame offset N, no specified length (stream 12)
 * - Regular frame offset N, no specified length, FIN (stream 12)
 * - Regular frame offset N, specified length, FIN (stream 16)
 * - Regular frame offset N, no FIN (stream 20)
 * - FIN only frame with large offset and unspecified length (stream 20)
 * Non acked tests shall include:
 * - Single frame from start to FIN (stream 20)
 * - 
 * 
 */

static uint64_t stream_ack_stream_list[] = { 0, 4, 8, 12, 16, 20 };

static uint8_t stream_ack_packet_1[] = {
    0x08 | 1 | 2, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8, /* stream 0, 0..FIN */
    0x08 | 1 | 2, 4, 0, /* Stream 4, FIN */
    0x08 | 1 | 2 | 4, 8, 64, 64, 0,  /* Stream 8, FIN */
    0x08 | 4, 8, 32, 1, 2, 3, 4, 5, 6, 7, 8 /* Stream 8, 32..39, unspec */
};

static uint8_t stream_ack_packet_2[] = {
    0x08 | 2, 12, 8, 0, 1, 2, 3, 4, 5, 6, 7, /* stream 12, 0..7 */
    0x08 | 2 | 4, 12, 16, 8, 1, 2, 3, 4, 5, 6, 7, 8, /* Stream 12, 16..23, spec */
    0x08 | 4, 12, 24, 1, 2, 3, 4, 5, 6, 7, 8 /* Stream 12, 24..31, unspec */
};

static uint8_t stream_ack_packet_3[] = {
    0x08 | 1 | 2 | 4, 16, 32, 8, 1, 2, 3, 4, 5, 6, 7, 8, /* Stream 16, 32..39, FIN */
    0x08 | 2 | 4, 20, 4, 8, 1, 2, 3, 4, 5, 6, 7, 8, /* Stream 20, 4..11, spec */
    0x08 | 1 | 4, 20, 16, /* Stream 20, offset 16, unspec, FIN */
};

static uint8_t stream_ack_packet_4[] = {
    0x08 | 1, 20, 4, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8,
    9, 10, 11, 12, /* Stream 20, 0..FIN */
    0x08 | 1 | 2 | 4, 8, 63, 1, 0,  /* Stream 8, 63..FIN */
    0x08 | 4, 8, 32, 1, 2, 3, 4, 5, 6, 7, 8, 9 /* Stream 8, 32..40, unspec */
};

typedef struct st_stream_ack_case_t {
    uint8_t* bytes;
    size_t length;
    int should_ack;
} stream_ack_case_t;

static stream_ack_case_t stream_ack_case[] = {
    { stream_ack_packet_1, sizeof(stream_ack_packet_1), 1 },
    { stream_ack_packet_2, sizeof(stream_ack_packet_2), 1 },
    { stream_ack_packet_3, sizeof(stream_ack_packet_3), 1 },
    { stream_ack_packet_4, sizeof(stream_ack_packet_4), 0 },
};

static size_t nb_stream_ack_case = sizeof(stream_ack_case) / sizeof(stream_ack_case_t);

int picoquic_process_ack_of_stream_frame(picoquic_cnx_t* cnx, uint8_t* bytes,
    size_t bytes_max, size_t* consumed);

int stream_ack_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_cnx_t* cnx = NULL;
    struct sockaddr_storage addr;
    picoquic_quic_t* quic = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, simulated_time,
        &simulated_time, NULL, NULL, 0);

    if (quic == NULL) {
        ret = -1;
    }
    else {
        ret = picoquic_store_text_addr(&addr, "10.0.0.1", 1234);
        if (ret == 0) {
            cnx = picoquic_create_cnx(quic, picoquic_null_connection_id,
                picoquic_null_connection_id, (struct sockaddr*) & addr,
                simulated_time, 0, "test-sni", "test-alpn", 1);
            if (cnx == NULL) {
                ret = -1;
            }
        }
    }

    if (ret == 0) {
        /* Create the required streams */
        for (size_t i = 0; i < sizeof(stream_ack_stream_list) / sizeof(uint64_t); i++) {
            if (picoquic_create_stream(cnx, stream_ack_stream_list[i]) == NULL) {
                DBG_PRINTF("Cannot create stream %" PRIu64, stream_ack_stream_list[i]);
                ret = -1;
                break;
            }
        }
    }

    if (ret == 0) {
        /* Acknowledge the specified packets */
        for (size_t i = 0; ret == 0 && i < nb_stream_ack_case; i++) {
            uint8_t * bytes = stream_ack_case[i].bytes;
            uint8_t * bytes_max = bytes + stream_ack_case[i].length;
            while (bytes < bytes_max && stream_ack_case[i].should_ack) {
                size_t consumed = 0;

                ret = picoquic_process_ack_of_stream_frame(cnx,
                    bytes, bytes_max - bytes, &consumed);
                if (ret != 0) {
                    DBG_PRINTF("Case %zu, cannot process frame index %zu",
                        i, bytes - stream_ack_case[i].bytes);
                    ret = -1;
                    break;
                }
                else {
                    bytes += consumed;
                }
            }
        }
    }

    if (ret == 0) {
        /* verify the expected acks */
        for (size_t i = 0; i < nb_stream_ack_case; i++) {
            uint8_t * bytes = stream_ack_case[i].bytes;
            size_t byte_index = 0;
            size_t bytes_max = stream_ack_case[i].length;
            while (byte_index < stream_ack_case[i].length){
                size_t consumed = 0;
                int is_pure_ack = 0;
                int do_not_detect_spurious = 0;

                ret = picoquic_skip_frame(
                    bytes + byte_index, bytes_max - byte_index, &consumed, &is_pure_ack);
                if (ret != 0) {
                    DBG_PRINTF("Case %zu, cannot process frame index %zu",
                        i, byte_index);
                    ret = -1;
                    break;
                }
                else {
                    int no_need_to_repeat;

                    ret = picoquic_check_frame_needs_repeat(cnx,
                        bytes + byte_index, consumed, picoquic_packet_1rtt_protected, &no_need_to_repeat, &do_not_detect_spurious, 0);
                    if (no_need_to_repeat && !stream_ack_case[i].should_ack) {
                        DBG_PRINTF("Case %zu, failed to repeat frame index %zu",
                            i, byte_index);
                        ret = -1;
                        break;
                    } else if (!no_need_to_repeat && stream_ack_case[i].should_ack) {
                        DBG_PRINTF("Case %zu, unneeded repeat frame index %zu",
                            i, byte_index);
                        ret = -1;
                        break;
                    }
                    byte_index += consumed;
                }
            }
        }
    }

    if (quic != NULL) {
        picoquic_free(quic);
    }

    return ret;
}
