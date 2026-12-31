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

#include "picoquic_internal.h"
#include "picoquic_newreno.h"
#include "picoquic_prague.h"
#include "picoquictest_internal.h"
#include <stdlib.h>
#include <string.h>

/* Test callback that accepts every event, for tests that do not exercise the application API */
int picoquic_test_permissive_callback(picoquic_cnx_t* UNUSED(cnx),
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

/* Utility function to set minimal quic and cnx contexts
 */
int picoquic_test_set_minimal_cnx_with_time(picoquic_quic_t** quic, picoquic_cnx_t** cnx, uint64_t * simulated_time)
{
    *cnx = NULL;
    *quic = picoquic_create(8, NULL, NULL, NULL, NULL, picoquic_test_permissive_callback,
        NULL, NULL, NULL, NULL, 0, simulated_time, NULL, NULL, 0);
    if (*quic != NULL) {
        *cnx = picoquic_create_cnx(*quic,
            picoquic_null_connection_id,
            picoquic_null_connection_id,
            NULL, 0,
            0, PICOQUIC_TEST_SNI, "minimal", 1);
        if (*cnx == NULL) {
            picoquic_free(*quic);
            *quic = NULL;
        }
    }
    return (*quic == NULL || *cnx == NULL);
}

int picoquic_test_set_minimal_cnx(picoquic_quic_t** quic, picoquic_cnx_t** cnx)
{
    return picoquic_test_set_minimal_cnx_with_time(quic, cnx, NULL);
}

int picoquic_test_reset_minimal_cnx(picoquic_quic_t* quic, picoquic_cnx_t** cnx)
{
    if (*cnx != NULL) {
        picoquic_delete_cnx(*cnx);
    }
    *cnx = picoquic_create_cnx(quic,
        picoquic_null_connection_id,
        picoquic_null_connection_id,
        NULL, 0,
        0, PICOQUIC_TEST_SNI, "minimal", 1);
    return (*cnx == NULL) ? -1 : 0;
}

void picoquic_test_delete_minimal_cnx(picoquic_quic_t** quic, picoquic_cnx_t** cnx)
{
    if (*cnx != NULL) {
        picoquic_delete_cnx(*cnx);
        *cnx = NULL;
    }
    if (*quic != NULL) {
        picoquic_free(*quic);
        *quic = NULL;
    }
}
/*
 * Test of the SACK functionality
 */

static const uint64_t test_pn64[] = {
    3, 4, 0, 2, 7, 8, 11, 12, 13, 17, 19, 21, 18, 16, 20, 10, 5, 6, 9, 1, 14, 15
};

static const size_t nb_test_pn64 = sizeof(test_pn64) / sizeof(uint64_t);

struct expected_ack_t {
    uint64_t highest_received;
    uint64_t last_range;
    uint8_t num_blocks;
};

static struct expected_ack_t expected_ack[] = {
    { 3, 0, 0 },
    { 4, 1, 0 },
    { 4, 1, 1 },
    { 4, 2, 1 },
    { 7, 0, 2 },
    { 8, 1, 2 },
    { 11, 0, 3 },
    { 12, 1, 2 },
    { 13, 2, 1 },
    { 17, 0, 2 },
    { 19, 0, 2 },
    { 21, 0, 3 },
    { 21, 0, 2 },
    { 21, 0, 1 },
    { 21, 5, 0 },
    { 21, 5, 1 },
    { 21, 5, 2 },
    { 21, 5, 2 },
    { 21, 5, 1 },
    { 21, 5, 1 },
    { 21, 5, 1 },
    { 21, 21, 0 }
};


int check_ack_ranges(picoquic_sack_list_t* sack_list)
{
    int ret = 0;

    for (int r = 0; r < 2; r++) {
        int range_sum[PICOQUIC_MAX_ACK_RANGE_REPEAT] = { 0 };
        picoquic_sack_item_t* sack = picoquic_sack_first_item(sack_list);

        while (sack != NULL) {
            if (sack->nb_times_sent[r] < 0) {
                ret = -1;
                break;
            }
            else if (sack->nb_times_sent[r] < PICOQUIC_MAX_ACK_RANGE_REPEAT) {
                range_sum[sack->nb_times_sent[r]] += 1;
            }
            sack = picoquic_sack_next_item(sack);
        }

        for (int i = 0; ret == 0 && i < PICOQUIC_MAX_ACK_RANGE_REPEAT; i++) {
            if (sack_list->rc[r].range_counts[i] != range_sum[i]) {
                ret = -1;
            }
        }
    }
    return ret;
}


int sacktest(void)
{
    int ret = 0;
    picoquic_cnx_t *cnx;
    picoquic_quic_t* quic;
    uint64_t current_time = 0;
    uint64_t highest_seen = 0;
    uint64_t highest_seen_time = 0;
    picoquic_packet_context_enum pc = 0;

    if (picoquic_test_set_minimal_cnx(&quic, &cnx) != 0) {
        return -1;
    }

    if (picoquic_create_local_cnxid(cnx, 0, NULL, 0) == NULL) {
        return -1;
    }

    /* Do a basic test with packet zero */
    if (picoquic_is_pn_already_received(cnx, pc,
        cnx->first_local_cnxid_list->local_cnxid_first, 0) != 0) {
        ret = -1;
    }
    else if (picoquic_record_pn_received(cnx, pc, cnx->first_local_cnxid_list->local_cnxid_first,
        0, current_time) != 0) {
        ret = -1;
    }
    else if (picoquic_is_pn_already_received(cnx, pc,
        cnx->first_local_cnxid_list->local_cnxid_first, 0) == 0) {
        ret = -1;
    }
    else if (picoquic_sack_list_first(&cnx->ack_ctx[pc].sack_list) != 0 ||
        picoquic_sack_list_last(&cnx->ack_ctx[pc].sack_list) != 0 ||
        picoquic_sack_list_first_range(&cnx->ack_ctx[pc].sack_list) != NULL) {
        ret = -1;
    }
    else {
        /* reset for the next test */
        picoquic_test_reset_minimal_cnx(quic, &cnx);
    }

    if (ret == 0) {
        ret = check_ack_ranges(&cnx->ack_ctx[pc].sack_list);
    }

    for (size_t i = 0; ret == 0 && i < nb_test_pn64; i++) {
        current_time = ((uint64_t)i) * 100 + 1;

        if (test_pn64[i] > highest_seen) {
            highest_seen = test_pn64[i];
            highest_seen_time = current_time;
        }

        if (picoquic_record_pn_received(cnx, pc, cnx->first_local_cnxid_list->local_cnxid_first, test_pn64[i], current_time) != 0) {
            ret = -1;
        }

        if (ret == 0) {
            ret = check_ack_ranges(&cnx->ack_ctx[pc].sack_list);
        }

        for (size_t j = 0; ret == 0 && j <= i; j++) {
            if (picoquic_is_pn_already_received(cnx, pc,
                cnx->first_local_cnxid_list->local_cnxid_first, test_pn64[j]) == 0) {
                ret = -1;
            }

            if (picoquic_record_pn_received(cnx, pc, cnx->first_local_cnxid_list->local_cnxid_first, test_pn64[j], current_time) != 1) {
                ret = -1;
            }
        }

        for (size_t j = i + 1; ret == 0 && j < nb_test_pn64; j++) {
            if (picoquic_is_pn_already_received(cnx, pc,
                cnx->first_local_cnxid_list->local_cnxid_first, test_pn64[j]) != 0) {
                ret = -1;
            }
        }
    }

    if (ret == 0) {
        if (picoquic_sack_list_last(&cnx->ack_ctx[pc].sack_list) != 21 ||
            picoquic_sack_list_first(&cnx->ack_ctx[pc].sack_list) != 0 ||
            cnx->ack_ctx[pc].time_stamp_largest_received != highest_seen_time ||
            picoquic_sack_list_first_range(&cnx->ack_ctx[pc].sack_list) != NULL) {
            ret = -1;
        }
    }

    /* Free the sack lists*/
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* Stress test: push the SACK list far beyond the 22-entry table above, with a
 * delivery order designed to keep it holding many disjoint ranges at once --
 * the scenario an on-path adversary could force by reordering packets, which
 * organic loss does not reach because retransmission heals gaps long before
 * thousands of them pile up. Checks correctness at scale, and reports timing
 * for the first half of the run against the second half so a regression (or,
 * eventually, an improvement from replacing the underlying tree) is visible
 * without needing a separate profiling tool. Pass/fail on that timing compares the two
 * halves against each other, never against an absolute number -- see the check below. */
#define SACK_STRESS_NB_PACKETS 20000
#define SACK_STRESS_MAX_GROWTH_RATIO 8.0

static int sack_stress_check_coverage(picoquic_sack_list_t* sack_list, uint64_t nb_packets)
{
    int ret = 0;
    picoquic_sack_item_t* sack = picoquic_sack_first_item(sack_list);
    uint64_t next_expected = 0;

    while (ret == 0 && sack != NULL) {
        if (sack->start_of_sack_range != next_expected) {
            ret = -1;
        }
        else {
            next_expected = sack->end_of_sack_range + 1;
            sack = picoquic_sack_next_item(sack);
        }
    }

    if (ret == 0 && next_expected != nb_packets) {
        ret = -1;
    }

    return ret;
}

int sack_stress_test(void)
{
    int ret = 0;
    picoquic_cnx_t* cnx;
    picoquic_quic_t* quic;
    picoquic_packet_context_enum pc = 0;
    uint64_t nb_ops = 0;
    uint64_t chunk_start_time;
    uint64_t chunk_ops = 0;
    double first_half_us_per_op = 0.0;
    double second_half_us_per_op = 0.0;
    uint64_t* pn = (uint64_t*)malloc(SACK_STRESS_NB_PACKETS * sizeof(uint64_t));

    if (picoquic_test_set_minimal_cnx(&quic, &cnx) != 0) {
        free(pn);
        return -1;
    }

    if (pn == NULL || picoquic_create_local_cnxid(cnx, 0, NULL, 0) == NULL) {
        ret = -1;
    }
    else {
        /* Alternate delivery between the low and high end of the packet-number space,
         * each walking towards the middle: every packet is far from anything recorded
         * by the other end, so ranges stay disjoint far longer than organic reordering
         * would allow, and each side's insertion point keeps moving relative to
         * wherever the other side last landed. */
        for (uint64_t i = 0; i < SACK_STRESS_NB_PACKETS; i++) {
            pn[i] = (i % 2 == 0) ? (i / 2) : (SACK_STRESS_NB_PACKETS - 1 - (i / 2));
        }
    }

    chunk_start_time = picoquic_current_time();

    for (uint64_t i = 0; ret == 0 && i < SACK_STRESS_NB_PACKETS; i++) {
        uint64_t current_time = i + 1;

        /* Mirror the real receive path: check for duplicate, then record. */
        if (picoquic_is_pn_already_received(cnx, pc,
            cnx->first_local_cnxid_list->local_cnxid_first, pn[i]) != 0) {
            ret = -1;
        }
        else if (picoquic_record_pn_received(cnx, pc,
            cnx->first_local_cnxid_list->local_cnxid_first, pn[i], current_time) != 0) {
            ret = -1;
        }
        else if (picoquic_is_pn_already_received(cnx, pc,
            cnx->first_local_cnxid_list->local_cnxid_first, pn[i]) == 0) {
            ret = -1;
        }

        nb_ops++;
        chunk_ops++;

        if (ret == 0 && i == SACK_STRESS_NB_PACKETS / 2 - 1) {
            uint64_t now = picoquic_current_time();
            first_half_us_per_op = (double)(now - chunk_start_time) / (double)chunk_ops;
            chunk_start_time = now;
            chunk_ops = 0;
        }
    }

    if (ret == 0) {
        uint64_t now = picoquic_current_time();
        second_half_us_per_op = (double)(now - chunk_start_time) / (double)chunk_ops;
    }

    if (ret == 0 && second_half_us_per_op > first_half_us_per_op * SACK_STRESS_MAX_GROWTH_RATIO + 0.01) {
        /* Compare the two halves of the same run instead of an absolute threshold, so the
         * check does not depend on how fast this particular machine is: flat per-op cost
         * keeps the ratio near 1, while a real O(N) degradation would blow it out by many
         * orders of magnitude at this N, so a generous margin still catches it. */
        DBG_PRINTF("Sack stress cost grew from %.3f to %.3f us/op between halves",
            first_half_us_per_op, second_half_us_per_op);
        ret = -1;
    }

    if (ret == 0) {
        ret = check_ack_ranges(&cnx->ack_ctx[pc].sack_list);
    }

    if (ret == 0) {
        ret = sack_stress_check_coverage(&cnx->ack_ctx[pc].sack_list, SACK_STRESS_NB_PACKETS);
    }

    fprintf(stdout, "Sack stress: %" PRIu64 " packets, first half %.3f us/op, second half %.3f us/op.\n",
        nb_ops, first_half_us_per_op, second_half_us_per_op);

    free(pn);
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

static void ack_range_mask(uint64_t* mask, uint64_t highest, uint64_t range)
{
    for (uint64_t i = 0; i < range; i++) {
        *mask |= 1ull << (highest & 63);
        highest--;
    }
}

static int basic_ack_parse(uint8_t* bytes, size_t bytes_max,
    struct expected_ack_t* expected_ack, uint64_t * previous_mask, uint64_t expected_mask)
{
    int ret = 0;
    size_t byte_index = 1;
    uint8_t first_byte = bytes[0];
    uint64_t num_block = 0;
    uint64_t largest = 0;
    uint64_t last_range = 0;
    uint64_t ack_range = 0;
    uint64_t acked_mask = 0;
    uint64_t gap_begin = 0;
    size_t l_largest = 0;
    size_t l_delay = 0;
    size_t l_num_block = 0;
    size_t l_last_range = 0;

    if (first_byte != picoquic_frame_type_ack) {
        ret = -1;
    } else {
        /* Largest */
        if (byte_index < bytes_max) {
            l_largest = picoquic_varint_decode(bytes + byte_index, bytes_max - byte_index, &largest);
            byte_index += l_largest;
        }

        /* ACK delay */
        if (byte_index < bytes_max) {
            l_delay = picoquic_varint_skip(bytes + byte_index);
            byte_index += l_delay;
        }

        /* Num blocks */
        if (byte_index < bytes_max) {
            l_num_block = picoquic_varint_decode(bytes + byte_index, bytes_max - byte_index, &num_block);
            byte_index += l_num_block;
        }

        /* last range */
        if (byte_index < bytes_max) {
            l_last_range = picoquic_varint_decode(bytes + byte_index, bytes_max - byte_index, &last_range);
            byte_index += l_last_range;
        }

        if (l_largest == 0 || l_delay == 0 || l_num_block == 0 || l_last_range == 0 || byte_index > bytes_max) {
            ret = -1;
        } else {
            if (last_range <= largest) {
                ack_range_mask(&acked_mask, largest, last_range + 1);
                gap_begin = largest - last_range - 1;
            } else {
                ret = -1;
            }

            for (uint64_t i = 0; ret == 0 && i < num_block; i++) {
                size_t l_gap = 0;
                size_t l_range = 0;
                uint64_t gap = 0;

                /* Decode the gap */
                if (byte_index < bytes_max) {
                    l_gap = picoquic_varint_decode(bytes + byte_index, bytes_max - byte_index, &gap);
                    byte_index += l_gap;
                    gap += 1;
                }
                /* decode the range */
                if (byte_index < bytes_max) {
                    l_range = picoquic_varint_decode(bytes + byte_index, bytes_max - byte_index, &ack_range);
                    byte_index += l_range;
                }
                if (l_gap == 0 || l_range == 0) {
                    ret = -1;
                } else if (gap > gap_begin) {
                    ret = -1;
                } else {
                    gap_begin -= gap;

                    if (gap_begin >= ack_range) {
                        /* mark the range as received */
                        ack_range_mask(&acked_mask, gap_begin, ++ack_range);

                        /* start of next gap */
                        gap_begin -= ack_range;
                    } else {
                        ret = -1;
                    }
                }
            }
        }

        if (ret == 0) {
            if (byte_index != bytes_max) {
                ret = -1;
            }
        }

        if (ret == 0) {
            if (largest != expected_ack->highest_received || last_range != expected_ack->last_range || num_block != expected_ack->num_blocks) {
                ret = -1;
            }
        }

        if (ret == 0) {
            acked_mask |= *previous_mask;
            if (acked_mask != expected_mask) {
                ret = -1;
            }
            *previous_mask = acked_mask;
        }
    }

    return ret;
}


int sendacktest(void)
{
    int ret = 0;
    picoquic_quic_t* quic;
    picoquic_cnx_t * cnx;
    uint64_t current_time;
    uint64_t received_mask = 0;
    uint64_t previous_mask = 0;
    uint8_t bytes[256];
    picoquic_packet_context_enum pc = 0;

    if (picoquic_test_set_minimal_cnx(&quic, &cnx) != 0) {
        return -1;
    }
    cnx->sending_ecn_ack = 0; /* don't write an ack_ecn frame */
    
    if (check_ack_ranges(&cnx->ack_ctx[pc].sack_list) != 0) {
        ret = -1;
    }

    for (size_t i = 0; ret == 0 && i < nb_test_pn64; i++) {
        current_time = ((uint64_t)i) * 100;

        if (picoquic_record_pn_received(cnx, pc, cnx->first_local_cnxid_list->local_cnxid_first, test_pn64[i], current_time) != 0) {
            ret = -1;
        }

        if (check_ack_ranges(&cnx->ack_ctx[pc].sack_list) != 0) {
            ret = -1;
        }

        if (ret == 0) {
            int more_data = 0;
            uint8_t* bytes_next = picoquic_format_ack_frame(cnx, bytes, bytes + sizeof(bytes), &more_data, 0, pc, 0);

            received_mask |= 1ull << (test_pn64[i] & 63);

            if (check_ack_ranges(&cnx->ack_ctx[pc].sack_list) != 0) {
                ret = -1;
            }

            if (ret == 0) {
                ret = basic_ack_parse(bytes, bytes_next - bytes, &expected_ack[i], &previous_mask, received_mask);
            }

            if (ret != 0) {
                ret = -1; /* useless code, but helps with checkpointing */
            }
        }
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

int sendack_loop_test_one(uint64_t ack_gap, uint64_t ack_delay)
{
    int ret = 0;
    picoquic_cnx_t * cnx;
    picoquic_quic_t * quic;
    uint64_t current_time;
    uint64_t next_ack_time = UINT64_MAX;
    uint64_t largest_received_number = 0;
    uint64_t largest_ack_number = 0;
    uint64_t largest_time_sent = 0;
    uint8_t bytes[256];
    picoquic_packet_context_enum pc = 0;

    if (picoquic_test_set_minimal_cnx(&quic, &cnx) != 0) {
        return -1;
    }

    if (picoquic_create_local_cnxid(cnx, 0, NULL, 0) == NULL) {
        return -1;
    }

    //picoquic_sack_list_init(&cnx->ack_ctx[pc].sack_list);
    cnx->sending_ecn_ack = 0; /* don't write an ack_ecn frame */
    cnx->ack_delay_remote = ack_delay;
    cnx->ack_gap_remote = ack_gap;

    if (check_ack_ranges(&cnx->ack_ctx[pc].sack_list) != 0) {
        ret = -1;
    }

    for (size_t i = 0; ret == 0 && i < nb_test_pn64; i++) {
        int ack_sent = 0;
        int out_of_order = 0;
        current_time = ((uint64_t)i) * 1000;

        if (picoquic_record_pn_received(cnx, pc, cnx->first_local_cnxid_list->local_cnxid_first, test_pn64[i], current_time) != 0) {
            ret = -1;
        }
        else {
            if (largest_received_number + 1 != test_pn64[i]) {
                out_of_order = 1;
            }
            picoquic_set_ack_needed(cnx, current_time, pc, cnx->path[0], out_of_order);
            if (next_ack_time > current_time + ack_delay) {
                next_ack_time = current_time + ack_delay;
            }
            if (largest_received_number < test_pn64[i]) {
                largest_received_number = test_pn64[i];
            }

            if (check_ack_ranges(&cnx->ack_ctx[pc].sack_list) != 0) {
                ret = -1;
            }
        }

        for (int k=0; ret == 0 && k < 5; k++){
            int more_data = 0;
            uint8_t* bytes_next = bytes;
            uint64_t next_wake_time = UINT64_MAX;
            size_t ack_length = 0;

            current_time = ((uint64_t)i) * 1000 + ((uint64_t)k)*10;
            
            if (picoquic_is_ack_needed(cnx, current_time, &next_wake_time, pc, 0)) {
                bytes_next = picoquic_format_ack_frame(cnx, bytes_next, bytes + sizeof(bytes), &more_data,
                    current_time, pc, 0);

                if (bytes_next == NULL) {
                    /* unexpected! */
                    ret = -1;
                }
                else if (more_data) {
                    /* unexpected */
                    ret = -1;
                }
                else {
                    ack_length = bytes_next - bytes;
                }
            }
            
            if (ret == 0) {
                if (ack_length == 0) {
                    if (!ack_sent) {
                        if (largest_ack_number + ack_gap < largest_received_number) {
                            DBG_PRINTF("Ack loop (%d,%d), missing ack by number", i, k);
                            ret = -1;
                        }
                        else if (largest_time_sent + ack_delay < largest_time_sent) {
                            DBG_PRINTF("Ack loop (%d,%d), missing ack by time", i, k);
                            ret = -1;
                        }
                    }
                }
                else {
                    if (ack_sent) {
                        DBG_PRINTF("Ack loop (%d,%d), duplicate ack", i, k);
                        ret = -1;
                    }
                    else if (largest_ack_number + ack_gap > largest_received_number &&
                        largest_time_sent + ack_delay > current_time &&
                        !out_of_order) {
                        DBG_PRINTF("Ack loop (%d,%d), sent before time or number", i, k);
                        ret = -1;
                    } else {
                        ack_sent = 1;
                        largest_ack_number = largest_received_number;
                        largest_time_sent = current_time;
                    }
                }
            }
        }
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

int sendack_loop_test(void)
{
    int ret;
    uint64_t ack_gap[3] = { 0, 2, 10000 };
    uint64_t ack_delay[3] = { 0, 1000, 25 };

    for (int i = 0; i < 3; i++) {
        if ((ret = sendack_loop_test_one(ack_gap[i], ack_delay[i])) != 0) {
            DBG_PRINTF("ack loop test (%" PRIu64", %" PRIu64") fails", ack_gap[i], ack_delay[i]);
        }
    }
    return ret;
}

typedef struct st_test_ack_range_t {
    uint64_t range_min;
    uint64_t range_max;
} test_ack_range_t;

static const test_ack_range_t ack_range[] = {
    { 1, 1000 },
    { 0, 0 },
    { 3001, 4000 },
    { 4001, 5000 },
    { 6001, 7000 },
    { 5001, 6000 },
    { 1501, 2500 },
    { 501, 1500 },
    { 501, 7500 }
};

static const size_t nb_ack_range = sizeof(ack_range) / sizeof(test_ack_range_t);

int ackrange_test(void)
{
    int ret = 0;
    picoquic_sack_list_t sack0;

    picoquic_sack_list_init(&sack0, picoquic_sack_list_packet_numbers);

    for (size_t i = 0; ret == 0 && i < nb_ack_range; i++) {
        ret = picoquic_check_sack_list(&sack0,
            ack_range[i].range_min, ack_range[i].range_max);

        if (ret == 0) {
            ret = picoquic_update_sack_list(&sack0,
                ack_range[i].range_min, ack_range[i].range_max, 0);
        }

        if (ret == 0) {
            ret = check_ack_ranges(&sack0);
        }

        for (size_t j = 0; j < i; j++) {
            if (picoquic_check_sack_list(&sack0,
                    ack_range[j].range_min, ack_range[j].range_max)
                == 0) {
                ret = -1;
                break;
            }
        }

        if (ret != 0) {
            break;
        }
    }

    if (ret == 0 && picoquic_sack_list_first(&sack0) != 0) {
        ret = -1;
    }

    if (ret == 0 && picoquic_sack_list_last(&sack0)!= 7500) {
        ret = -1;
    }

    if (ret == 0 && picoquic_sack_list_first_range(&sack0) != NULL) {
        ret = -1;
    }

    picoquic_sack_list_free(&sack0);

    return ret;
}


/* Examine what happens when the packets are received in disorder. In this test, even packets (0, 2..)
 * are received through a high latency path, odd packets (1..3) through a low latency path, and the
 * ack-of-ack is sent after 32 packets are received. The goal is to verify that ack ranges are
 * retained long enough to allow for coalescing. We measure the maximum nimber of ack ranges in the mix.
 * 
 * The "horizon" variant studies what happens when setting an "horizon" under which ack ranges shall
 * be kept, in order to allow merging of ranges.
 */

#define ACK_DISORDER_LOG "ack_disorder_test.csv"
#define ACK_HORIZON_LOG "ack_horizon_test.csv"

typedef struct st_ack_disorder_ackk_t {
    uint64_t pn;
    uint64_t arrive_time;
    uint64_t ackk_time;
    size_t nb_ranges_arrive;
    size_t nb_ranges_ack;
    size_t nb_acked;
} ack_disorder_ackk_t;

int ack_disorder_receive_pn(picoquic_sack_list_t * sack0,
    uint64_t pn, uint64_t next_time, uint64_t ack_interval,
    size_t * nb_ackk, size_t nb_ranges, ack_disorder_ackk_t* ackk_list)
{
    int ret = 0;

    if (picoquic_update_sack_list(sack0, pn, pn, next_time) != 0) {
        ret = -1;
    }
    else if (*nb_ackk >= nb_ranges){
        ret = -1;
    }
    else {
        ackk_list[*nb_ackk].pn = pn;
        ackk_list[*nb_ackk].arrive_time = next_time;
        ackk_list[*nb_ackk].ackk_time = next_time + ack_interval;
        ackk_list[*nb_ackk].nb_ranges_arrive = picoquic_sack_list_size(sack0);
        ackk_list[*nb_ackk].nb_ranges_ack = 0;
        *nb_ackk += 1;
    }
    return ret;
}

int ack_disorder_test_one(char const * log_name, int64_t horizon_delay, double range_average_max)
{
    size_t const nb_ranges = 1000;
    size_t const nb_even_ranges = nb_ranges / 2;
    size_t const nb_odd_ranges = nb_ranges - nb_even_ranges;
    uint64_t const low_latency = 11111;
    uint64_t const high_latency = 300000;
    uint64_t const ack_interval = 100000;
    uint64_t const packet_interval = 1000;
    ack_disorder_ackk_t* ackk_list = (ack_disorder_ackk_t*)malloc(nb_ranges * sizeof(ack_disorder_ackk_t));
    size_t nb_ackk = 0;
    size_t i_ackk = 0;
    size_t i_even_arrive = 0;
    size_t i_odd_arrive = 0;
    uint64_t t_even_arrive = low_latency;
    uint64_t t_odd_arrive = packet_interval + high_latency;
    uint64_t pn;
    int ret = 0;
    picoquic_sack_list_t sack0;

    /* Initialize the test sack list */
    if (ackk_list == NULL) {
        ret = -1;
    } 
    else {
        picoquic_sack_list_init(&sack0, picoquic_sack_list_packet_numbers);
    }

    sack0.horizon_delay = horizon_delay;

    /* Run a loop to simulate arrival of packets and ack of ack */
    while (ret == 0 && (i_even_arrive < nb_even_ranges || i_odd_arrive < nb_odd_ranges || i_ackk < nb_ackk)) {
        uint64_t next_time = UINT64_MAX;
        int i_action = -1; /* by default do odd arrival */

        if (i_odd_arrive < nb_odd_ranges) {
            i_action = 0;
            next_time = t_odd_arrive;
        }

        if (i_even_arrive < nb_even_ranges && t_even_arrive < next_time) {
            i_action = 1;
            next_time = t_even_arrive;
        }

        if (i_ackk < nb_ackk && ackk_list[i_ackk].ackk_time < next_time) {
            i_action = 2;
            next_time = ackk_list[i_ackk].ackk_time;
        }

        switch (i_action) {
        case 0: /* arrival on odd path */
            pn = 2 * i_odd_arrive + 1;
            i_odd_arrive++;
            t_odd_arrive += packet_interval;
            if (ack_disorder_receive_pn(&sack0, pn, next_time, ack_interval, &nb_ackk, nb_ranges, ackk_list) != 0) {
                ret = -1;
            }
            break;
        case 1: /* arrival on even path */
            pn = 2 * i_even_arrive;
            i_even_arrive++;
            t_even_arrive += packet_interval;
            if (ack_disorder_receive_pn(&sack0, pn, next_time, ack_interval, &nb_ackk, nb_ranges, ackk_list) != 0) {
                ret = -1;
            }
            break;
        case 2: /* ack of ack */
            (void)picoquic_process_ack_of_ack_range(&sack0, NULL, ackk_list[i_ackk].pn, ackk_list[i_ackk].pn);
            ackk_list[i_ackk].nb_ranges_ack = picoquic_sack_list_size(&sack0);
            i_ackk++;
            break;
        }
    }


    if (ret == 0) {
        FILE* F = picoquic_file_open(log_name, "w");

        if (F == NULL) {
            ret = -1;
        }
        else {
            fprintf(F, "pn,arrive_time,ackk_time,nb_ranges_arrive,nb_ranges_ack\n");
            for (size_t i = 0; i < nb_ackk; i++) {
                (void)fprintf(F, "%"PRIu64 ", %"PRIu64 ", %"PRIu64 ", %zu, %zu\n",
                    ackk_list[i].pn, ackk_list[i].arrive_time, ackk_list[i].ackk_time,
                    ackk_list[i].nb_ranges_arrive, ackk_list[i].nb_ranges_ack);
            }
            (void) picoquic_file_close(F);
        }
    }

    if (ret == 0) {
        /* Compute average number of ACK frames at ACK time */
        uint64_t sum_ranges_ack = 0;
        double range_average;
        for (size_t i = 0; i < nb_ackk; i++) {
            sum_ranges_ack += ackk_list[i].nb_ranges_ack;
        }
        range_average = (double)sum_ranges_ack / (double)nb_ackk;
        if (range_average > range_average_max) {
            DBG_PRINTF("Got %f ranges, larger than expected %f", range_average, range_average_max);
            ret = -1;
        }
    }

    if (ackk_list != NULL) {
        free(ackk_list);
    }

    picoquic_sack_list_free(&sack0);

    return ret;
}

int ack_disorder_test(void)
{
    int ret = ack_disorder_test_one(ACK_DISORDER_LOG, 0, 133.0);
    return ret;
}

int ack_horizon_test(void)
{
    int ret = ack_disorder_test_one(ACK_HORIZON_LOG, 1000000, 196.0);
    return ret;
}

/* Feed non-contiguous arrivals into a fresh sack list of the given kind, no ack-of-ack in between, and report the resulting range count. */
static int sack_list_feed_gaps(picoquic_sack_list_kind_enum kind, uint64_t nb_packets, size_t* nb_ranges_out)
{
    int ret = 0;
    picoquic_sack_list_t sack0;

    picoquic_sack_list_init(&sack0, kind);

    for (uint64_t i = 0; ret == 0 && i < nb_packets; i++) {
        /* Only odd packet numbers arrive, so every packet opens a fresh gap */
        uint64_t pn = 2 * i + 1;

        if (picoquic_update_sack_list(&sack0, pn, pn, i) != 0) {
            ret = -1;
        }
    }

    if (ret == 0) {
        *nb_ranges_out = picoquic_sack_list_size(&sack0);
    }

    picoquic_sack_list_free(&sack0);

    return ret;
}

/* A peer sending only non-contiguous packet numbers, never acking anything, would grow the reception SACK list forever; check the cap holds instead. */
int sack_list_unbounded_growth_test(void)
{
    int ret = 0;
    size_t nb_ranges = 0;
    const uint64_t nb_packets = 1000;

    ret = sack_list_feed_gaps(picoquic_sack_list_packet_numbers, nb_packets, &nb_ranges);

    if (ret == 0 && nb_ranges != PICOQUIC_SACK_LIST_PN_MAX_RANGES) {
        DBG_PRINTF("Sent %" PRIu64 " packets, expected %d ranges, found %zu",
            nb_packets, PICOQUIC_SACK_LIST_PN_MAX_RANGES, nb_ranges);
        ret = -1;
    }

    return ret;
}

/* The packet-number cap must not apply to stream-byte ranges (see the kind enum); check that a stream-byte list still grows unbounded. */
int sack_list_stream_bytes_unbounded_test(void)
{
    int ret = 0;
    size_t nb_ranges = 0;
    const uint64_t nb_packets = 1000;

    ret = sack_list_feed_gaps(picoquic_sack_list_stream_bytes, nb_packets, &nb_ranges);

    if (ret == 0 && nb_ranges != nb_packets) {
        DBG_PRINTF("Sent %" PRIu64 " packets, expected %" PRIu64 " ranges (no cap for stream bytes), found %zu",
            nb_packets, nb_packets, nb_ranges);
        ret = -1;
    }

    return ret;
}

/* The cap's eviction must never move ack_horizon past the lowest retained range, nor past-claim the untracked gap below it. */
int sack_list_horizon_backward_test(void)
{
    int ret = 0;
    picoquic_sack_list_t sack0;
    const uint64_t nb_packets = PICOQUIC_SACK_LIST_PN_MAX_RANGES;
    const uint64_t base_pn = 10000;
    const uint64_t low_pn = 5;
    const uint64_t mid_pn = base_pn - 2; /* in the untouched part of the gap, never received */

    picoquic_sack_list_init(&sack0, picoquic_sack_list_packet_numbers);

    /* Fill the list to exactly the cap with distinct, non-contiguous, increasing ranges. */
    for (uint64_t i = 0; ret == 0 && i < nb_packets; i++) {
        uint64_t pn = base_pn + 2 * i;
        if (picoquic_update_sack_list(&sack0, pn, pn, i) != 0) {
            ret = -1;
        }
    }

    if (ret == 0 && picoquic_sack_list_size(&sack0) != nb_packets) {
        DBG_PRINTF("Expected %" PRIu64 " ranges after filling to the cap, found %zu",
            nb_packets, picoquic_sack_list_size(&sack0));
        ret = -1;
    }

    if (ret == 0 &&
        picoquic_update_sack_list(&sack0, low_pn, low_pn, nb_packets) != 0) {
        DBG_PRINTF("%s", "Unexpected error recording the reordered low packet number");
        ret = -1;
    }

    if (ret == 0) {
        picoquic_sack_item_t* lowest = picoquic_sack_first_item(&sack0);

        if (lowest == NULL) {
            DBG_PRINTF("%s", "Sack list unexpectedly empty");
            ret = -1;
        }
        else if (sack0.ack_horizon > lowest->start_of_sack_range) {
            DBG_PRINTF("ack_horizon %" PRIu64 " is past the lowest retained range start %" PRIu64,
                sack0.ack_horizon, lowest->start_of_sack_range);
            ret = -1;
        }
        else if (sack0.ack_horizon <= low_pn) {
            /* Duplicate detection (RFC 9000 13.2.3) requires the accepted packet number be covered by a tracked range or the horizon. */
            DBG_PRINTF("ack_horizon %" PRIu64 " does not cover accepted packet number %" PRIu64,
                sack0.ack_horizon, low_pn);
            ret = -1;
        }
        else if (picoquic_sack_list_size(&sack0) != nb_packets) {
            /* Folding the accepted packet into the horizon must not grow the tree past the cap. */
            DBG_PRINTF("Expected %" PRIu64 " ranges after folding the low packet number, found %zu",
                nb_packets, picoquic_sack_list_size(&sack0));
            ret = -1;
        }
        else {
            /* The horizon must cover exactly what was received, not the untouched rest of the gap above it. */
            int mid_is_duplicate = (mid_pn < sack0.ack_horizon) ||
                (lowest->start_of_sack_range <= mid_pn && mid_pn <= lowest->end_of_sack_range);
            if (mid_is_duplicate) {
                DBG_PRINTF("Packet number %" PRIu64 ", never received, is wrongly treated as a duplicate",
                    mid_pn);
                ret = -1;
            }
        }
    }

    picoquic_sack_list_free(&sack0);

    return ret;
}

/* Stub CC algorithm recording the last acknowledgement notification. */
static picoquic_per_ack_state_t ack_loss_test_state;
static picoquic_path_t* ack_loss_test_path;
static int ack_loss_test_nb_notify;

static void ack_loss_test_notify(picoquic_cnx_t* UNUSED(cnx), picoquic_path_t* path_x,
    picoquic_congestion_notification_t notification, picoquic_per_ack_state_t* ack_state, uint64_t UNUSED(current_time))
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(cnx);
    UNREFERENCED_PARAMETER(current_time);
#endif
    if (notification == picoquic_congestion_notification_acknowledgement && ack_state != NULL) {
        ack_loss_test_state = *ack_state;
        ack_loss_test_path = path_x;
        ack_loss_test_nb_notify++;
    }
}

static picoquic_congestion_algorithm_t ack_loss_test_alg = {
    "ack_loss_test", 0xff, 0, NULL, ack_loss_test_notify, NULL, NULL
};

/* Process one ACK frame for a packet sent on acked_path, and check the CC sample. */
static int ack_loss_since_sent_test_one(picoquic_cnx_t* cnx, picoquic_path_t* acked_path,
    uint64_t lost_prior, uint64_t delivered_prior, uint64_t expected_lost, uint64_t expected_delivered)
{
    int ret = 0;
    picoquic_ack_frame_data_t packet_data;
    uint64_t current_time = 1000000;

    memset(&packet_data, 0, sizeof(packet_data));
    packet_data.acked_path = acked_path;
    packet_data.largest_sent_time = current_time - 20000;
    packet_data.delivered_sent_prior = current_time - 40000;
    packet_data.lost_prior = lost_prior;
    packet_data.delivered_prior = delivered_prior;
    packet_data.data_acked = 1200;
    packet_data.is_set = 1;
    memset(&ack_loss_test_state, 0, sizeof(ack_loss_test_state));
    ack_loss_test_path = NULL;
    ack_loss_test_nb_notify = 0;

    picoquic_process_ack_frame_data(cnx, picoquic_epoch_1rtt, picoquic_packet_context_application,
        current_time, 0, &packet_data);

    if (ack_loss_test_nb_notify != 1 || ack_loss_test_path != acked_path) {
        DBG_PRINTF("Expected one notification on the acked path, got %d", ack_loss_test_nb_notify);
        ret = -1;
    }
    else if (ack_loss_test_state.nb_bytes_lost_since_packet_sent != expected_lost) {
        DBG_PRINTF("Lost since sent: expected %" PRIu64 ", got %" PRIu64,
            expected_lost, ack_loss_test_state.nb_bytes_lost_since_packet_sent);
        ret = -1;
    }
    else if (ack_loss_test_state.nb_bytes_delivered_since_packet_sent != expected_delivered) {
        DBG_PRINTF("Delivered since sent: expected %" PRIu64 ", got %" PRIu64,
            expected_delivered, ack_loss_test_state.nb_bytes_delivered_since_packet_sent);
        ret = -1;
    }
    return ret;
}

/* Loss and delivery since sent come from the acked path, and never wrap below zero. */
int ack_loss_since_sent_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_congestion_algorithm_t const* saved_alg = cnx->congestion_alg;
        picoquic_path_t* sent_path = cnx->path[0];

        cnx->congestion_alg = &ack_loss_test_alg;
        cnx->cnx_state = picoquic_state_ready;
        sent_path->total_bytes_lost = 3000;
        sent_path->delivered = 10000;

        ret = ack_loss_since_sent_test_one(cnx, sent_path, 1000, 4000, 2000, 6000);

        if (ret == 0) {
            /* Spurious loss correction lowered total_bytes_lost below lost_prior. */
            sent_path->total_bytes_lost = 1000;
            ret = ack_loss_since_sent_test_one(cnx, sent_path, 2500, 4000, 0, 6000);
        }
        cnx->congestion_alg = saved_alg;
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);
    return ret;
}

/* Two ACK frames for two paths with different ack delays: each RTT sample must use the delay of its own frame. */
int ack_delay_per_path_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    uint64_t current_time = 1000000;
    uint64_t ack_delay[2] = { 0, 2000 };
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    picoquic_path_t* other_path = (picoquic_path_t*)calloc(1, sizeof(picoquic_path_t));
    picoquic_packet_t* acked_packet = (picoquic_packet_t*)calloc(1, sizeof(picoquic_packet_t));

    if (other_path == NULL || acked_packet == NULL ||
        picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_congestion_algorithm_t const* saved_alg = cnx->congestion_alg;
        picoquic_path_t* paths[2] = { cnx->path[0], other_path };
        picoquic_ack_frame_data_t packet_data;

        cnx->congestion_alg = &ack_loss_test_alg;
        cnx->cnx_state = picoquic_state_ready;
        cnx->remote_parameters.max_ack_delay = PICOQUIC_ACK_DELAY_MAX_DEFAULT;
        for (int i = 0; i < 2; i++) {
            memset(&packet_data, 0, sizeof(packet_data));
            paths[i]->rtt_init_time = current_time - 100000;
            paths[i]->rtt_min = 20000;
            paths[i]->smoothed_rtt = 20000;
            /* Decoding the PATH_ACK frame sets the acked path and ack delay, then records the acked packets. */
            packet_data.acked_path = paths[i];
            packet_data.ack_delay = ack_delay[i];
            acked_packet->send_path = paths[i];
            acked_packet->send_time = current_time - 30000;
            acked_packet->length = 1200;
            picoquic_record_ack_packet_data(&packet_data, acked_packet);
            picoquic_process_ack_frame_data(cnx, picoquic_epoch_1rtt, picoquic_packet_context_application,
                current_time, 0, &packet_data);
        }
        for (int i = 0; ret == 0 && i < 2; i++) {
            if (paths[i]->rtt_sample != 30000 - ack_delay[i]) {
                DBG_PRINTF("Path %d: RTT sample %" PRIu64 ", expected %" PRIu64, i, paths[i]->rtt_sample, 30000 - ack_delay[i]);
                ret = -1;
            }
        }
        cnx->congestion_alg = saved_alg;
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);
    if (other_path != NULL) {
        free(other_path);
    }
    if (acked_packet != NULL) {
        free(acked_packet);
    }
    return ret;
}

/* An ACK frame that only acks packets sent before a CC reset still triggers loss detection,
 * but the losses of these old packets do not count for the path. */
int ack_old_packets_loss_test(void)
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
        picoquic_congestion_algorithm_t const* saved_alg = cnx->congestion_alg;
        picoquic_path_t* path_x = cnx->path[0];
        picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];
        picoquic_packet_t* old_packet = picoquic_create_packet(quic);
        picoquic_ack_frame_data_t ack_data;

        cnx->congestion_alg = &ack_loss_test_alg;
        cnx->cnx_state = picoquic_state_ready;
        ack_loss_test_nb_notify = 0;
        if (old_packet == NULL) {
            ret = -1;
        }
        else {
            /* Packet 1 was sent before the reset, and packet 10 was acked since. */
            old_packet->ptype = picoquic_packet_1rtt_protected;
            old_packet->pc = picoquic_packet_context_application;
            old_packet->sequence_number = 1;
            old_packet->send_path = path_x;
            old_packet->send_time = current_time - 100000;
            old_packet->offset = 20;
            old_packet->length = 20;
            picoquic_queue_for_retransmit(cnx, path_x, old_packet, old_packet->length, old_packet->send_time);
            path_x->cc_reset_pn = 5;
            pkt_ctx->send_sequence = 11;
            pkt_ctx->highest_acknowledged = 10;
            path_x->total_bytes_lost = 0;
        }
        for (int is_new_ack = 0; ret == 0 && is_new_ack < 2; is_new_ack++) {
            memset(&ack_data, 0, sizeof(ack_data));
            ack_data.acked_path = path_x;
            ack_data.is_new_ack = is_new_ack;
            picoquic_process_ack_frame_data(cnx, picoquic_epoch_1rtt, picoquic_packet_context_application,
                current_time, 0, &ack_data);
            if ((pkt_ctx->pending_first == NULL) != is_new_ack) {
                DBG_PRINTF("New ack %d: old packet %s", is_new_ack,
                    (pkt_ctx->pending_first == NULL) ? "declared lost" : "still queued");
                ret = -1;
            }
        }
        if (ret == 0 && (path_x->total_bytes_lost != 0 || path_x->nb_losses_found != 0 || ack_loss_test_nb_notify != 0)) {
            DBG_PRINTF("Loss of an old packet counted: %" PRIu64 " bytes, %" PRIu64 " losses, %d notifications",
                path_x->total_bytes_lost, path_x->nb_losses_found, ack_loss_test_nb_notify);
            ret = -1;
        }
        cnx->congestion_alg = saved_alg;
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);
    return ret;
}

/* Stub CC algorithm counting persistent congestion notifications. */
static uint64_t persistent_congestion_test_lost_number;
static int persistent_congestion_test_nb_notify;

static void persistent_congestion_test_notify(picoquic_cnx_t* UNUSED(cnx), picoquic_path_t* UNUSED(path_x),
    picoquic_congestion_notification_t notification, picoquic_per_ack_state_t* ack_state, uint64_t UNUSED(current_time))
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(cnx);
    UNREFERENCED_PARAMETER(path_x);
    UNREFERENCED_PARAMETER(current_time);
#endif
    if (notification == picoquic_congestion_notification_persistent_congestion && ack_state != NULL) {
        persistent_congestion_test_lost_number = ack_state->lost_packet_number;
        persistent_congestion_test_nb_notify++;
    }
}

static picoquic_congestion_algorithm_t persistent_congestion_test_alg = {
    "persistent_congestion_test", 0xfe, 0, NULL, persistent_congestion_test_notify, NULL, NULL
};

#define PERSISTENT_CONGESTION_TEST_P 10
#define PERSISTENT_CONGESTION_TEST_P_SENT 1000000ull

/* Record one ACK frame that advances the highest ack from P, then acks the listed packets. */
static void persistent_congestion_test_record(picoquic_ack_frame_data_t* ack_data, picoquic_packet_t* acked_packet,
    picoquic_path_t* path_x, int has_previous, const uint64_t* seq, const uint64_t* sent, size_t nb)
{
    memset(ack_data, 0, sizeof(picoquic_ack_frame_data_t));
    ack_data->acked_path = path_x;
    ack_data->previous_highest_acked = PERSISTENT_CONGESTION_TEST_P;
    ack_data->is_previous_set = has_previous;
    for (size_t i = 0; i < nb; i++) {
        memset(acked_packet, 0, sizeof(picoquic_packet_t));
        acked_packet->send_path = path_x;
        acked_packet->sequence_number = seq[i];
        acked_packet->send_time = sent[i];
        acked_packet->length = 1200;
        picoquic_record_ack_packet_data(ack_data, acked_packet);
    }
}

/* Record an ack eliciting packet declared lost in the gaps of the ACK frame. */
static void persistent_congestion_test_lose(picoquic_ack_frame_data_t* ack_data, picoquic_packet_t* lost_packet,
    uint64_t sequence_number, uint64_t send_time)
{
    memset(lost_packet, 0, sizeof(picoquic_packet_t));
    lost_packet->sequence_number = sequence_number;
    lost_packet->send_time = send_time;
    lost_packet->is_evaluated = 1;
    lost_packet->is_ack_eliciting = 1;
    picoquic_record_lost_in_ack_gaps(ack_data, lost_packet);
}

/* Queue a pending 1-RTT packet on path 0, as if sent and not yet acked. */
static int persistent_congestion_test_queue(picoquic_cnx_t* cnx, uint64_t sequence_number, int is_ack_eliciting, uint64_t send_time)
{
    int ret = 0;
    picoquic_packet_t* packet = picoquic_create_packet(cnx->quic);

    if (packet == NULL) {
        ret = -1;
    }
    else {
        packet->ptype = picoquic_packet_1rtt_protected;
        packet->pc = picoquic_packet_context_application;
        packet->sequence_number = sequence_number;
        packet->length = 40;
        memset(packet->bytes, 0, packet->length);
        packet->send_time = send_time;
        packet->send_path = cnx->path[0];
        packet->is_evaluated = 1;
        packet->is_ack_eliciting = is_ack_eliciting;
        picoquic_queue_for_retransmit(cnx, cnx->path[0], packet, packet->length, send_time);
    }
    return ret;
}

typedef struct st_persistent_congestion_decode_packet_t {
    uint64_t sequence_number;
    uint64_t send_time;
    int is_ack_eliciting;
    int is_declared_before; /* Declared lost by a PTO before the ACK */
} persistent_congestion_decode_packet_t;

/* Decode one ACK frame after P = 10, more than 1 s after the packets declared lost before were sent. */
static int persistent_congestion_decode_test_one(char const* name, const uint8_t* ack_frame, size_t ack_frame_length,
    const persistent_congestion_decode_packet_t* packets, size_t nb_packets, int notify_expected, uint64_t lost_expected,
    uint64_t current_time)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];
        picoquic_congestion_algorithm_t const* saved_alg = cnx->congestion_alg;

        cnx->congestion_alg = &persistent_congestion_test_alg;
        cnx->cnx_state = picoquic_state_ready;
        cnx->remote_parameters.max_ack_delay = 25000;
        path_x->smoothed_rtt = 20000;
        path_x->rtt_min = 20000;
        path_x->rtt_variant = 5000;
        path_x->rtt_init_time = 500000;
        pkt_ctx->highest_acknowledged = PERSISTENT_CONGESTION_TEST_P;
        pkt_ctx->latest_time_acknowledged = PERSISTENT_CONGESTION_TEST_P_SENT;
        persistent_congestion_test_nb_notify = 0;
        persistent_congestion_test_lost_number = 0;
        for (size_t i = 0; ret == 0 && i < nb_packets; i++) {
            if (persistent_congestion_test_queue(cnx, packets[i].sequence_number, packets[i].is_ack_eliciting,
                packets[i].send_time) != 0) {
                ret = -1;
            }
            else if (packets[i].is_declared_before) {
                (void)picoquic_dequeue_retransmit_packet(cnx, pkt_ctx, pkt_ctx->pending_last, 0, 0);
            }
        }
        if (ret == 0) {
            pkt_ctx->send_sequence = 21;
            if (picoquic_decode_ack_frame(cnx, ack_frame, ack_frame + ack_frame_length, current_time,
                picoquic_epoch_1rtt, 0, 0, NULL) != ack_frame + ack_frame_length) {
                DBG_PRINTF("%s: cannot decode the ACK frame", name);
                ret = -1;
            }
            else if (persistent_congestion_test_nb_notify != notify_expected ||
                (notify_expected && persistent_congestion_test_lost_number != lost_expected)) {
                DBG_PRINTF("%s: expected %d notification, got %d, lost number %" PRIu64, name,
                    notify_expected, persistent_congestion_test_nb_notify, persistent_congestion_test_lost_number);
                ret = -1;
            }
        }
        /* The stub has no delete function. */
        cnx->congestion_alg = saved_alg;
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);
    return ret;
}

/* Losses declared by a PTO before the ACK count, a pure ACK does not, and each gap between acked numbers is checked on its own. */
static int persistent_congestion_decode_test(void)
{
    int ret = 0;
    const uint64_t p_sent = PERSISTENT_CONGESTION_TEST_P_SENT;
    /* Past the 1 s spurious detection delay, so the packets declared lost before are dequeued at the end of the frame. */
    const uint64_t n_sent = p_sent + 1500000;
    const uint8_t ack_13_20[] = { picoquic_frame_type_ack, 20, 0, 1, 0, 5, 0 };
    const uint8_t ack_11_20[] = { picoquic_frame_type_ack, 20, 0, 1, 0, 7, 0 };
    const persistent_congestion_decode_packet_t both_before[] = {
        { 11, p_sent + 10000, 1, 1 }, { 12, p_sent + 300000, 1, 1 }, { 13, n_sent, 1, 0 }, { 20, n_sent + 10000, 1, 0 } };
    const persistent_congestion_decode_packet_t one_before[] = {
        { 11, p_sent + 10000, 1, 1 }, { 12, p_sent + 300000, 1, 0 }, { 13, n_sent, 1, 0 }, { 20, n_sent + 10000, 1, 0 } };
    const persistent_congestion_decode_packet_t pure_ack[] = {
        { 11, p_sent + 10000, 1, 1 }, { 12, p_sent + 300000, 0, 0 }, { 13, n_sent, 1, 0 }, { 20, n_sent + 10000, 1, 0 } };
    /* An acked packet between the two losses: no single gap holds two. */
    const persistent_congestion_decode_packet_t split_gaps[] = {
        { 12, p_sent + 10000, 1, 1 }, { 13, p_sent + 20000, 1, 0 }, { 15, p_sent + 300000, 1, 1 }, { 20, n_sent, 1, 0 } };
    /* After a blackhole, the first ACK also acks a packet sent just before it: the losses are between two ranges. */
    const persistent_congestion_decode_packet_t blackhole[] = {
        { 11, p_sent + 5000, 1, 0 }, { 13, p_sent + 10000, 1, 1 }, { 14, p_sent + 300000, 1, 1 }, { 20, n_sent, 1, 0 } };
    struct {
        char const* name;
        const uint8_t* ack_frame;
        size_t ack_frame_length;
        const persistent_congestion_decode_packet_t* packets;
        size_t nb_packets;
        int notify_expected;
        uint64_t lost_expected;
    } cases[] = {
        { "both lost before", ack_13_20, sizeof(ack_13_20), both_before, sizeof(both_before) / sizeof(both_before[0]), 1, 12 },
        { "one lost before", ack_13_20, sizeof(ack_13_20), one_before, sizeof(one_before) / sizeof(one_before[0]), 1, 12 },
        { "pure ACK", ack_13_20, sizeof(ack_13_20), pure_ack, sizeof(pure_ack) / sizeof(pure_ack[0]), 0, 0 },
        { "split gaps", ack_13_20, sizeof(ack_13_20), split_gaps, sizeof(split_gaps) / sizeof(split_gaps[0]), 0, 0 },
        { "blackhole", ack_11_20, sizeof(ack_11_20), blackhole, sizeof(blackhole) / sizeof(blackhole[0]), 1, 14 }
    };

    for (size_t c = 0; ret == 0 && c < sizeof(cases) / sizeof(cases[0]); c++) {
        ret = persistent_congestion_decode_test_one(cases[c].name, cases[c].ack_frame, cases[c].ack_frame_length,
            cases[c].packets, cases[c].nb_packets, cases[c].notify_expected, cases[c].lost_expected, n_sent + 40000);
    }
    return ret;
}

/* Detection needs two ack eliciting packets lost in the same gap between acked numbers, sent after the RTT
 * was initialized and spanning more than the RFC 9002 duration: an idle gap between the acked numbers does not count. */
int persistent_congestion_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    picoquic_packet_t* acked_packet = (picoquic_packet_t*)calloc(1, sizeof(picoquic_packet_t));

    if (acked_packet == NULL || picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        /* Duration is 3 * (20 + 20 + 25) ms = 195 ms; with rttvar 0.1 ms the 1 ms granularity gives 3 * 46 ms = 138 ms.
         * If the peer was asked for an ack delay of 35 ms, it is 3 * (20 + 20 + 35) ms = 225 ms. */
        const uint64_t p_sent = PERSISTENT_CONGESTION_TEST_P_SENT;
        const uint64_t first_lost_sent = p_sent + 10000;
        /* N is sent long after P, so only the span of the lost packets decides. */
        const uint64_t n_sent = p_sent + 1000000;
        struct {
            char const* name;
            uint64_t rtt_variant;
            uint64_t first_sample_time;
            int has_previous;
            uint64_t nb_lost;
            uint64_t lost_span;
            uint64_t requested_delay;
            int expected;
        } cases[] = {
            { "above duration", 5000, 500000, 1, 2, 195001, 0, 1 },
            { "equal to duration", 5000, 500000, 1, 2, 195000, 0, 0 },
            { "single lost packet", 5000, 500000, 1, 1, 300000, 0, 0 },
            { "lost before RTT init", 5000, first_lost_sent + 1, 1, 2, 300000, 0, 0 },
            { "no RTT sample", 5000, 0, 1, 2, 300000, 0, 0 },
            { "highest not advanced", 5000, 500000, 0, 2, 300000, 0, 0 },
            { "idle gap between P and N", 5000, 500000, 1, 2, 2000, 0, 0 },
            { "granularity floor", 100, 500000, 1, 2, 138001, 0, 1 },
            { "below granularity floor", 100, 500000, 1, 2, 138000, 0, 0 },
            { "above duration with requested delay", 5000, 500000, 1, 2, 225001, 35000, 1 },
            { "equal to duration with requested delay", 5000, 500000, 1, 2, 225000, 35000, 0 },
            { "smaller requested delay", 5000, 500000, 1, 2, 195001, 10000, 1 }
        };
        picoquic_congestion_algorithm_t const* saved_alg = cnx->congestion_alg;
        picoquic_path_t* path_x = cnx->path[0];
        picoquic_ack_frame_data_t ack_data;
        uint64_t lost_number = 0;
        uint64_t seq = 13;

        cnx->remote_parameters.max_ack_delay = 25000;
        path_x->smoothed_rtt = 20000;
        for (size_t c = 0; ret == 0 && c < sizeof(cases) / sizeof(cases[0]); c++) {
            path_x->rtt_variant = cases[c].rtt_variant;
            path_x->rtt_init_time = cases[c].first_sample_time;
            cnx->ack_frequency_delay_max = cases[c].requested_delay;
            persistent_congestion_test_record(&ack_data, acked_packet, path_x, cases[c].has_previous, &seq, &n_sent, 1);
            picoquic_record_ack_gap(&ack_data, PERSISTENT_CONGESTION_TEST_P, seq);
            /* Lost packets 11 and 12, then P itself, outside of the gap. */
            for (uint64_t i = 0; i < cases[c].nb_lost; i++) {
                persistent_congestion_test_lose(&ack_data, acked_packet, 11 + i,
                    (i == 0) ? first_lost_sent : first_lost_sent + cases[c].lost_span);
            }
            persistent_congestion_test_lose(&ack_data, acked_packet, PERSISTENT_CONGESTION_TEST_P, first_lost_sent + cases[c].lost_span);
            if (!ack_data.is_set || ack_data.nb_gaps != cases[c].has_previous ||
                (ack_data.nb_gaps > 0 && ack_data.gaps[0].nb_lost != cases[c].nb_lost) ||
                picoquic_is_persistent_congestion(cnx, &ack_data, &lost_number) != cases[c].expected ||
                (cases[c].expected && lost_number != 12)) {
                DBG_PRINTF("Case %s: expected %d", cases[c].name, cases[c].expected);
                ret = -1;
            }
        }

        if (ret == 0) {
            /* Gaps are clipped to P, need room for two packets, and at most PICOQUIC_ACK_GAPS_MAX are kept. */
            persistent_congestion_test_record(&ack_data, acked_packet, path_x, 1, &seq, &n_sent, 1);
            picoquic_record_ack_gap(&ack_data, 5, 13);
            picoquic_record_ack_gap(&ack_data, 13, 15);
            for (uint64_t i = 0; i < PICOQUIC_ACK_GAPS_MAX + 1; i++) {
                picoquic_record_ack_gap(&ack_data, 20 + 10 * i, 30 + 10 * i);
            }
            if (ack_data.nb_gaps != PICOQUIC_ACK_GAPS_MAX || ack_data.gaps[0].below != PERSISTENT_CONGESTION_TEST_P ||
                ack_data.gaps[0].above != 13 || ack_data.gaps[1].below != 20) {
                DBG_PRINTF("Gaps: %d recorded, first %" PRIu64 " to %" PRIu64, ack_data.nb_gaps,
                    ack_data.gaps[0].below, ack_data.gaps[0].above);
                ret = -1;
            }
        }

        if (ret == 0) {
            /* Two losses split by the ack of 15 do not count; two in the gap above it do. */
            persistent_congestion_test_record(&ack_data, acked_packet, path_x, 1, &seq, &n_sent, 1);
            path_x->rtt_variant = 5000;
            path_x->rtt_init_time = 500000;
            picoquic_record_ack_gap(&ack_data, 15, 20);
            picoquic_record_ack_gap(&ack_data, PERSISTENT_CONGESTION_TEST_P, 15);
            persistent_congestion_test_lose(&ack_data, acked_packet, 12, first_lost_sent);
            persistent_congestion_test_lose(&ack_data, acked_packet, 17, first_lost_sent + 300000);
            if (picoquic_is_persistent_congestion(cnx, &ack_data, &lost_number)) {
                DBG_PRINTF("%s", "Losses split by an acked packet declared persistent congestion");
                ret = -1;
            }
            else {
                persistent_congestion_test_lose(&ack_data, acked_packet, 16, first_lost_sent + 50000);
                /* The highest lost packet, not the number just below the acked 20, which may still be in flight. */
                if (!picoquic_is_persistent_congestion(cnx, &ack_data, &lost_number) || lost_number != 17) {
                    DBG_PRINTF("Losses 16 and 17: lost number %" PRIu64 ", expected 17", lost_number);
                    ret = -1;
                }
            }
        }

        /* Packets 11 and 12 are lost when 13 and 20 are acked; a pure ACK at 12, or a short span after which the sender was idle, does not count. */
        struct {
            int is_12_ack_eliciting;
            uint64_t sent_12;
            int notify_expected;
        } process_cases[] = {
            { 1, p_sent + 300000, 1 },
            { 0, p_sent + 300000, 0 },
            { 1, p_sent + 12000, 0 }
        };
        for (size_t c = 0; ret == 0 && c < sizeof(process_cases) / sizeof(process_cases[0]); c++) {
            const uint64_t acked_seq[2] = { 13, 20 };
            const uint64_t sent[2] = { p_sent + 800000, p_sent + 810000 };
            int notify_expected = process_cases[c].notify_expected;
            picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];

            cnx->congestion_alg = &persistent_congestion_test_alg;
            cnx->cnx_state = picoquic_state_ready;
            path_x->rtt_variant = 5000;
            path_x->rtt_init_time = 500000;
            pkt_ctx->highest_acknowledged = 20;
            pkt_ctx->latest_time_acknowledged = sent[1];
            persistent_congestion_test_nb_notify = 0;
            persistent_congestion_test_lost_number = 0;
            if (persistent_congestion_test_queue(cnx, 11, 1, p_sent + 10000) != 0 ||
                persistent_congestion_test_queue(cnx, 12, process_cases[c].is_12_ack_eliciting, process_cases[c].sent_12) != 0) {
                ret = -1;
            }
            else {
                persistent_congestion_test_record(&ack_data, acked_packet, path_x, 1, acked_seq, sent, 2);
                /* Gaps in decoding order, most recent first. */
                picoquic_record_ack_gap(&ack_data, 13, 20);
                picoquic_record_ack_gap(&ack_data, PERSISTENT_CONGESTION_TEST_P, 13);
                picoquic_process_ack_frame_data(cnx, picoquic_epoch_1rtt, picoquic_packet_context_application,
                    sent[1] + 30000, 0, &ack_data);
                if (persistent_congestion_test_nb_notify != notify_expected ||
                    (notify_expected && persistent_congestion_test_lost_number != 12)) {
                    DBG_PRINTF("Expected %d notification, got %d, lost number %" PRIu64, notify_expected,
                        persistent_congestion_test_nb_notify, persistent_congestion_test_lost_number);
                    ret = -1;
                }
                else if (pkt_ctx->pending_first != NULL) {
                    DBG_PRINTF("%s", "Lost packets are still pending");
                    ret = -1;
                }
            }
        }
        cnx->congestion_alg = saved_alg;
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);
    if (acked_packet != NULL) {
        free(acked_packet);
    }
    if (ret == 0) {
        ret = persistent_congestion_decode_test();
    }
    return ret;
}

/* Stub CC algorithm counting loss notifications. */
static uint64_t ack_only_loss_test_lost_number;
static int ack_only_loss_test_nb_notify;
static int ack_only_loss_test_nb_spurious;
static int ack_only_loss_test_nb_spurious_timer;

static void ack_only_loss_test_notify(picoquic_cnx_t* UNUSED(cnx), picoquic_path_t* UNUSED(path_x),
    picoquic_congestion_notification_t notification, picoquic_per_ack_state_t* ack_state, uint64_t UNUSED(current_time))
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(cnx);
    UNREFERENCED_PARAMETER(path_x);
    UNREFERENCED_PARAMETER(current_time);
#endif
    if ((notification == picoquic_congestion_notification_repeat ||
        notification == picoquic_congestion_notification_timeout) && ack_state != NULL) {
        ack_only_loss_test_lost_number = ack_state->lost_packet_number;
        ack_only_loss_test_nb_notify++;
    }
    else if (notification == picoquic_congestion_notification_spurious_repeat) {
        ack_only_loss_test_nb_spurious++;
        ack_only_loss_test_nb_spurious_timer += (ack_state != NULL && ack_state->is_timer_loss);
    }
}

static const uint8_t ack_only_loss_ack_frame[] = { picoquic_frame_type_ack, 5, 0, 0, 0 };

/* Loss accounting follows RFC 9002 ack-eliciting rules, checked on encoded frames. */
static int ack_only_loss_frames_test(picoquic_quic_t* quic)
{
    int ret = 0;
    static const uint8_t ack_padding[] = { picoquic_frame_type_ack, 5, 0, 0, 0, 0, 0, 0, 0 };
    static const uint8_t ack_ping[] = { picoquic_frame_type_ack, 5, 0, 0, 0, picoquic_frame_type_ping };
    static const uint8_t challenge[] = { picoquic_frame_type_path_challenge, 1, 2, 3, 4, 5, 6, 7, 8 };
    static const uint8_t response[] = { picoquic_frame_type_path_response, 1, 2, 3, 4, 5, 6, 7, 8 };
    static const uint8_t ack_response[] = { picoquic_frame_type_ack, 5, 0, 0, 0,
        picoquic_frame_type_path_response, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0 };
    static const uint8_t ack_ecn_padding[] = { picoquic_frame_type_ack_ecn, 5, 0, 0, 0, 1, 0, 0, 0, 0 };
    static const uint8_t path_ack_padding[] = { picoquic_frame_type_path_ack, 1, 5, 0, 0, 0, 0, 0 };
    /* An ECN count of 1 would be read as a PING if the ECN counts were not skipped */
    static const uint8_t path_ack_ecn_padding[] = { picoquic_frame_type_path_ack_ecn, 1, 5, 0, 0, 0, 1, 0, 0, 0, 0 };
    static const uint8_t path_ack_ecn_response[] = { picoquic_frame_type_path_ack_ecn, 1, 5, 0, 0, 0, 1, 0, 0,
        picoquic_frame_type_path_response, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0 };
    struct {
        const uint8_t* frames;
        size_t length;
        int expected;
    } cases[] = {
        { ack_padding, sizeof(ack_padding), 0 },
        { ack_ping, sizeof(ack_ping), 1 },
        { challenge, sizeof(challenge), 1 },
        { response, sizeof(response), 1 },
        { ack_response, sizeof(ack_response), 1 },
        { ack_ecn_padding, sizeof(ack_ecn_padding), 0 },
        { path_ack_padding, sizeof(path_ack_padding), 0 },
        { path_ack_ecn_padding, sizeof(path_ack_ecn_padding), 0 },
        { path_ack_ecn_response, sizeof(path_ack_ecn_response), 1 }
    };

    for (size_t i = 0; ret == 0 && i < sizeof(cases) / sizeof(cases[0]); i++) {
        picoquic_packet_t* packet = picoquic_create_packet(quic);
        if (packet == NULL) {
            ret = -1;
        }
        else {
            int counted;
            packet->offset = 1;
            packet->bytes[0] = 0x40;
            memcpy(&packet->bytes[1], cases[i].frames, cases[i].length);
            packet->length = 1 + cases[i].length;
            counted = picoquic_is_packet_loss_counted(packet);
            if (counted != cases[i].expected) {
                DBG_PRINTF("Case %zu: loss counted %d, expected %d", i, counted, cases[i].expected);
                ret = -1;
            }
            picoquic_recycle_packet(quic, packet);
        }
    }
    return ret;
}

static picoquic_congestion_algorithm_t ack_only_loss_test_alg = {
    "ack_only_loss_test", 0xfd, 0, NULL, ack_only_loss_test_notify, NULL, NULL
};

/* The loss timer that starts when a later packet is acknowledged includes the ack delay requested from the peer. */
int rack_ack_delay_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    picoquic_packet_t* packet = NULL;
    const uint64_t sent = PERSISTENT_CONGESTION_TEST_P_SENT;
    const uint64_t acked = sent + 21000;
    /* Requested delay, and expected delay with a transport parameter of 5 ms */
    const uint64_t delays[][2] = { { 0, 5000 }, { 15000, 15000 }, { 2000, 5000 } };

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];

        cnx->cnx_state = picoquic_state_ready;
        cnx->remote_parameters.max_ack_delay = 5000;
        path_x->smoothed_rtt = 20000;
        path_x->retransmit_timer = 500000;
        if (persistent_congestion_test_queue(cnx, 10, 1, sent) != 0 ||
            (packet = picoquic_create_packet(quic)) == NULL) {
            ret = -1;
        }
        /* The next packet was sent 1 ms later and it is the last one acknowledged */
        pkt_ctx->highest_acknowledged = 11;
        pkt_ctx->highest_acknowledged_time = acked;
        pkt_ctx->latest_time_acknowledged = sent + 1000;
        pkt_ctx->send_sequence = 12;
        for (size_t i = 0; ret == 0 && i < sizeof(delays) / sizeof(delays[0]); i++) {
            uint64_t expected = acked + path_x->smoothed_rtt / 4 - 1000 + delays[i][1];
            uint64_t next_wake_time = UINT64_MAX;
            size_t header_length = 0;

            cnx->ack_frequency_delay_max = delays[i][0];
            (void)picoquic_retransmit_needed(cnx, picoquic_packet_context_application, path_x, acked,
                &next_wake_time, packet, PICOQUIC_MAX_PACKET_SIZE, &header_length);
            if (next_wake_time != expected) {
                DBG_PRINTF("Requested delay %" PRIu64 ", wake time %" PRIu64 " instead of %" PRIu64,
                    delays[i][0], next_wake_time, expected);
                ret = -1;
            }
        }
        if (packet != NULL) {
            picoquic_recycle_packet(quic, packet);
        }
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }
    return ret;
}

/* The peer need not ACK an ACK only packet: its loss is not counted or notified to the CC, an ACK eliciting loss is. */
int ack_only_loss_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    picoquic_packet_t* packet = NULL;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];
        picoquic_congestion_algorithm_t const* saved_alg = cnx->congestion_alg;
        const uint64_t sent = PERSISTENT_CONGESTION_TEST_P_SENT;
        uint64_t next_wake_time = UINT64_MAX;
        size_t header_length = 0;

        cnx->congestion_alg = &ack_only_loss_test_alg;
        cnx->cnx_state = picoquic_state_ready;
        path_x->smoothed_rtt = 20000;
        path_x->rtt_variant = 5000;
        ack_only_loss_test_nb_notify = 0;
        ack_only_loss_test_nb_spurious = 0;
        ack_only_loss_test_nb_spurious_timer = 0;
        ack_only_loss_test_lost_number = 0;
        /* Both packets are 3 or more below the highest acked number, so both are declared lost. */
        if (persistent_congestion_test_queue(cnx, 10, 0, sent) != 0 ||
            persistent_congestion_test_queue(cnx, 11, 1, sent + 1000) != 0 ||
            (packet = picoquic_create_packet(quic)) == NULL) {
            ret = -1;
        }
        else {
            /* Packet 10 carries an ACK, packet 11 a DATAGRAM, which keeps it for spurious loss detection */
            memcpy(pkt_ctx->pending_first->bytes, ack_only_loss_ack_frame, sizeof(ack_only_loss_ack_frame));
            pkt_ctx->pending_last->bytes[0] = picoquic_frame_type_datagram;
            pkt_ctx->highest_acknowledged = 20;
            pkt_ctx->latest_time_acknowledged = sent + 10000;
            pkt_ctx->send_sequence = 21;
            (void)picoquic_retransmit_needed(cnx, picoquic_packet_context_application, path_x, sent + 50000,
                &next_wake_time, packet, PICOQUIC_MAX_PACKET_SIZE, &header_length);
            if (pkt_ctx->pending_first != NULL) {
                DBG_PRINTF("%s", "Lost packets are still queued");
                ret = -1;
            }
            else if (ack_only_loss_test_nb_notify != 1 || ack_only_loss_test_lost_number != 11) {
                DBG_PRINTF("Expected 1 notification for packet 11, got %d, lost number %" PRIu64,
                    ack_only_loss_test_nb_notify, ack_only_loss_test_lost_number);
                ret = -1;
            }
            else if (path_x->nb_losses_found != 1 || path_x->total_bytes_lost != 40) {
                DBG_PRINTF("Expected 1 loss of 40 bytes, got %" PRIu64 " losses, %" PRIu64 " bytes",
                    path_x->nb_losses_found, path_x->total_bytes_lost);
                ret = -1;
            }
            else if (persistent_congestion_test_queue(cnx, 12, 0, sent + 2000) != 0) {
                ret = -1;
            }
            else {
                /* Safeguard: packet 12 is an ACK forced in the spurious detection queue without counting a loss */
                picoquic_ack_frame_data_t ack_data = { 0 };
                memcpy(pkt_ctx->pending_last->bytes, ack_only_loss_ack_frame, sizeof(ack_only_loss_ack_frame));
                (void)picoquic_dequeue_retransmit_packet(cnx, pkt_ctx, pkt_ctx->pending_last, 0, 0);
                /* A late ACK of the uncounted packet undoes nothing, one of the counted packet undoes its loss. */
                (void)picoquic_check_spurious_retransmission(cnx, picoquic_packet_context_application, pkt_ctx,
                    12, 12, sent + 60000, pkt_ctx->retransmitted_newest, &ack_data);
                if (path_x->total_bytes_lost != 40 || ack_only_loss_test_nb_spurious != 0) {
                    DBG_PRINTF("After late ACK of packet 12, %" PRIu64 " bytes lost, %d spurious notifications",
                        path_x->total_bytes_lost, ack_only_loss_test_nb_spurious);
                    ret = -1;
                }
                else {
                    (void)picoquic_check_spurious_retransmission(cnx, picoquic_packet_context_application, pkt_ctx,
                        11, 11, sent + 61000, pkt_ctx->retransmitted_newest, &ack_data);
                    if (path_x->total_bytes_lost != 0 || ack_only_loss_test_nb_spurious != 1) {
                        DBG_PRINTF("After late ACK of packet 11, %" PRIu64 " bytes lost, %d spurious notifications",
                            path_x->total_bytes_lost, ack_only_loss_test_nb_spurious);
                        ret = -1;
                    }
                    else if (persistent_congestion_test_queue(cnx, 21, 1, sent + 3000) != 0) {
                        ret = -1;
                    }
                    else {
                        /* Packet 21 is only lost when the timer expires. Its late ACK is notified as such. */
                        pkt_ctx->pending_last->bytes[0] = picoquic_frame_type_datagram;
                        pkt_ctx->send_sequence = 22;
                        (void)picoquic_retransmit_needed(cnx, picoquic_packet_context_application, path_x, sent + 5000000,
                            &next_wake_time, packet, PICOQUIC_MAX_PACKET_SIZE, &header_length);
                        (void)picoquic_check_spurious_retransmission(cnx, picoquic_packet_context_application, pkt_ctx,
                            21, 21, sent + 5001000, pkt_ctx->retransmitted_newest, &ack_data);
                        if (ack_only_loss_test_nb_spurious != 2 || ack_only_loss_test_nb_spurious_timer != 1) {
                            DBG_PRINTF("After late ACK of packet 21, %d spurious notifications, %d after a timeout",
                                ack_only_loss_test_nb_spurious, ack_only_loss_test_nb_spurious_timer);
                            ret = -1;
                        }
                    }
                }
            }
        }
        if (ret == 0) {
            ret = ack_only_loss_frames_test(quic);
        }
        if (packet != NULL) {
            picoquic_recycle_packet(quic, packet);
        }
        /* The stub has no delete function. */
        cnx->congestion_alg = saved_alg;
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);
    return ret;
}

/* When only ACKs are sent, every second ACK only packet becomes a probe, at most once per RTT. */
int ack_probe_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        const uint64_t rtt = 20000;
        const uint64_t interval = 4 * rtt;
        const uint64_t t0 = 1000000;
        struct {
            uint64_t time;
            int is_ack_eliciting; /* Kind of packet sent at that time, after the check */
            int expected;
        } steps[] = {
            { t0, 1, 0 }, /* Data packet */
            { t0 + 1000, 0, 0 }, /* First ACK only packet: no probe */
            { t0 + 2000, 0, 0 }, /* Second, but within 4 RTT of the data packet */
            { t0 + interval - 1, 0, 0 }, /* Just before the 4 RTT interval */
            { t0 + interval, 1, 1 }, /* 4 RTT after: probe, sent as ack-eliciting */
            { t0 + interval + 1000, 0, 0 }, /* First ACK only after the probe */
            { t0 + 2 * interval + 1000, 0, 1 }, /* Second, more than 4 RTT later: probe due, but sent as ACK only */
            { t0 + 2 * interval + 2000, 0, 1 } /* Still due until an ack-eliciting packet is sent */
        };

        path_x->smoothed_rtt = rtt;
        for (size_t i = 0; ret == 0 && i < sizeof(steps) / sizeof(steps[0]); i++) {
            int needed = picoquic_is_ack_probe_needed(path_x, steps[i].time);
            if (needed != steps[i].expected) {
                DBG_PRINTF("Step %zu: probe needed %d, expected %d", i, needed, steps[i].expected);
                ret = -1;
            }
            picoquic_update_ack_probe_state(path_x, steps[i].is_ack_eliciting, steps[i].time);
        }
    }

    picoquic_test_delete_minimal_cnx(&quic, &cnx);
    return ret;
}

/* Queue packets 1 to nb_packets, with a CC reset before reset_pn, then decode one ECN ACK frame */
static int ack_ecn_reset_decode(picoquic_cnx_t* cnx, uint64_t nb_packets, uint64_t reset_pn,
    const uint8_t* ack_frame, size_t ack_frame_length, uint64_t current_time)
{
    int ret = 0;
    picoquic_path_t* path_x = cnx->path[0];
    picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];

    cnx->cnx_state = picoquic_state_ready;
    path_x->smoothed_rtt = 20000;
    path_x->rtt_min = 20000;
    path_x->rtt_variant = 5000;
    for (uint64_t seq = 1; ret == 0 && seq <= nb_packets; seq++) {
        ret = persistent_congestion_test_queue(cnx, seq, 1, current_time - 30000 + seq * 100);
    }
    pkt_ctx->send_sequence = nb_packets + 1;
    path_x->cc_reset_pn = reset_pn;
    if (ret == 0 && picoquic_decode_ack_frame(cnx, ack_frame, ack_frame + ack_frame_length, current_time,
        picoquic_epoch_1rtt, 1, 0, NULL) != ack_frame + ack_frame_length) {
        DBG_PRINTF("%s", "cannot decode the ACK frame");
        ret = -1;
    }
    return ret;
}

/* ECN counts reported for packets sent before a CC reset must not reach the path totals read by the CC:
 * not when the ACK only covers old packets, and not when one ACK covers 30 old packets and 1 new one */
int ack_ecn_reset_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    picoquic_congestion_algorithm_t const* saved_alg = NULL;
    /* ACK 1..3 (sent before the reset) with ect0 1, ce 2; then ACK 1..6 with ect0 3, ce 3 */
    const uint8_t ack_old[] = { picoquic_frame_type_ack_ecn, 3, 0, 0, 2, 1, 0, 2 };
    const uint8_t ack_new[] = { picoquic_frame_type_ack_ecn, 6, 0, 0, 5, 3, 0, 3 };
    /* ACK 1..31 with ect0 27, ce 4: packet 31 is the only one sent after the reset */
    const uint8_t ack_mixed[] = { picoquic_frame_type_ack_ecn, 31, 0, 0, 30, 27, 0, 4 };

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[picoquic_packet_context_application];

        saved_alg = cnx->congestion_alg;
        cnx->congestion_alg = &persistent_congestion_test_alg;
        ret = ack_ecn_reset_decode(cnx, 6, 4, ack_old, sizeof(ack_old), 1000000);
        if (ret == 0 && (pkt_ctx->ecn_ce_last_reported != 2 || path_x->ecn_ce_total_remote != 0 ||
            path_x->ecn_ect0_total_remote != 0)) {
            DBG_PRINTF("after old ACK, ctx ce %" PRIu64 ", path ect0 %" PRIu64 " ce %" PRIu64,
                pkt_ctx->ecn_ce_last_reported, path_x->ecn_ect0_total_remote, path_x->ecn_ce_total_remote);
            ret = -1;
        }
        if (ret == 0 && picoquic_decode_ack_frame(cnx, ack_new, ack_new + sizeof(ack_new), 1001000,
            picoquic_epoch_1rtt, 1, 0, NULL) != ack_new + sizeof(ack_new)) {
            DBG_PRINTF("%s", "cannot decode the second ACK frame");
            ret = -1;
        }
        else if (ret == 0 && (path_x->ecn_ce_total_remote != 1 || path_x->ecn_ect0_total_remote != 2)) {
            DBG_PRINTF("after new ACK, path ect0 %" PRIu64 " ce %" PRIu64 ", expected 2, 1",
                path_x->ecn_ect0_total_remote, path_x->ecn_ce_total_remote);
            ret = -1;
        }
        cnx->congestion_alg = saved_alg;
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    if (ret == 0) {
        simulated_time = 0;
        if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
            ret = -1;
        }
        else {
            picoquic_path_t* path_x = cnx->path[0];

            saved_alg = cnx->congestion_alg;
            cnx->congestion_alg = &persistent_congestion_test_alg;
            ret = ack_ecn_reset_decode(cnx, 31, 31, ack_mixed, sizeof(ack_mixed), 1000000);
            if (ret == 0 && (path_x->ecn_ce_total_remote > 1 || path_x->ecn_ce_total_remote + path_x->ecn_ect0_total_remote > 1)) {
                DBG_PRINTF("mixed ACK charged path ect0 %" PRIu64 " ce %" PRIu64 " for one packet sent after the reset",
                    path_x->ecn_ect0_total_remote, path_x->ecn_ce_total_remote);
                ret = -1;
            }
            cnx->congestion_alg = saved_alg;
        }
        picoquic_test_delete_minimal_cnx(&quic, &cnx);
    }

    return ret;
}

/* Stub CC algorithm recording the path of the last CE notification. */
static picoquic_path_t* ack_ecn_path_test_notified;

static void ack_ecn_path_test_notify(picoquic_cnx_t* UNUSED(cnx), picoquic_path_t* path_x,
    picoquic_congestion_notification_t notification, picoquic_per_ack_state_t* UNUSED(ack_state), uint64_t UNUSED(current_time))
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(cnx);
    UNREFERENCED_PARAMETER(ack_state);
    UNREFERENCED_PARAMETER(current_time);
#endif
    if (notification == picoquic_congestion_notification_ecn_ec) {
        ack_ecn_path_test_notified = path_x;
    }
}

static picoquic_congestion_algorithm_t ack_ecn_path_test_alg = {
    "ack_ecn_path_test", 0xfe, 0, NULL, ack_ecn_path_test_notify, NULL, NULL
};

/* Prague must read the path totals: CE marks on packets sent before a CC reset do not end slow start */
static int ack_ecn_path_prague_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    /* Packets 1..3 are sent before the reset. The only later CE mark is in the last ACK */
    const uint8_t acks[3][8] = {
        { picoquic_frame_type_ack_ecn, 3, 0, 0, 2, 0, 1, 2 },
        { picoquic_frame_type_ack_ecn, 5, 0, 0, 4, 0, 3, 2 },
        { picoquic_frame_type_ack_ecn, 6, 0, 0, 5, 0, 3, 3 } };
    const uint64_t expected_state[3] = { 0, 0, 1 };

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_set_congestion_algorithm(cnx, picoquic_prague_algorithm);
        for (int i = 0; ret == 0 && i < 3; i++) {
            uint64_t state = 0;
            uint64_t param = 0;

            if (i == 0) {
                ret = ack_ecn_reset_decode(cnx, 6, 4, acks[i], sizeof(acks[i]), 1000000);
            }
            else if (picoquic_decode_ack_frame(cnx, acks[i], acks[i] + sizeof(acks[i]), 1000000 + 1000 * (uint64_t)i,
                picoquic_epoch_1rtt, 1, 0, NULL) != acks[i] + sizeof(acks[i])) {
                DBG_PRINTF("cannot decode ACK frame %d", i);
                ret = -1;
            }
            cnx->congestion_alg->alg_observe(cnx->path[0], &state, &param);
            if (ret == 0 && state != expected_state[i]) {
                DBG_PRINTF("after ACK %d, prague state %" PRIu64 ", expected %" PRIu64, i, state, expected_state[i]);
                ret = -1;
            }
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

/* With multipath, CE marks are notified on the path named in the PATH_ACK, even if it acks no new packet */
static int ack_ecn_path_multipath_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    struct sockaddr_storage peer = { 0 };

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        cnx->is_multipath_enabled = 1;
        if (picoquic_create_path(cnx, simulated_time, NULL, (struct sockaddr*)&peer, 0, 1) < 0 || cnx->nb_paths != 2) {
            ret = -1;
        }
        else {
            picoquic_congestion_algorithm_t const* saved_alg = cnx->congestion_alg;
            /* Path 1, ACK 1..3, ect0 1, ect1 0, ce 2 */
            const uint8_t ack_body[] = { 1, 3, 0, 0, 2, 1, 0, 2 };
            uint8_t frame[32];
            uint8_t* bytes = picoquic_frames_varint_encode(frame, frame + sizeof(frame), picoquic_frame_type_path_ack_ecn);

            memcpy(bytes, ack_body, sizeof(ack_body));
            bytes += sizeof(ack_body);
            cnx->path[1]->pkt_ctx.send_sequence = 4;
            cnx->path[1]->pkt_ctx.highest_acknowledged = 3;
            ack_ecn_path_test_notified = NULL;
            cnx->congestion_alg = &ack_ecn_path_test_alg;
            if (picoquic_decode_ack_frame(cnx, frame, bytes, 1000000, picoquic_epoch_1rtt, 1, 1, NULL) != bytes) {
                DBG_PRINTF("%s", "cannot decode the PATH_ACK frame");
                ret = -1;
            }
            else if (ack_ecn_path_test_notified != cnx->path[1]) {
                DBG_PRINTF("CE marks of path 1 notified on %s",
                    (ack_ecn_path_test_notified == NULL) ? "no path" : "the wrong path");
                ret = -1;
            }
            cnx->congestion_alg = saved_alg;
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}

int ack_ecn_path_test(void)
{
    int ret = ack_ecn_path_prague_test();

    if (ret == 0) {
        ret = ack_ecn_path_multipath_test();
    }
    return ret;
}

/* One CE marked datagram with coalesced Initial, Handshake and 1-RTT packets is reported in three number spaces.
 * Reno must reduce its window once, when the 1-RTT packet is acked */
int ack_ecn_coalesced_test(void)
{
    int ret = 0;
    uint64_t simulated_time = 0;
    picoquic_quic_t* quic = NULL;
    picoquic_cnx_t* cnx = NULL;
    const struct {
        picoquic_packet_type_enum ptype;
        picoquic_packet_context_enum pc;
        int epoch;
    } spaces[3] = {
        { picoquic_packet_initial, picoquic_packet_context_initial, picoquic_epoch_initial },
        { picoquic_packet_handshake, picoquic_packet_context_handshake, picoquic_epoch_handshake },
        { picoquic_packet_1rtt_protected, picoquic_packet_context_application, picoquic_epoch_1rtt } };
    /* ACK of packet 0, with ce 1 */
    const uint8_t ack[] = { picoquic_frame_type_ack_ecn, 0, 0, 0, 0, 0, 0, 1 };

    if (picoquic_test_set_minimal_cnx_with_time(&quic, &cnx, &simulated_time) != 0) {
        ret = -1;
    }
    else {
        picoquic_path_t* path_x = cnx->path[0];
        uint64_t cwin_initial;

        picoquic_set_congestion_algorithm(cnx, picoquic_newreno_algorithm);
        cwin_initial = path_x->cwin;

        for (int i = 0; ret == 0 && i < 3; i++) {
            picoquic_packet_t* packet = picoquic_create_packet(quic);

            if (packet == NULL) {
                ret = -1;
            }
            else {
                packet->ptype = spaces[i].ptype;
                packet->pc = spaces[i].pc;
                packet->sequence_number = 0;
                packet->length = 40;
                memset(packet->bytes, 0, packet->length);
                packet->send_time = 1000000;
                packet->send_path = path_x;
                packet->is_evaluated = 1;
                packet->is_ack_eliciting = 1;
                picoquic_queue_for_retransmit(cnx, path_x, packet, packet->length, packet->send_time);
                cnx->pkt_ctx[spaces[i].pc].send_sequence = 1;
            }
        }
        for (int i = 0; ret == 0 && i < 3; i++) {
            int is_1rtt = (spaces[i].pc == picoquic_packet_context_application);

            if (picoquic_decode_ack_frame(cnx, ack, ack + sizeof(ack), 1020000 + 1000 * (uint64_t)i,
                spaces[i].epoch, 1, 0, NULL) != ack + sizeof(ack)) {
                DBG_PRINTF("cannot decode ACK frame %d", i);
                ret = -1;
            }
            else if (cnx->pkt_ctx[spaces[i].pc].ecn_ce_last_reported != 1 || path_x->ecn_ce_total_remote != (uint64_t)is_1rtt) {
                DBG_PRINTF("after coalesced ACK %d, path ce %" PRIu64 ", expected %d", i, path_x->ecn_ce_total_remote, is_1rtt);
                ret = -1;
            }
            else if ((path_x->cwin < cwin_initial) != is_1rtt || path_x->cwin < cwin_initial / 2) {
                DBG_PRINTF("after coalesced ACK %d, cwin %" PRIu64 ", initial %" PRIu64, i, path_x->cwin, cwin_initial);
                ret = -1;
            }
        }
    }
    picoquic_test_delete_minimal_cnx(&quic, &cnx);

    return ret;
}
