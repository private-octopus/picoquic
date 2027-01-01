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

#include <stdlib.h>
#include <string.h>
#include "picoquic.h"
#include "picoquic_internal.h"
#include "picoquic_unified_log.h"
#include "tls_api.h"
#include "picosplay.h"

/* stream data splay management */
int64_t picoquic_stream_data_node_compare(void* l, void* r)
{
    /* Offset values are from 0 to 2^62-1, which means we are not worried with rollover */
    return ((picoquic_stream_data_node_t*)l)->offset - ((picoquic_stream_data_node_t*)r)->offset;
}

picosplay_node_t* picoquic_stream_data_node_create(void* value)
{
    return &((picoquic_stream_data_node_t*)value)->stream_data_node;
}


void* picoquic_stream_data_node_value(picosplay_node_t* node)
{
    return (void*)((char*)node - offsetof(struct st_picoquic_stream_data_node_t, stream_data_node));
}

void picoquic_stream_data_node_recycle(picoquic_stream_data_node_t* stream_data)
{
    if (stream_data->quic->nb_data_nodes_in_pool < PICOQUIC_MAX_PACKETS_IN_POOL) {
        stream_data->next_stream_data = stream_data->quic->p_first_data_node;
        stream_data->quic->p_first_data_node = stream_data;
        stream_data->quic->nb_data_nodes_in_pool++;
    }
    else {
        stream_data->quic->nb_data_nodes_allocated--;
        free(stream_data);
    }
}

void picoquic_stream_data_node_delete(void* UNUSED(tree), picosplay_node_t* node)
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(tree);
#endif
    picoquic_stream_data_node_t* stream_data = (picoquic_stream_data_node_t*)picoquic_stream_data_node_value(node);

    picoquic_stream_data_node_recycle(stream_data);
}

void picoquic_remove_stream_data_node(picoquic_cnx_t* cnx, picoquic_stream_head_t* stream, picoquic_stream_data_node_t* data)
{
    if (data == stream->first_stream_data) {
        /* The delete callback can immediately recycle data. */
        stream->first_stream_data = (picoquic_stream_data_node_t*)picosplay_next(&data->stream_data_node);
    }
    stream->data_node_bytes -= data->length;
    cnx->stream_data_node_bytes -= data->length;
    picosplay_delete_hint(&stream->stream_data_tree, &data->stream_data_node);
    cnx->nb_stream_data_nodes--;
}

picoquic_stream_data_node_t* picoquic_stream_data_node_alloc(picoquic_quic_t* quic)
{
    picoquic_stream_data_node_t* stream_data = quic->p_first_data_node;

    if (stream_data == NULL) {
        stream_data = (picoquic_stream_data_node_t*)
            malloc(sizeof(picoquic_stream_data_node_t));

        if (stream_data != NULL) {
            /* It might be sufficient to zero the metadata, but zeroing everything
             * appears safer, and does not confuse checkers like valgrind.
             */
            memset(stream_data, 0, sizeof(picoquic_stream_data_node_t));
            stream_data->quic = quic;
            quic->nb_data_nodes_allocated++;
            if (quic->nb_data_nodes_allocated > quic->nb_data_nodes_allocated_max) {
                quic->nb_data_nodes_allocated_max = quic->nb_data_nodes_allocated;
            }
        }
    }
    else {
        quic->p_first_data_node = stream_data->next_stream_data;
        stream_data->next_stream_data = NULL;
        stream_data->bytes = NULL;
        quic->nb_data_nodes_in_pool--;
    }

    return stream_data;
}

/* Stream splay management */

static int64_t picoquic_stream_node_compare(void* l, void* r)
{
    /* STream values are from 0 to 2^62-1, which means we are not worried with rollover */
    return ((picoquic_stream_head_t*)l)->stream_id - ((picoquic_stream_head_t*)r)->stream_id;
}

static picosplay_node_t* picoquic_stream_node_create(void* value)
{
    return &((picoquic_stream_head_t*)value)->stream_node;
}


static void* picoquic_stream_node_value(picosplay_node_t* node)
{
    return (void*)((char*)node - offsetof(struct st_picoquic_stream_head_t, stream_node));
}

void picoquic_clear_stream(picoquic_stream_head_t* stream)
{
    picoquic_stream_queue_node_t* ready = stream->send_queue;
    picoquic_stream_queue_node_t* next;

    while ((next = ready) != NULL) {
        ready = next->next_stream_data;
        if (next->bytes != NULL) {
            free(next->bytes);
        }
        free(next);
    }
    stream->send_queue = NULL;
    stream->first_stream_data = NULL;
    picosplay_empty_tree(&stream->stream_data_tree);
    picoquic_sack_list_free(&stream->sack_list);
}


static void picoquic_stream_node_delete(void* tree, picosplay_node_t* node)
{
    picoquic_cnx_t* cnx = (picoquic_cnx_t*)((char*)tree - offsetof(picoquic_cnx_t, stream_tree));
    picoquic_stream_head_t* stream = picoquic_stream_node_value(node);

    /* Only application streams are counted and scheduled for output. */
    cnx->nb_stream_data_nodes -= (uint64_t)stream->stream_data_tree.size;
    cnx->stream_data_node_bytes -= stream->data_node_bytes;
    picoquic_remove_output_stream(cnx, stream);
    picoquic_clear_stream(stream);

    free(stream);
}

void picoquic_init_tls_tree(picoquic_cnx_t* cnx, int epoch) {
    picosplay_init_tree(&cnx->tls_stream[epoch].stream_data_tree, picoquic_stream_data_node_compare, picoquic_stream_data_node_create, picoquic_stream_data_node_delete, picoquic_stream_data_node_value);
}

void picoquic_init_stream_tree(picoquic_cnx_t* cnx)
{
    picosplay_init_tree(&cnx->stream_tree, picoquic_stream_node_compare, picoquic_stream_node_create, picoquic_stream_node_delete, picoquic_stream_node_value);
}

/* Adding data to stream, managing priorities, etc. */

static picoquic_stream_head_t* picoquic_find_stream_for_writing(picoquic_cnx_t* cnx,
    uint64_t stream_id, int* ret)
{
    picoquic_stream_head_t* stream = picoquic_find_stream(cnx, stream_id);

    *ret = 0;

    if (stream == NULL) {
        /* Need to check that the ID is authorized */

        /* Check parity */
        if (IS_CLIENT_STREAM_ID(stream_id) != cnx->client_mode) {
            *ret = PICOQUIC_ERROR_INVALID_STREAM_ID;
        }

        if (*ret == 0) {
            if (stream_id < cnx->next_stream_id[STREAM_TYPE_FROM_ID(stream_id)]) {
                *ret = PICOQUIC_ERROR_STREAM_ALREADY_CLOSED;
            }
            else {
                stream = picoquic_create_missing_streams(cnx, stream_id, 0);
                if (stream == NULL) {
                    *ret = PICOQUIC_ERROR_MEMORY;
                }
            }
        }
    }

    return stream;
}

int picoquic_set_app_stream_ctx(picoquic_cnx_t* cnx,
    uint64_t stream_id, void* app_stream_ctx)
{
    int ret = 0;
    picoquic_stream_head_t* stream;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    stream = picoquic_find_stream_for_writing(cnx, stream_id, &ret);
    if (ret == 0) {
        stream->app_stream_ctx = app_stream_ctx;
    }

    return ret;
}

void picoquic_unlink_app_stream_ctx(picoquic_cnx_t* cnx, uint64_t stream_id)
{
    picoquic_stream_head_t* stream;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    stream = picoquic_find_stream(cnx, stream_id);
    if (stream != NULL) {
        stream->app_stream_ctx = NULL;
    }
}

int picoquic_mark_active_stream_internal(picoquic_cnx_t* cnx,
    uint64_t stream_id, int is_active, void* app_stream_ctx, int do_update_ctx)
{
    int ret = 0;
    picoquic_stream_head_t* stream;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    stream = picoquic_find_stream_for_writing(cnx, stream_id, &ret);
    if (ret == 0) {
        if (is_active) {
            /* The call only fails if the stream was closed or reset */
            if (!stream->fin_requested &&
                (!stream->reset_requested || !picoquic_reliable_prefix_is_acked(stream))) {
                if (do_update_ctx) {
                    stream->app_stream_ctx = app_stream_ctx;
                }
                if (!stream->is_active) {
                    stream->is_active = 1;
                    picoquic_reinsert_by_wake_time(cnx->quic, cnx, picoquic_get_quic_time(cnx->quic));
                    picoquic_update_output_stream(cnx, stream);
                    picoquic_log_app_message(cnx,
                        "Stream %" PRIu64 " marked active: wake time forced to now, is_output_stream=%d",
                        stream_id, stream->is_output_stream);
                }
                else {
                    /* The stream was already marked active: this call is a no-op.
                     * Since the wake time is only forced to "now" on the 0->1
                     * transition above, an application that relies on repeated
                     * calls to picoquic_mark_active_stream to signal "more data
                     * is ready" (rather than clearing is_active via is_still_active=0
                     * between calls) will not get a fresh callback from this call. */
                    picoquic_log_app_message(cnx,
                        "Stream %" PRIu64 " mark active: already active, no-op (no wake update)",
                        stream_id);
                }
            }
            else {
                ret = PICOQUIC_ERROR_CANNOT_SET_ACTIVE_STREAM;
            }
        }
        else {
            if (stream->is_active) {
                stream->is_active = 0;
                if (do_update_ctx) {
                    stream->app_stream_ctx = app_stream_ctx;
                }
                picoquic_update_output_stream(cnx, stream);
            }
        }
    }

    return ret;
}

int picoquic_mark_active_stream(picoquic_cnx_t* cnx,
    uint64_t stream_id, int is_active, void* app_stream_ctx)
{
    return picoquic_mark_active_stream_internal(cnx, stream_id, is_active, app_stream_ctx, 1);
}

int picoquic_mark_active_stream_v2(picoquic_cnx_t* cnx,
    uint64_t stream_id, int is_active)
{
    return picoquic_mark_active_stream_internal(cnx, stream_id, is_active, NULL, 0);
}

int picoquic_set_stream_not_coalesced(picoquic_cnx_t* cnx, uint64_t stream_id, int is_not_coalesced)
{
    int ret = 0;
    picoquic_stream_head_t* stream;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    stream = picoquic_find_stream_for_writing(cnx, stream_id, &ret);
    if (ret == 0) {
        stream->is_not_coalesced = is_not_coalesced;
    }

    return ret;
}


void picoquic_set_default_priority(picoquic_quic_t* quic, uint8_t default_stream_priority)
{
    PICOQUIC_THREAD_CHECK(quic);
    quic->default_stream_priority = default_stream_priority;
}

int picoquic_set_stream_priority(picoquic_cnx_t* cnx, uint64_t stream_id, uint8_t stream_priority)
{
    int ret = 0;
    picoquic_stream_head_t* stream;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    stream = picoquic_find_stream_for_writing(cnx, stream_id, &ret);
    if (ret == 0) {
        stream->stream_priority = stream_priority;
        picoquic_reorder_output_stream(cnx, stream);
    }

    return ret;
}

int picoquic_mark_high_priority_stream(picoquic_cnx_t* cnx, uint64_t stream_id, int is_high_priority)
{
    int ret;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    if (is_high_priority) {
        cnx->high_priority_stream_id = stream_id;
    }
    else if (cnx->high_priority_stream_id == stream_id) {
        cnx->high_priority_stream_id = UINT64_MAX;
    }

    ret = picoquic_set_stream_priority(cnx, stream_id, (is_high_priority) ? 0 : cnx->quic->default_stream_priority);

    return ret;
}

int picoquic_add_to_stream_with_ctx(picoquic_cnx_t* cnx, uint64_t stream_id,
    const uint8_t* data, size_t length, int set_fin, void* app_stream_ctx)
{
    int ret = 0;
    picoquic_stream_head_t* stream;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    stream = picoquic_find_stream_for_writing(cnx, stream_id, &ret);
    if (ret == 0 && set_fin) {
        if (stream->fin_requested) {
            /* app error, notified the fin twice*/
            if (length > 0) {
                ret = -1;
            }
        }
        else {
            stream->fin_requested = 1;
        }
    }

    /* If our side has sent RST_STREAM or received STOP_SENDING, we should not send anymore data. */
    if (ret == 0 && ((stream->reset_sent && stream->sent_offset >= stream->reliable_size) || stream->stop_sending_received)) {
        ret = -1;
    }

    if (ret == 0 && length > 0) {
        picoquic_stream_queue_node_t* stream_data = (picoquic_stream_queue_node_t*)
            malloc(sizeof(picoquic_stream_queue_node_t));
        if (stream_data == 0) {
            ret = -1;
        }
        else {
            stream_data->bytes = (uint8_t*)malloc(length);

            if (stream_data->bytes == NULL) {
                free(stream_data);
                stream_data = NULL;
                ret = -1;
            }
            else {
                picoquic_stream_queue_node_t** pprevious = &stream->send_queue;
                picoquic_stream_queue_node_t* next = stream->send_queue;

                memcpy(stream_data->bytes, data, length);
                stream_data->length = length;
                stream_data->offset = 0;
                stream_data->next_stream_data = NULL;

                while (next != NULL) {
                    pprevious = &next->next_stream_data;
                    next = next->next_stream_data;
                }

                *pprevious = stream_data;
            }
        }

    }

    if (ret == 0) {
        if (length > 0 || set_fin) {
            picoquic_reinsert_by_wake_time(cnx->quic, cnx, picoquic_get_quic_time(cnx->quic));
        }
        cnx->nb_bytes_queued += length;
        stream->is_active = 0;
        stream->app_stream_ctx = app_stream_ctx;
        picoquic_update_output_stream(cnx, stream);
    }

    return ret;
}

int picoquic_add_to_stream(picoquic_cnx_t* cnx, uint64_t stream_id,
    const uint8_t* data, size_t length, int set_fin)
{
    return picoquic_add_to_stream_with_ctx(cnx, stream_id, data, length, set_fin, NULL);
}


void picoquic_reset_stream_ctx(picoquic_cnx_t* cnx, uint64_t stream_id)
{
    picoquic_stream_head_t* stream;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    if ((stream = picoquic_find_stream(cnx, stream_id)) != NULL) {
        stream->app_stream_ctx = NULL;
    }
}

static int picoquic_queue_reset_stream_frame(picoquic_cnx_t* cnx, picoquic_stream_head_t* stream)
{
    uint8_t buffer[128];
    uint8_t* bytes = NULL;
    uint8_t* bytes_max = buffer + sizeof(buffer);
    int more_data = 0;
    int is_pure_ack = 0;
    int ret = 0;

    bytes = (stream->reliable_size > 0) ? picoquic_format_reset_stream_at_frame(stream, buffer, bytes_max, &more_data, &is_pure_ack) :
        picoquic_format_reset_stream_frame(stream, buffer, bytes_max, &more_data, &is_pure_ack);
    if (bytes == NULL || more_data != 0) {
        ret = PICOQUIC_ERROR_UNEXPECTED_ERROR;
    }
    else {
        ret = picoquic_queue_misc_frame(cnx, buffer, bytes - buffer, is_pure_ack, picoquic_packet_context_application);
        picoquic_update_output_stream(cnx, stream);
    }

    return ret;
}

int picoquic_reset_stream_at(picoquic_cnx_t* cnx,
    uint64_t stream_id, uint64_t local_stream_error, uint64_t reliable_size)
{
    int ret = 0;
    picoquic_stream_head_t* stream = NULL;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    if (reliable_size > 0 && !cnx->is_reset_stream_at_enabled) {
        ret = PICOQUIC_ERROR_ILLEGAL_TRANSPORT_EXTENSION;
    }
    else if ((stream = picoquic_find_stream(cnx, stream_id)) == NULL) {
        ret = (stream_id < cnx->next_stream_id[STREAM_TYPE_FROM_ID(stream_id)])?
            PICOQUIC_ERROR_STREAM_ALREADY_CLOSED:PICOQUIC_ERROR_INVALID_STREAM_ID;
    }
    else {
        stream->app_stream_ctx = NULL;
        if (stream->fin_sent && picoquic_check_sack_list(&stream->sack_list, 0, stream->sent_offset) != 0) {
            /* All the stream bytes and the FIN were acknowledged: nothing left to reset, not an error. */
            ret = 0;
        }
        else if (!stream->reset_requested) {
            if (reliable_size > stream->sent_offset) {
                ret = PICOQUIC_ERROR_OFFSET_TOO_BIG;
            }
            else {
                stream->reliable_size = reliable_size;
                stream->local_error = local_stream_error;
                stream->reset_requested = 1;

                if (IS_LOCAL_STREAM_ID(stream_id, cnx->client_mode) &&
                    STREAM_RANK_FROM_ID(stream_id) > ((IS_BIDIR_STREAM_ID(stream_id)) ?
                        cnx->max_streams_bidir_remote : cnx->max_streams_unidir_remote)) {
                    picoquic_reinsert_by_wake_time(cnx->quic, cnx, picoquic_get_quic_time(cnx->quic));
                }
                else {
                    ret = picoquic_queue_reset_stream_frame(cnx, stream);
                }
            }
        }
    }
    return ret;
}

int picoquic_reset_stream(picoquic_cnx_t* cnx,
    uint64_t stream_id, uint64_t local_stream_error)
{
    return picoquic_reset_stream_at(cnx, stream_id, local_stream_error, 0);
}

uint64_t picoquic_get_next_local_stream_id(picoquic_cnx_t* cnx, int is_unidir)
{
    /* This code could be written as:
     * int stream_type_id = ((cnx->client_mode ^ 1) | ((is_unidir) ? 2 : 0));
     * but Visual Studio produces an obnoxious error message about
     * mixing bitwise or and logical or. */
    int stream_type_id = cnx->client_mode ^ 1;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    if (is_unidir) {
        stream_type_id |= 2;
    }

    return cnx->next_stream_id[stream_type_id];
}

/*
* Send the stop sending frame.
* 
* In the previous version of this code, "stop_sending" was implemented
* as part of the "format stream frame". This was not ideal, because
* stop sending controls sending by the peer, and is not directly
* related to sending by the local host.
* 
* Instead, we consider treating the stop sending frame as a
* miscellaneous frame, queued upon the decision to sent the
* frame, and forwarded at the first occasion.
*/

int picoquic_stop_sending(picoquic_cnx_t* cnx,
    uint64_t stream_id, uint64_t local_stream_error)
{
    int ret = 0;
    picoquic_stream_head_t* stream = NULL;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    stream = picoquic_find_stream(cnx, stream_id);

    if (stream == NULL) {
        ret = PICOQUIC_ERROR_INVALID_STREAM_ID;
    }
    else {
        stream->app_stream_ctx = NULL;

        if (stream->reset_received) {
            ret = PICOQUIC_ERROR_STREAM_ALREADY_CLOSED;
        }
        else if (!stream->stop_sending_requested) {
            uint8_t buffer[128];
            uint8_t* bytes;
            int more_data = 0;
            int is_pure_ack = 0;

            stream->local_stop_error = local_stream_error;
            stream->stop_sending_requested = 1;
            if ((bytes = picoquic_format_stop_sending_frame(stream, buffer,
                buffer + sizeof(buffer), &more_data, &is_pure_ack)) == NULL) {
                ret = PICOQUIC_ERROR_UNEXPECTED_ERROR;
            }
            else {
                ret = picoquic_queue_misc_frame(cnx, buffer, bytes - buffer, is_pure_ack, picoquic_packet_context_application);
            }
        }
    }

    picoquic_reinsert_by_wake_time(cnx->quic, cnx, picoquic_get_quic_time(cnx->quic));

    return ret;
}

int picoquic_discard_stream(picoquic_cnx_t* cnx, uint64_t stream_id, uint16_t local_stream_error)
{
    int ret = 0;
    picoquic_stream_head_t* stream = NULL;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    stream = picoquic_find_stream(cnx, stream_id);

    if (stream == NULL) {
        ret = PICOQUIC_ERROR_INVALID_STREAM_ID;
    }
    else {
        if (IS_BIDIR_STREAM_ID(stream_id) || !IS_CLIENT_STREAM_ID(stream_id)) {
            ret = picoquic_stop_sending(cnx, stream_id, local_stream_error);
            if (ret == PICOQUIC_ERROR_STREAM_ALREADY_CLOSED) {
                ret = 0;
            }
        }
        if (ret == 0 &&
            (IS_BIDIR_STREAM_ID(stream_id) || IS_CLIENT_STREAM_ID(stream_id))) {
            ret = picoquic_reset_stream(cnx, stream_id, local_stream_error);
            if (ret == PICOQUIC_ERROR_STREAM_ALREADY_CLOSED) {
                ret = 0;
            }
        }
        stream->app_stream_ctx = NULL;
        stream->is_discarded = 1;
    }

    return ret;
}


/* Management of streams */

picoquic_stream_head_t* picoquic_stream_from_node(picosplay_node_t* node)
{
#ifdef TOO_CAUTIOUS
    return(picoquic_stream_head_t*)((node == NULL) ? NULL : picoquic_stream_node_value(node));
#else
    return (picoquic_stream_head_t*)node;
#endif
}

picoquic_stream_head_t* picoquic_first_stream(picoquic_cnx_t* cnx)
{
#ifdef TOO_CAUTIOUS
    return picoquic_stream_from_node(picosplay_first(&cnx->stream_tree));
#else
    return (picoquic_stream_head_t*)picosplay_first(&cnx->stream_tree);
#endif
}

picoquic_stream_head_t* picoquic_last_stream(picoquic_cnx_t* cnx)
{
#ifdef TOO_CAUTIOUS
    return picoquic_stream_from_node(picosplay_last(&cnx->stream_tree));
#else
    return (picoquic_stream_head_t*)picosplay_last(&cnx->stream_tree);
#endif
}

int picoquic_compare_stream_priority(picoquic_stream_head_t* stream, picoquic_stream_head_t* other) {
    int ret = 1;
    if (stream->stream_priority < other->stream_priority) {
        ret = -1;
    }
    else if (stream->stream_priority == other->stream_priority) {
        if ((stream->stream_priority & 1) == 0 &&
            stream->last_time_data_sent != other->last_time_data_sent) {
            if (stream->last_time_data_sent < other->last_time_data_sent) {
                ret = -1;
            }
            else {
                ret = 1;
            }
        }
        else if (stream->stream_id < other->stream_id) {
            ret = -1;
        }
        else if (stream->stream_id == other->stream_id) {
            ret = 0;
        }
    }
    return ret;
}

/* This code assumes that the stream is not currently present in the output stream.
 */
void picoquic_insert_output_stream(picoquic_cnx_t* cnx, picoquic_stream_head_t* stream)
{
    if (stream->is_output_stream == 0)
    {
        /* Do not insert if the stream cannot be written to */
        if (IS_CLIENT_STREAM_ID(stream->stream_id) == cnx->client_mode) {
            uint64_t remote_limit = (IS_BIDIR_STREAM_ID(stream->stream_id)) ?
                cnx->max_streams_bidir_remote : cnx->max_streams_unidir_remote;
            if (STREAM_RANK_FROM_ID(stream->stream_id) > remote_limit) {
                /* The application marked this stream active (or queued data on it),
                 * but the peer has not yet granted enough stream credit: the stream
                 * ID is beyond the current MAX_STREAMS(_UNI) limit. The stream will
                 * stay out of the send schedule -- and prepare_to_send will not be
                 * called for it -- until a STREAMS_BLOCKED frame prompts the peer to
                 * raise the limit. Log this explicitly, since otherwise the only way
                 * to notice is to cross-reference the stream ID against the
                 * MAX_STREAMS history in a packet trace. */
                picoquic_log_app_message(cnx,
                    "Stream %" PRIu64 " not scheduled: exceeds remote %s stream limit %" PRIu64,
                    stream->stream_id,
                    (IS_BIDIR_STREAM_ID(stream->stream_id)) ? "bidir" : "unidir",
                    remote_limit);
                return;
            }
        }

        /* Do not insert if the stream does not have data */
        if (!picoquic_find_ready_stream_has_data(cnx, stream)) {
            return;
        }

        if (cnx->output_streams.last_output_stream == NULL) {
            /* insert first stream */
            cnx->output_streams.last_output_stream = stream;
            cnx->output_streams.first_output_stream = stream;
        }
        else if (picoquic_compare_stream_priority(stream, cnx->output_streams.last_output_stream) >= 0) {
            /* insert after last stream. Common case for most applications. */
            stream->previous_output_stream = cnx->output_streams.last_output_stream;
            cnx->output_streams.last_output_stream->next_output_stream = stream;
            cnx->output_streams.last_output_stream = stream;
        }
        else {
            picoquic_stream_head_t* current = cnx->output_streams.first_output_stream;

            while (current != NULL) {
                int cmp = picoquic_compare_stream_priority(stream, current);

                if (cmp < 0) {
                    /* insert before the current stream, then break */
                    stream->previous_output_stream = current->previous_output_stream;
                    if (stream->previous_output_stream == NULL) {
                        cnx->output_streams.first_output_stream = stream;
                    }
                    else {
                        stream->previous_output_stream->next_output_stream = stream;
                    }
                    current->previous_output_stream = stream;
                    stream->next_output_stream = current;
                    break;
                }
                else if (cmp == 0) {
                    /* Stream is already there. This is unexpected */
                    break;
                }
                else {
                    current = current->next_output_stream;
                }
            }
            if (current == NULL) {
                /* insert after last stream */
                stream->previous_output_stream = cnx->output_streams.last_output_stream;
                cnx->output_streams.last_output_stream->next_output_stream = stream;
                cnx->output_streams.last_output_stream = stream;
            }
        }

        stream->is_output_stream = 1;
    }
}

void picoquic_remove_output_stream(picoquic_cnx_t* cnx, picoquic_stream_head_t* stream)
{
    if (stream->is_output_stream) {
        stream->is_output_stream = 0;

        if (stream->previous_output_stream == NULL) {
            cnx->output_streams.first_output_stream = stream->next_output_stream;
        }
        else {
            stream->previous_output_stream->next_output_stream = stream->next_output_stream;
        }

        if (stream->next_output_stream == NULL) {
            cnx->output_streams.last_output_stream = stream->previous_output_stream;
        }
        else {
            stream->next_output_stream->previous_output_stream = stream->previous_output_stream;
        }
        stream->previous_output_stream = NULL;
        stream->next_output_stream = NULL;
    }
}

/* Reorder streams by priorities and rank.
 * A stream is deemed out of order if:
 * - the previous stream in the list has a higher priority, or
 * - the new stream has a lower priority.
 */
void picoquic_reorder_output_stream(picoquic_cnx_t* cnx, picoquic_stream_head_t* stream)
{
    if (stream->is_output_stream) {
        if ((stream->previous_output_stream != NULL &&
            picoquic_compare_stream_priority(stream, stream->previous_output_stream) < 0) ||
            (stream->next_output_stream != NULL &&
                picoquic_compare_stream_priority(stream, stream->next_output_stream) > 0)) {
            picoquic_remove_output_stream(cnx, stream);
            stream->is_output_stream = 0;
            picoquic_insert_output_stream(cnx, stream);
        }
    }
}

picoquic_stream_head_t* picoquic_next_stream(picoquic_stream_head_t* stream)
{
    return (picoquic_stream_head_t*)picosplay_next((picosplay_node_t*)stream);
}

picoquic_stream_head_t* picoquic_find_stream(picoquic_cnx_t* cnx, uint64_t stream_id)
{
    picoquic_stream_head_t target;
    target.stream_id = stream_id;

    return (picoquic_stream_head_t*)picosplay_find(&cnx->stream_tree, (void*)&target);
}

int picoquic_find_ready_stream_has_data(picoquic_cnx_t* cnx, picoquic_stream_head_t* stream)
{
    int has_data = 0;

    if (stream->reset_sent) {
        /* No data will be sent after a reset */
        has_data = 0;
    }
    else if (stream->is_active ||
        (stream->send_queue != NULL && stream->send_queue->length > stream->send_queue->offset) ||
        (stream->fin_requested && !stream->fin_sent)) {
        if (stream->sent_offset >= stream->maxdata_remote) {
            cnx->stream_blocked = 1;
            has_data = 0;
        }
        else {
            has_data = 1;

            /* Check that this stream is actually available for sending data */
            /* TODO: it should be possible to remove this test in the future, if we can
            * guarantee that streams can only be added to the output list when they
            * are ready to send something. But this not true in the current build,
            * and would require some debugging.
            */
            if (stream->sent_offset == 0) {
                if (IS_CLIENT_STREAM_ID(stream->stream_id) == cnx->client_mode) {
                    uint64_t remote_limit = (IS_BIDIR_STREAM_ID(stream->stream_id)) ?
                        cnx->max_streams_bidir_remote : cnx->max_streams_unidir_remote;
                    if (STREAM_RANK_FROM_ID(stream->stream_id) > remote_limit) {
                        /* This is the path actually taken when an application calls
                         * picoquic_mark_active_stream() on a stream ID beyond the
                         * peer's currently granted MAX_STREAMS(_UNI) limit: the
                         * stream is active, but the peer has not yet granted enough
                         * stream credit. prepare_to_send will not be called for it
                         * until a STREAMS_BLOCKED frame prompts the peer to raise
                         * the limit. Log this explicitly, since otherwise the only
                         * way to notice is to cross-reference the stream ID against
                         * the MAX_STREAMS history in a packet trace. */
                        picoquic_log_app_message(cnx,
                            "Stream %" PRIu64 " not scheduled: exceeds remote %s stream limit %" PRIu64,
                            stream->stream_id,
                            (IS_BIDIR_STREAM_ID(stream->stream_id)) ? "bidir" : "unidir",
                            remote_limit);
                        has_data = 0;
                    }
                }
            }
        }
    }
    else {
        has_data = 0;
    }
    return has_data;
}

void picoquic_update_output_stream(picoquic_cnx_t* cnx, picoquic_stream_head_t* stream)
{
    if (picoquic_find_ready_stream_has_data(cnx, stream)) {
        if (!stream->is_output_stream) {
            picoquic_insert_output_stream(cnx, stream);
        }
    }
    else {
        if (stream->is_output_stream) {
            picoquic_remove_output_stream(cnx, stream);
        }
    }
}

void picoquic_add_output_streams(picoquic_cnx_t* cnx, uint64_t old_limit, uint64_t new_limit, unsigned int is_bidir)
{
    uint64_t old_rank = old_limit;
    uint64_t first_new_id = STREAM_ID_FROM_RANK(old_rank + 1ull, cnx->client_mode, !is_bidir);
    picoquic_stream_head_t* stream = picoquic_find_stream(cnx, first_new_id);

    while (stream) {
        uint64_t new_rank = STREAM_RANK_FROM_ID(stream->stream_id);
        if (new_rank > old_limit) {
            if (new_rank > new_limit) {
                break;
            }
            /* The is_bidir argument says whether the increase in max_streams applies to
            * unidir or bidir stream. If it does not apply to the current stream, do nothing. */
            if (IS_LOCAL_STREAM_ID(stream->stream_id, cnx->client_mode) && IS_BIDIR_STREAM_ID(stream->stream_id) == is_bidir) {
                if (stream->reset_requested && !stream->reset_sent) {
                    if (picoquic_queue_reset_stream_frame(cnx, stream) != 0) {
                        (void)picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_INTERNAL_ERROR, 0);
                        break;
                    }
                }
                else {
                    picoquic_insert_output_stream(cnx, stream);
                }
            }
        }
        stream = picoquic_next_stream(stream);
    }
}

picoquic_stream_head_t* picoquic_create_stream(picoquic_cnx_t* cnx, uint64_t stream_id)
{
    picoquic_stream_head_t* stream = (picoquic_stream_head_t*)malloc(sizeof(picoquic_stream_head_t));
    if (stream != NULL) {
        memset(stream, 0, sizeof(picoquic_stream_head_t));
        picoquic_sack_list_init(&stream->sack_list, picoquic_sack_list_stream_bytes);
    }

    if (stream != NULL) {
        int is_output_stream = 0;
        stream->stream_id = stream_id;

        if (IS_LOCAL_STREAM_ID(stream_id, cnx->client_mode)) {
            if (IS_BIDIR_STREAM_ID(stream_id)) {
                stream->maxdata_local = cnx->local_parameters.initial_max_stream_data_bidi_local;
                stream->maxdata_remote = cnx->remote_parameters.initial_max_stream_data_bidi_remote;
                is_output_stream = (STREAM_RANK_FROM_ID(stream->stream_id) <= cnx->max_streams_bidir_remote);

            }
            else {
                stream->maxdata_local = 0;
                stream->maxdata_remote = cnx->remote_parameters.initial_max_stream_data_uni;
                is_output_stream = (STREAM_RANK_FROM_ID(stream->stream_id) <= cnx->max_streams_unidir_remote);
            }
        }
        else {
            if (IS_BIDIR_STREAM_ID(stream_id)) {
                stream->maxdata_local = cnx->local_parameters.initial_max_stream_data_bidi_remote;
                stream->maxdata_remote = cnx->remote_parameters.initial_max_stream_data_bidi_local;
                is_output_stream = 1;
            }
            else {
                stream->maxdata_local = cnx->local_parameters.initial_max_stream_data_uni;
                stream->maxdata_remote = 0;
                is_output_stream = 0;
            }
        }

        if (stream_id == cnx->high_priority_stream_id) {
            stream->stream_priority = 0;
        }
        else {
            stream->stream_priority = cnx->quic->default_stream_priority;
        }

        picosplay_init_tree(&stream->stream_data_tree, picoquic_stream_data_node_compare, picoquic_stream_data_node_create, picoquic_stream_data_node_delete, picoquic_stream_data_node_value);

        picosplay_insert(&cnx->stream_tree, stream);
        if (is_output_stream) {
            picoquic_insert_output_stream(cnx, stream);
        }
        else {
            picoquic_remove_output_stream(cnx, stream);
            picoquic_delete_stream_if_closed(cnx, stream);
        }

        if (stream_id >= cnx->next_stream_id[STREAM_TYPE_FROM_ID(stream_id)]) {
            cnx->next_stream_id[STREAM_TYPE_FROM_ID(stream_id)] = NEXT_STREAM_ID_FOR_TYPE(stream_id);
        }
    }

    return stream;
}

void picoquic_delete_stream(picoquic_cnx_t* cnx, picoquic_stream_head_t* stream)
{
    picosplay_delete(&cnx->stream_tree, stream);
}

#ifdef PICOQUIC_WITH_DIRECT_RECEIVE
int picoquic_mark_direct_receive_stream(picoquic_cnx_t* cnx, uint64_t stream_id, picoquic_stream_direct_receive_fn direct_receive_fn, void* direct_receive_ctx)
{
    int ret = 0;
    picoquic_stream_head_t* stream;
    picoquic_stream_data_node_t* data;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    if ((stream = picoquic_find_stream(cnx, stream_id)) == NULL) {
        ret = PICOQUIC_ERROR_INVALID_STREAM_ID;
    }
    else if (!IS_BIDIR_STREAM_ID(stream_id) && IS_LOCAL_STREAM_ID(stream_id, cnx->client_mode)) {
        ret = PICOQUIC_ERROR_INVALID_STREAM_ID;
    }
    else if (direct_receive_fn == NULL) {
        /* This is illegal! */
        ret = PICOQUIC_ERROR_NO_CALLBACK_PROVIDED;
    }
    else {
        stream->direct_receive_fn = direct_receive_fn;
        stream->direct_receive_ctx = direct_receive_ctx;
        /* If there is pending data, pass it. */
        while ((data = stream->first_stream_data) != NULL) {
            size_t length = data->length;
            uint64_t offset = data->offset;

            if (offset < stream->consumed_offset) {
                if (offset + length < stream->consumed_offset) {
                    length = 0;
                }
                else {
                    size_t delta_offset = (size_t)(stream->consumed_offset - offset);
                    length -= delta_offset;
                    offset += delta_offset;
                }
            }

            if (length > 0) {
                ret = direct_receive_fn(cnx, stream_id, 0, data->bytes, offset, length, direct_receive_ctx);
            }

            if (ret == 0) {
                /* Account only the queued bytes actually passed to the application. */
                cnx->data_received += length;
                picoquic_remove_stream_data_node(cnx, stream, data);
            }
            else {
                break;
            }
        }

        /* If there is a fin offset, pass it. */
        if (ret == 0 && stream->fin_received && !stream->fin_signalled) {
            uint8_t fin_bytes[8];
            ret = direct_receive_fn(cnx, stream_id, 1, fin_bytes, stream->fin_offset, 0, direct_receive_ctx);
        }
    }

    return ret;
}
#endif

picoquic_stream_head_t* picoquic_find_ready_stream_path(picoquic_cnx_t* cnx, picoquic_path_t* path_x, int is_coalesced)
{
    picoquic_stream_head_t* first_stream = cnx->output_streams.first_output_stream;
    picoquic_stream_head_t* stream = first_stream;
    picoquic_stream_head_t* found_stream = NULL;

    /* Look for a ready stream */
    if (cnx->maxdata_remote <= cnx->data_sent) {
        /* No stream can be used if the flow control is blocking sending */
        cnx->flow_blocked = 1;
    }
    else {
        while (stream != NULL) {
            int has_data = 0;
            picoquic_stream_head_t* next_stream = stream->next_output_stream;

            if (next_stream != NULL && is_coalesced && next_stream->is_not_coalesced) {
                stream = next_stream->next_output_stream;
                continue;
            }

            has_data = picoquic_find_ready_stream_has_data(cnx, stream);

            /* implement affinity scheduling. TODO: get this out of the search loop. */
            if (has_data && path_x != NULL) {
                if (stream->affinity_path != path_x && stream->affinity_path != NULL) {
                    /* Only consider the streams that meet path affinity requirements */
                    has_data = 0;
                }
                else if (path_x->path_is_backup && stream->affinity_path != path_x) {
                    /* A backup path is only usable here because some stream or datagrams have
                     * been explicitly pinned to it (see picoquic_sort_available_paths /
                     * picoquic_verify_path_available). Do not let unpinned streams
                     * piggyback on that packet just because there happens to be room --
                     * the whole point of "backup" is that ordinary traffic stays off it. */
                    has_data = 0;
                }
            }

            if (has_data) {
                /* Since the output streams are sorted by priority[/last_time_sent]/stream_id,
                 * we can safely return the first stream that has data, without looking having
                 * to visit all streams at that priority level. */
                found_stream = stream;
                break;
            }
            else if (((stream->fin_requested && stream->fin_sent) ||
                (stream->reset_requested && stream->reset_sent && picoquic_reliable_prefix_is_acked(stream)))
                && (!stream->stop_sending_requested || stream->stop_sending_sent)) {
                /* TODO: this should be done per event, not in the loop */
                /* If stream is exhausted, remove from output list */
                picoquic_remove_output_stream(cnx, stream);

                picoquic_delete_stream_if_closed(cnx, stream);
            }
            else {
                /* TODO: the blocked issue should be moved outside of the loop. */
                if (stream->is_active ||
                    (stream->send_queue != NULL && stream->send_queue->length > stream->send_queue->offset)) {
                    if (stream->sent_offset >= stream->maxdata_remote) {
                        cnx->stream_blocked = 1;
                    }
                }
            }
            stream = next_stream;
        }
    }
    return found_stream;
}

picoquic_stream_head_t* picoquic_find_ready_stream(picoquic_cnx_t* cnx)
{
    return picoquic_find_ready_stream_path(cnx, NULL, 0);
}

void picoquic_reorder_output_stream_after_send(picoquic_cnx_t* cnx, picoquic_stream_head_t* stream, uint64_t old_time_sent)
{
    /* Remove from output queue if not active any more. */
    if (!picoquic_find_ready_stream_has_data(cnx, stream)) {
        picoquic_remove_output_stream(cnx, stream);
    }
    else if ((stream->stream_priority & 1) == 0 && stream->last_time_data_sent != old_time_sent) {
        /* Find the next position. */
        picoquic_stream_head_t* new_previous = stream->previous_output_stream;
        picoquic_stream_head_t* next = stream->next_output_stream;

        while (next != NULL && picoquic_compare_stream_priority(stream, next) > 0) {
            new_previous = next;
            next = next->next_output_stream;
        }
        /* Reinsert after "previous", but only if it has changed */
        if (new_previous != stream->previous_output_stream) {
            /* Remove from current position */
            if (stream->previous_output_stream == NULL) {
                cnx->output_streams.first_output_stream = stream->next_output_stream;
            }
            else {
                stream->previous_output_stream->next_output_stream = stream->next_output_stream;
            }
            if (stream->next_output_stream == NULL) {
                cnx->output_streams.last_output_stream = stream->previous_output_stream;
            }
            else {
                stream->next_output_stream->previous_output_stream = stream->previous_output_stream;
            }
            /* Insert after new previous, which by construction cannot be null */
            if (new_previous->next_output_stream == NULL) {
                stream->next_output_stream = NULL;
                cnx->output_streams.last_output_stream = stream;
            }
            else {
                stream->next_output_stream = new_previous->next_output_stream;
                new_previous->next_output_stream->previous_output_stream = stream;
            }
            new_previous->next_output_stream = stream;
            stream->previous_output_stream = new_previous;
        }
    }
}

/*
* Format all available stream frames that fit in the packet,
* given an initially selected stream. We will fill the packet with the
* data on that stream, and if coalescing control permits data from
* other streams.
*/

uint8_t* picoquic_format_ready_stream_frames(picoquic_cnx_t* cnx, picoquic_path_t* path_x,
    picoquic_stream_head_t* stream, uint8_t* bytes_next, uint8_t* bytes_max,int* more_data,
    int* is_pure_ack, int* stream_tried_and_failed, int* ret)
{
    uint8_t* bytes_previous = bytes_next;
    uint8_t current_priority = stream->stream_priority;
    int more_stream_data = 0;

    while (*ret == 0 && stream != NULL && stream->stream_priority <= current_priority && bytes_next < bytes_max) {
        int is_still_active = 0;
        int is_closed = 0;
        int is_not_coalesced = stream->is_not_coalesced;
        uint64_t old_time_sent = stream->last_time_data_sent;

        bytes_next = picoquic_format_stream_frame(cnx, stream, bytes_next, bytes_max, &more_stream_data, is_pure_ack, &is_still_active,
            &is_closed, ret);
        /* Reorder output list if stream was updated. */
        if (*ret == 0 && !is_closed) {
            picoquic_reorder_output_stream_after_send(cnx, stream, old_time_sent);
        }

        /* TODO: if stream is marked "no_coal", do not add anything */
        if (*ret == 0 && !is_not_coalesced && cnx->maxdata_remote > cnx->data_sent) {
            /* TODO: we have a pointer to current "stream" path. We should not need to
             * do the entire search once more, if the list was properly sorted. */
            stream = picoquic_find_ready_stream_path(cnx,
                (cnx->is_multipath_enabled) ? path_x : NULL, 1);
            if (stream != NULL && bytes_next + 17 >= bytes_max) {
                more_stream_data = 1;
                break;
            }
        }
        else {
            break;
        }
    }
    *stream_tried_and_failed = (!more_stream_data && bytes_next == bytes_previous);

    if (!more_stream_data && current_priority != UINT8_MAX) {
        /* TODO: remove this call to find_ready_stream_path, and compute the 
         * "more data" bit directly during the send loop.
         */
        more_stream_data |= (picoquic_find_ready_stream_path(cnx, NULL, 0) != NULL);
    }

    *more_data |= more_stream_data;

    return bytes_next;
}

/* Format all available stream frames that fit in the packet.
 * Update more_data if more stream data is available
 * Update is_pure_ack if formated frames require ack
 * Set stream_tried_and_failed if there was nothing to send, indicating the app limited condition.
 */
uint8_t* picoquic_format_available_stream_frames(picoquic_cnx_t * cnx, picoquic_path_t * path_x, uint8_t * bytes_next, uint8_t * bytes_max,
    uint64_t current_priority, int* more_data,
    int* is_pure_ack, int* stream_tried_and_failed, int* ret)
{
    uint8_t* bytes_previous = bytes_next;
    picoquic_stream_head_t* stream = picoquic_find_ready_stream_path(cnx,
        (cnx->is_multipath_enabled) ? path_x : NULL, 0);
    int more_stream_data = 0;

    while (*ret == 0 && stream != NULL && stream->stream_priority <= current_priority && bytes_next < bytes_max) {
        int is_still_active = 0;
        int is_closed = 0;
        bytes_next = picoquic_format_stream_frame(cnx, stream, bytes_next, bytes_max, &more_stream_data,
            is_pure_ack, &is_still_active, &is_closed, ret);

        /* TODO: if stream is marked "no_coal", do not add anything */
        if (*ret == 0 && !stream->is_not_coalesced) {
            stream = picoquic_find_ready_stream_path(cnx,
                (cnx->is_multipath_enabled) ? path_x : NULL, 1);
            if (stream != NULL && bytes_next + 17 >= bytes_max) {
                more_stream_data = 1;
                break;
            }
        }
        else {
            break;
        }
    }

    *stream_tried_and_failed = (!more_stream_data && bytes_next == bytes_previous);

    if (!more_stream_data && current_priority != UINT64_MAX) {
        more_stream_data |= (picoquic_find_ready_stream_path(cnx, NULL, 0) != NULL);
    }

    *more_data |= more_stream_data;

    return bytes_next;
}

/* Datagrams that are not for a specific path can be sent on any path, except a backup path if there are other paths. */
static int picoquic_is_any_path_datagram_allowed(picoquic_cnx_t* cnx, picoquic_path_t* path_x)
{
    return !(cnx->is_multipath_enabled && cnx->nb_paths > 1 && path_x->path_is_backup);
}

/* sending of datagrams */
static uint8_t* picoquic_prepare_datagram_ready(picoquic_cnx_t* cnx, picoquic_path_t* path_x, uint8_t* bytes_next, uint8_t* bytes_max,
    int is_first_in_packet, int* more_data, int* is_pure_ack, int* datagram_tried_and_failed, int* datagram_sent, int* ret)
{
    uint8_t* bytes0 = bytes_next;
    int is_any_path_allowed = picoquic_is_any_path_datagram_allowed(cnx, path_x);

    if (cnx->first_datagram != NULL && is_any_path_allowed) {
        bytes_next = picoquic_format_first_datagram_frame(cnx, bytes_next, bytes_max, is_first_in_packet, more_data, is_pure_ack);
        *more_data |= (cnx->first_datagram != NULL);
    }
    else {
        while ((cnx->is_datagram_ready && is_any_path_allowed) || path_x->is_datagram_ready) {
            uint8_t* dg_start = bytes_next;
            bytes_next = picoquic_format_ready_datagram_frame(cnx, path_x, bytes_next, bytes_max,
                more_data, is_pure_ack, ret);
            if (bytes_next == NULL || bytes_next == dg_start) {
                break;
            }
        }
    }
    *datagram_tried_and_failed = (bytes_next == bytes0);
    *datagram_sent = !*datagram_tried_and_failed;

    return bytes_next;
}


/*
* Sending Datagrams and Stream Packets per priority.
*
* The API allows setting a priority for a stream or for the datagrams.
* We need to schedule frames according to these priorities. For "new"
* stream data, this is managed by the stream selection algorithm which
* selects the highest priority stream available, while also managing
* whether that priority level implement a FIFO or round robin logic.
* Retransmitting packets are scheduled according to the priority of
* the stream to which they belong.
*
* The API manages several flags.
*
* The "no_data_to_send" is set when there
* was nothing to send. It is used to decide it is OK to send
* redundancies, e.g., repeats of old packets.
*
* The "more data" flag is set when there is more data queued than
* could be sent. It should be set if either of these conditions
* is true:
*
* - There are still datagrams waiting to be sent
* - The repeat packet queue is not empty
* - There is still data waiting to be sent
*
* The "datagram_conflicts_count" counts how many times sending data
* is skipped because datagrams were sent instead. It is reset to
* zero each time the application sends data.
*
* There is some complexity in managing these flags, because we
* are going to loop through several priorities. For example, if
* a datagram is sent with P1 and a P1 data stream cannot be sent,
* this is a conflict. But if a datagram is sent with P1 and a P2
* data stream cannot be sent, this is not a conflict. The rule is,
* detect a conflict only in the first round. "No data to send" means
* no data at any priority. That too can be assessed at the first
* round.
*
* Yet another level of complexity comes for the possibility for
* the application to renege on a sending promise -- for example,
* set the datagram ready flag, but then do not actually send data,
* maybe because the buffer is too small.
*/

uint8_t* picoquic_prepare_stream_and_datagrams(picoquic_cnx_t* cnx, picoquic_path_t* path_x, uint8_t* bytes_next, uint8_t* bytes_max,
    int is_first_in_packet, uint64_t max_priority_allowed,
    int* more_data, int* is_pure_ack, int* no_data_to_send, int* ret)
{
    int datagram_sent = 0;
    int datagram_tried_and_failed = 0;
    int stream_tried_and_failed = 0;
    int more_data_this_round = 0;
    int is_first_round = 1;
    uint8_t* bytes_start = bytes_next;

    while (bytes_next + 8 < bytes_max && *ret == 0) {
        /* Find the highest priority level for which there is something to send, then
        * format the frames to send at that level. Repeat in a loop until the
        * packet is full or there is nothing more to send. */
        uint64_t datagram_present = path_x->is_datagram_ready ||
            ((cnx->first_datagram != NULL || cnx->is_datagram_ready) && picoquic_is_any_path_datagram_allowed(cnx, path_x));
        picoquic_stream_head_t* first_stream = picoquic_find_ready_stream_path(cnx,
            (cnx->is_multipath_enabled) ? path_x : NULL, 0);
        picoquic_packet_t* first_repeat = picoquic_first_data_repeat_packet(cnx, path_x);
        uint64_t current_priority = UINT64_MAX;
        uint64_t stream_priority = UINT64_MAX;
        int something_sent = 0;
        int conflict_found = 0;
        int retransmit_try_again = 0;

        more_data_this_round = 0;

        int datagram_first = (cnx->datagram_conflicts_max >= cnx->datagram_conflicts_count);
        if (datagram_present) {
            current_priority = cnx->datagram_priority;
        }
        if (first_stream != NULL) {
            stream_priority = first_stream->stream_priority;
        }
        if (first_repeat != NULL && first_repeat->data_repeat_priority < stream_priority) {
            stream_priority = first_repeat->data_repeat_priority;
        }
        if (stream_priority < current_priority) {
            current_priority = stream_priority;
        }

        if (current_priority == UINT64_MAX || current_priority >= max_priority_allowed) {
            /* Nothing to send! */
            if (is_first_round) {
                *no_data_to_send = 1;
            }
            break;
        }

        if (datagram_present &&
            cnx->datagram_priority == current_priority &&
            (cnx->datagram_priority < stream_priority || datagram_first)) {
            bytes_next = picoquic_prepare_datagram_ready(cnx, path_x, bytes_next, bytes_max,
                is_first_in_packet && bytes_next == bytes_start,
                &more_data_this_round, is_pure_ack, &datagram_tried_and_failed, &datagram_sent, ret);
            something_sent = datagram_sent;
        }

        if (first_repeat != NULL && first_repeat->data_repeat_priority == current_priority) {
            uint8_t* bytes_first = bytes_next;
            if (bytes_next + 8 < bytes_max) {
                bytes_next = picoquic_copy_stream_frames_for_retransmit(cnx, path_x, bytes_next, bytes_max,
                    current_priority, &more_data_this_round, is_pure_ack, &retransmit_try_again);
                if (bytes_next > bytes_first) {
                    cnx->datagram_conflicts_count = 0;
                    something_sent = 1;
                }
            }
            else {
                more_data_this_round |= 1;
                conflict_found = 1;
            }
        }

        if (first_stream != NULL && first_stream->stream_priority == current_priority &&
            (!first_stream->is_not_coalesced || !something_sent)) {
            /* Encode the stream frame, or frames */
            uint8_t* bytes_first = bytes_next;
            if (bytes_next + 8 < bytes_max) {
                int is_still_active = 0;
                bytes_next = picoquic_format_ready_stream_frames(cnx, path_x, first_stream, bytes_next, bytes_max,
                    &more_data_this_round, is_pure_ack, &is_still_active, ret);
                if (bytes_next > bytes_first) {
                    cnx->datagram_conflicts_count = 0;
                    something_sent = 1;
                    /* TODO: If we encoded data for the first_stream, we need to update the order of that stream in the
                     * list of output streams.
                     */
                }
            }
            else {
                /* The buffer is too short. This is a more data condition. */
                more_data_this_round |= 1;
                conflict_found = 1;
            }
        }

        if (datagram_sent && conflict_found) {
            cnx->datagram_conflicts_count += 1;
        }

        if (datagram_present &&
            cnx->datagram_priority == current_priority &&
            cnx->datagram_priority <= stream_priority &&
            !datagram_first) {
            bytes_next = picoquic_prepare_datagram_ready(cnx, path_x, bytes_next, bytes_max,
                is_first_in_packet && bytes_next == bytes_start,
                more_data, is_pure_ack, &datagram_tried_and_failed, &datagram_sent, ret);
            something_sent = datagram_sent;
        }

        if (is_first_round) {
            *no_data_to_send = ((first_stream == NULL && first_repeat == NULL) || stream_tried_and_failed) &&
                (!datagram_present || datagram_tried_and_failed);
        }
        /* A round that only removed data no longer needed does not count as the first round. */
        is_first_round &= !something_sent;
        if (!something_sent && !retransmit_try_again) {
            /* The application was polled but had nothing to send. Call again, less urgent data may be waiting. */
            more_data_this_round = 1;
            break;
        }
    }
    *more_data |= more_data_this_round;

    return bytes_next;
}
