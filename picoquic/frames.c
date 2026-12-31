
#include "picoquic.h"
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

/* Decoding of the various frames, and application to context */
#include <stdlib.h>
#include <string.h>
#include "picoquic_internal.h"
#include "tls_api.h"

static const size_t challenge_length = 8;

picoquic_stream_head_t* picoquic_create_missing_streams(picoquic_cnx_t* cnx, uint64_t stream_id, int is_remote)
{
    /* Verify the stream ID control conditions */
    picoquic_stream_head_t* stream = NULL;
    unsigned int expect_client_stream = cnx->client_mode ^ is_remote;

    if (is_remote && stream_id < cnx->next_stream_id[STREAM_TYPE_FROM_ID(stream_id)]) {
        return NULL;
    } else if (IS_CLIENT_STREAM_ID(stream_id) != expect_client_stream){
        /* TODO: not an error if lower than next stream, would be just an old stream. */
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_STREAM_LIMIT_ERROR, 0);
    }
    else if (is_remote && STREAM_RANK_FROM_ID(stream_id) > (IS_BIDIR_STREAM_ID(stream_id) ? cnx->max_streams_bidir_local : cnx->max_streams_unidir_local)){
        /* Protocol error, stream ID too high */
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_STREAM_LIMIT_ERROR, 0);
    } 
    else if (stream_id < cnx->next_stream_id[STREAM_TYPE_FROM_ID(stream_id)]) {
        /* Stream already closed locally; do not escalate to transport error here. */
        return NULL;
    } else {
        while (stream_id >= cnx->next_stream_id[STREAM_TYPE_FROM_ID(stream_id)]) {
            stream = picoquic_create_stream(cnx, cnx->next_stream_id[STREAM_TYPE_FROM_ID(stream_id)]);
            if (stream == NULL) {
                picoquic_log_app_message(cnx, "Create stream %" PRIu64 " returns error 0x%x",
                    stream_id, PICOQUIC_TRANSPORT_INTERNAL_ERROR);
                picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_INTERNAL_ERROR, 0);
                break;
            }
            else if (!IS_BIDIR_STREAM_ID(stream_id)) {
                if (!IS_LOCAL_STREAM_ID(stream_id, cnx->client_mode)) {
                    /* Mark the stream as already finished in our direction */
                    stream->fin_requested = 1;
                    stream->fin_sent = 1;
                }
            }
        }
    }

    return stream;
}

int picoquic_is_stream_closed(picoquic_stream_head_t* stream, int client_mode)
{
    int is_closed = 0;

    if (IS_BIDIR_STREAM_ID(stream->stream_id)) {
        is_closed = ((stream->fin_requested && stream->fin_sent) || 
            (stream->reset_requested && stream->reset_sent && picoquic_reliable_prefix_is_acked(stream))) &&
            ((stream->fin_received && stream->fin_signalled) || (stream->reset_received && stream->reset_signalled));
    }
    else if (IS_LOCAL_STREAM_ID(stream->stream_id, client_mode)) {
        /* Unidir from local host*/
        is_closed = ((stream->fin_requested && stream->fin_sent) || 
            (stream->reset_requested && stream->reset_sent && picoquic_reliable_prefix_is_acked(stream)));
    }
    else {
        is_closed = ((stream->fin_received && stream->fin_signalled) || (stream->reset_received && stream->reset_signalled));
    }

    return is_closed;
}

int picoquic_is_stream_acked(picoquic_stream_head_t* stream)
{
    int is_acked = 0;

    if (stream->is_closed) {
        if (stream->reset_sent) {
            is_acked = stream->reset_acked;
        } 
        else {
        /* Check whether the ack was already received, including the FIN bit */
            is_acked = picoquic_check_sack_list(&stream->sack_list, 0, stream->sent_offset);
        }
    }

    return is_acked;
}

int picoquic_delete_stream_if_closed(picoquic_cnx_t* cnx, picoquic_stream_head_t* stream)
{
    int ret = 0;

    if (!stream->is_closed && picoquic_is_stream_closed(stream, cnx->client_mode)) {
        picoquic_update_max_stream_ID_local(cnx, stream);
        stream->is_closed = 1;
        ret = 1;
    }
    
    /* We only delete the stream if there are no pending retransmissions.
    * For bidirectional streams, or for local unidir streams, that means
    * waiting for acknowledgements. For remote unidir streams, we won't have any ack,
    * so we can delete the stream immediately.
    */
    if (stream->is_closed && (
        (!IS_BIDIR_STREAM_ID(stream->stream_id) && !IS_LOCAL_STREAM_ID(stream->stream_id, cnx->client_mode)) ||
        picoquic_is_stream_acked(stream))) {
        /* Notify application that the stream is fully retired and any
         * per-stream app context tied to this stream_id can be freed.
         * Fired only if the app took ownership (non-NULL ctx). Return
         * value ignored: stream is about to be deleted regardless. */
        if (stream->app_stream_ctx != NULL) {
            (void)cnx->callback_fn(cnx, stream->stream_id, NULL, 0,
                picoquic_callback_stream_released,
                cnx->callback_ctx, stream->app_stream_ctx);
        }
        picoquic_delete_stream(cnx, stream);
    }

    return ret;
}

/* if the initial remote has changed, update the existing streams.
 * By definition, this is only needed for streams locally created for 0-RTT traffic.
 */

void picoquic_update_stream_initial_remote(picoquic_cnx_t* cnx)
{
    if (cnx->client_mode) {
        picoquic_stream_head_t* stream = picoquic_first_stream(cnx);

        while (stream) {
            if (IS_CLIENT_STREAM_ID(stream->stream_id)) {
                if (IS_BIDIR_STREAM_ID(stream->stream_id)) {
                    if (stream->maxdata_remote < cnx->remote_parameters.initial_max_stream_data_bidi_remote) {
                        stream->maxdata_remote = cnx->remote_parameters.initial_max_stream_data_bidi_remote;
                    }
                }
                else {
                    if (stream->maxdata_remote < cnx->remote_parameters.initial_max_stream_data_uni) {
                        stream->maxdata_remote = cnx->remote_parameters.initial_max_stream_data_uni;
                    }
                }
                picoquic_update_output_stream(cnx, stream);
            }
            stream = picoquic_next_stream(stream);
        };
    }
}

picoquic_stream_head_t* picoquic_find_or_create_stream(picoquic_cnx_t* cnx, uint64_t stream_id, int is_remote)
{
    picoquic_stream_head_t* stream = picoquic_find_stream(cnx, stream_id);

    if (stream == NULL) {
        stream = picoquic_create_missing_streams(cnx, stream_id, is_remote);
    }

    return stream;
}

/*
 * Check of the number of newly received bytes, or newly committed bytes
 * when a new max offset is learnt for a stream.
 */

int picoquic_flow_control_check_stream_offset(picoquic_cnx_t* cnx, picoquic_stream_head_t* stream,
    uint64_t new_fin_offset)
{
    int ret = 0;

    if (new_fin_offset > stream->maxdata_local) {
        /* protocol violation */
        ret = picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FLOW_CONTROL_ERROR, 0);
    } else if (new_fin_offset > stream->fin_offset) {
        /* Checking the flow control limits. Need to pay attention
        * to possible integer overflow */

        uint64_t new_bytes = new_fin_offset - stream->fin_offset;

        if (new_bytes > cnx->maxdata_local || cnx->maxdata_local - new_bytes < cnx->offset_received) {
            /* protocol violation */
            ret = picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FLOW_CONTROL_ERROR, 0);
        } else {
            cnx->offset_received += new_bytes;
            stream->fin_offset = new_fin_offset;
        }
    }

    return ret;
}

/*
 * RST_STREAM Frame
 *
 * An endpoint may use a RST_STREAM frame (type=0x01) to abruptly terminate a stream.
 */

int picoquic_reliable_prefix_is_acked(picoquic_stream_head_t* stream)
{
    return (stream->reliable_size == 0 || picoquic_check_sack_list(&stream->sack_list, 0, stream->reliable_size - 1) != 0);
}

static const uint8_t* picoquic_skip_reset_stream_frame(const uint8_t* bytes, const uint8_t* bytes_max)
{
    /* Stream ID */
    bytes = picoquic_frames_varint_skip(bytes + 1, bytes_max);
    /* Error code */
    if (bytes != NULL) {
        bytes = picoquic_frames_varint_skip(bytes, bytes_max);
    }
    /* Offset */
    if (bytes != NULL)
    {
        bytes = picoquic_frames_varint_skip(bytes, bytes_max);
    }
    return bytes;
}

void picoquic_enforce_reset_stream_frame(picoquic_stream_head_t* stream)
{
    picoquic_stream_queue_node_t* next = stream->send_queue;

    stream->reset_sent = 1;

    /* Every queued node has offset >= sent_offset >= reliable_size (enforced by picoquic_reset_stream_at), so none of it is reliable. */
    while (next != NULL) {
        picoquic_stream_queue_node_t* not_needed = next;
        next = next->next_stream_data;

        if (not_needed->bytes != NULL) {
            free(not_needed->bytes);
        }
        free(not_needed);
    }
    stream->send_queue = NULL;
}

uint8_t* picoquic_format_reset_stream_frame(picoquic_stream_head_t* stream,
    uint8_t* bytes, uint8_t* bytes_max, int* more_data, int* is_pure_ack)
{
    uint8_t* bytes0 = bytes;

    if ((bytes = picoquic_frames_uint8_encode(bytes, bytes_max, picoquic_frame_type_reset_stream)) != NULL &&
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream->stream_id)) != NULL &&
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream->local_error)) != NULL &&
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream->sent_offset)) != NULL)
    {
        *is_pure_ack = 0;
        picoquic_enforce_reset_stream_frame(stream);
    }
    else {
        *more_data = 1;
        bytes = bytes0;
    }

    return bytes;
}

void picoquic_signal_stream_reset(picoquic_cnx_t* cnx, picoquic_stream_head_t* stream)
{
    picoquic_update_max_stream_ID_local(cnx, stream);

    if (!stream->reset_signalled) {
        /* The bytes not delivered used connection flow control credit: count them as received, up to the final size. */
        if (!stream->fin_signalled && stream->consumed_offset < stream->fin_offset) {
            uint64_t data_received_before = cnx->data_received;
            cnx->data_received += stream->fin_offset - stream->consumed_offset;
            if (cnx->data_received > cnx->offset_received) {
                cnx->data_received = cnx->offset_received;
            }
            /* Reset credit is not consumption: keep it out of the window autotuning */
            cnx->data_reset += cnx->data_received - data_received_before;
        }
        /* Once the FIN was delivered, the stream is in the terminal "Data Read" state (RFC 9000 3.2): do not signal the reset. */
        if (!stream->is_discarded && !stream->fin_signalled) {
            /* Signal the reset to the application. */
            if (cnx->callback_fn(cnx, stream->stream_id, NULL, 0, picoquic_callback_stream_reset,
                cnx->callback_ctx, stream->app_stream_ctx) != 0) {
                picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_INTERNAL_ERROR,
                    picoquic_frame_type_reset_stream);
            }
        }
        stream->reset_signalled = 1;
    }
}

const uint8_t * picoquic_apply_reset_stream_frame(picoquic_cnx_t* cnx, const uint8_t* bytes,
    uint64_t error_code_64, uint64_t stream_id, uint64_t final_offset, uint64_t reliable_size)
{
    picoquic_stream_head_t* stream;
    
    if (!IS_BIDIR_STREAM_ID(stream_id) && IS_LOCAL_STREAM_ID(stream_id, cnx->client_mode)) {
        /* the peer cannot send data, and thus cannot reset the stream */
        bytes = NULL;
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_STREAM_STATE_ERROR,
            picoquic_frame_type_reset_stream);
    }
    else if ((stream = picoquic_find_or_create_stream(cnx, stream_id, 1)) == NULL) {
        /* Not finding the stream is only an error if the stream
         * was expected to be present, or created on demand. If the
         * stream was already created and then deleted, there is no harm.
         * If the "return NULL" is in a normal scenario, the connection state
         * will remain "ready" or "almost ready"
         */
        if (cnx->cnx_state > picoquic_state_ready) {
            bytes = NULL;  /* error already signaled */
        }
    }
    /* A known final size cannot change, and cannot be below data already received (RFC 9000 4.5). */
    else if ((stream->fin_received || stream->reset_received) ? final_offset != stream->fin_offset : final_offset < stream->fin_offset) {
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FINAL_OFFSET_ERROR,
            picoquic_frame_type_reset_stream);
        bytes = NULL;
    }
    else if (picoquic_flow_control_check_stream_offset(cnx, stream, final_offset) != 0) {
        bytes = NULL;  /* error already signaled */
    }
    else if (!stream->reset_received) {
        stream->reset_received = 1;
        stream->reset_offset = reliable_size;
        stream->remote_error = error_code_64;

        if (stream->consumed_offset >= stream->reset_offset) {
            picoquic_signal_stream_reset(cnx, stream);
            (void)picoquic_delete_stream_if_closed(cnx, stream);
        }
    }
    return bytes;
}

/* Wire format shared by picoquic_decode_reset_stream_frame, picoquic_process_ack_of_reset_stream_frame, and picoquic_check_reset_stream_needs_repeat */
static const uint8_t* picoquic_parse_reset_stream_frame(const uint8_t* bytes, const uint8_t* bytes_max,
    uint64_t* stream_id, uint64_t* error_code_64, uint64_t* final_offset)
{
    if ((bytes = picoquic_frames_varint_decode(bytes + 1, bytes_max, stream_id)) != NULL &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, error_code_64)) != NULL) {
        bytes = picoquic_frames_varint_decode(bytes, bytes_max, final_offset);
    }
    return bytes;
}

const uint8_t* picoquic_decode_reset_stream_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, const uint8_t* bytes_max)
{
    uint64_t stream_id = 0;
    uint64_t error_code_64 = 0;
    uint64_t final_offset = 0;

    if ((bytes = picoquic_parse_reset_stream_frame(bytes, bytes_max, &stream_id, &error_code_64, &final_offset)) == NULL){
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR,
            picoquic_frame_type_reset_stream);
    }
    else {
        bytes = picoquic_apply_reset_stream_frame(cnx, bytes, error_code_64, stream_id, final_offset, 0);
    }

    return bytes;
}

int picoquic_process_ack_of_reset_stream_frame(picoquic_cnx_t * cnx, const uint8_t * bytes, size_t bytes_size, size_t * consumed)
{
    int ret = 0;
    const uint8_t* byte_first = bytes;
    const uint8_t* bytes_max = bytes + bytes_size;
    uint64_t stream_id = 0;
    uint64_t error_code_64 = 0;
    uint64_t final_offset = 0;
    picoquic_stream_head_t* stream;

    bytes = picoquic_parse_reset_stream_frame(bytes, bytes_max, &stream_id, &error_code_64, &final_offset);
    if (bytes == NULL) {
        /* Internal error -- cannot parse the stored packet */
        *consumed = bytes_size;
        ret = -1;
    } else {
        *consumed = bytes - byte_first;
        /* Find the stream, if it exists. If it was already deleted, do nothing. */
        if ((stream = picoquic_find_stream(cnx, stream_id)) != NULL) {
            /* mark reset as acked by peer */
            stream->reset_acked = 1;
            /* Delete stream if closed. */
            (void)picoquic_delete_stream_if_closed(cnx, stream);
        }
    }
    return ret;
}

int picoquic_check_reset_stream_needs_repeat(picoquic_cnx_t* cnx, const uint8_t* bytes, size_t bytes_size, int* no_need_to_repeat)
{
    int ret = 0;
    const uint8_t* bytes_max = bytes + bytes_size;
    uint64_t stream_id = 0;
    uint64_t error_code_64 = 0;
    uint64_t final_offset = 0;
    picoquic_stream_head_t* stream;

    bytes = picoquic_parse_reset_stream_frame(bytes, bytes_max, &stream_id, &error_code_64, &final_offset);
    if (bytes == NULL) {
        /* Internal error -- cannot parse the stored packet */
        ret = -1;
    }
    else if ((stream = picoquic_find_stream(cnx, stream_id)) == NULL ||
        stream->reset_acked) {
        *no_need_to_repeat = 1;
    }
    return ret;
}

/*
 * RESET_STREAM_AT  Frame
 *
 * An endpoint may use a RESET_STREAM_AT frame (type=0x01) 
 * to terminate a stream while still providing reliable delivery up to
 * a specified Reliable Size
 */

static const uint8_t* picoquic_skip_reset_stream_at_frame(const uint8_t* bytes, const uint8_t* bytes_max)
{
    /* 1 byte type + Stream ID */
    bytes = picoquic_frames_varint_skip(bytes + 1, bytes_max);
    /* Error code */
    if (bytes != NULL) {
        bytes = picoquic_frames_varint_skip(bytes, bytes_max);
    }
    /* Offset */
    if (bytes != NULL)
    {
        bytes = picoquic_frames_varint_skip(bytes, bytes_max);
    }
    /* Guaranteed */
    if (bytes != NULL)
    {
        bytes = picoquic_frames_varint_skip(bytes, bytes_max);
    }
    return bytes;
}

/* The format function assumes that is_reset_stream_at_enabled is true and that
* the reliable_size parameter is properly set. Calling it without verifying
* that will likely result in a protocol error.
 */

uint8_t* picoquic_format_reset_stream_at_frame(picoquic_stream_head_t* stream,
    uint8_t* bytes, uint8_t* bytes_max, int* more_data, int* is_pure_ack)
{
    uint8_t* bytes0 = bytes;

    if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, picoquic_frame_type_reset_stream_at)) != NULL &&
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream->stream_id)) != NULL &&
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream->local_error)) != NULL &&
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream->sent_offset)) != NULL &&
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream->reliable_size)) != NULL)
    {
        *is_pure_ack = 0;
        picoquic_enforce_reset_stream_frame(stream);
    }
    else {
        *more_data = 1;
        bytes = bytes0;
    }

    return bytes;
}

/* Wire format shared by picoquic_decode_reset_stream_at_frame, picoquic_process_ack_of_reset_stream_at_frame, and picoquic_check_reset_stream_at_needs_repeat. is_reset_stream_at_enabled is a decode-side policy check, not part of the wire format, so it stays out of this parser. */
static const uint8_t* picoquic_parse_reset_stream_at_frame(const uint8_t* bytes, const uint8_t* bytes_max,
    uint64_t* stream_id, uint64_t* error_code_64, uint64_t* final_offset, uint64_t* reliable_size)
{
    if ((bytes = picoquic_frames_varint_decode(bytes + 1, bytes_max, stream_id)) != NULL &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, error_code_64)) != NULL &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, final_offset)) != NULL) {
        bytes = picoquic_frames_varint_decode(bytes, bytes_max, reliable_size);
    }
    return bytes;
}

const uint8_t* picoquic_decode_reset_stream_at_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, const uint8_t* bytes_max)
{
    uint64_t stream_id = 0;
    uint64_t error_code_64 = 0;
    uint64_t final_offset = 0;
    uint64_t reliable_size = 0;

    if (!cnx->is_reset_stream_at_enabled ||
        (bytes = picoquic_parse_reset_stream_at_frame(bytes, bytes_max, &stream_id, &error_code_64, &final_offset, &reliable_size)) == NULL) {
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR,
            picoquic_frame_type_reset_stream);
        bytes = NULL;
    }
    else if (reliable_size > final_offset) {
        /* A reliable size larger than the final size is a frame encoding error
         * (draft-ietf-quic-reliable-stream-reset, section 4) */
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR,
            picoquic_frame_type_reset_stream_at);
        bytes = NULL;
    }
    else {
        bytes = picoquic_apply_reset_stream_frame(cnx, bytes, error_code_64, stream_id, final_offset, reliable_size);
    }
    return bytes;
}

int picoquic_process_ack_of_reset_stream_at_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, size_t bytes_size, size_t* consumed)
{
    int ret = 0;
    const uint8_t* byte_first = bytes;
    const uint8_t* bytes_max = bytes + bytes_size;
    uint64_t stream_id = 0;
    uint64_t error_code_64 = 0;
    uint64_t final_offset = 0;
    uint64_t reliable_size = 0;
    picoquic_stream_head_t* stream;

    bytes = picoquic_parse_reset_stream_at_frame(bytes, bytes_max, &stream_id, &error_code_64, &final_offset, &reliable_size);
    if (bytes == NULL) {
        /* Internal error -- cannot parse the stored packet */
        *consumed = bytes_size;
        ret = -1;
    }
    else {
        *consumed = bytes - byte_first;
        /* Find the stream, if it exists. If it was already deleted, do nothing.
        * If the reliable_size parameter in the stream context does not match
        * the reliable_size parameter in the frame, it means that the stream was reset 
        * again after the packet was sent, and thus the reset is not acked yet.
        */
        if ((stream = picoquic_find_stream(cnx, stream_id)) != NULL &&
            reliable_size == stream->reliable_size) {
            /* mark reset as acked by peer */
            stream->reset_acked = 1;
            /* Delete stream if closed. */
            if (stream->consumed_offset >= stream->reliable_size) {
                (void)picoquic_delete_stream_if_closed(cnx, stream);
            }
        }
    }
    return ret;
}

int picoquic_check_reset_stream_at_needs_repeat(picoquic_cnx_t* cnx, const uint8_t* bytes, size_t bytes_size, int* no_need_to_repeat)
{
    int ret = 0;
    const uint8_t* bytes_max = bytes + bytes_size;
    uint64_t stream_id = 0;
    uint64_t error_code_64 = 0;
    uint64_t final_offset = 0;
    uint64_t reliable_size = 0;
    picoquic_stream_head_t* stream;

    bytes = picoquic_parse_reset_stream_at_frame(bytes, bytes_max, &stream_id, &error_code_64, &final_offset, &reliable_size);
    if (bytes == NULL) {
        /* Internal error -- cannot parse the stored packet */
        ret = -1;
    }
    else if ((stream = picoquic_find_stream(cnx, stream_id)) == NULL ||
        reliable_size != stream->reliable_size ||
        stream->reset_acked) {
        *no_need_to_repeat = 1;
    }
    return ret;
}

/*
 * New Connection ID frame
 */

uint8_t * picoquic_format_new_connection_id_frame(picoquic_cnx_t* cnx, picoquic_local_cnxid_list_t* local_cnxid_list,
    uint8_t* bytes, uint8_t * bytes_max,
    int * more_data, int * is_pure_ack, picoquic_local_cnxid_t* l_cid)
{
    uint8_t* bytes0 = bytes;
    unsigned int is_mp = cnx->is_multipath_enabled;

    if (l_cid != NULL && l_cid->cnx_id.id_len > 0) {
        if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, 
            (is_mp)?picoquic_frame_type_path_new_connection_id:picoquic_frame_type_new_connection_id)) == NULL ||
            (is_mp && ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, l_cid->path_id)) == NULL)) ||
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, l_cid->sequence)) == NULL ||
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, local_cnxid_list->local_cnxid_retire_before)) == NULL ||
            (bytes = picoquic_frames_cid_encode(bytes, bytes_max, &l_cid->cnx_id)) == NULL ||
            (bytes + PICOQUIC_RESET_SECRET_SIZE) > bytes_max) {
            *more_data = 1;
            bytes = bytes0;
        }
        else {
            *is_pure_ack = 0;
            (void)picoquic_create_cnxid_reset_secret(cnx->quic, &l_cid->cnx_id, bytes);
            bytes += PICOQUIC_RESET_SECRET_SIZE;
        }
    }

    return bytes;
}


const uint8_t* picoquic_skip_new_connection_id_frame(const uint8_t* bytes, const uint8_t* bytes_max, int is_mp)
{
    uint8_t cid_length = 0;
    

    if ((bytes = picoquic_frames_varint_skip(bytes, bytes_max)) != NULL &&
        (!is_mp || (bytes = picoquic_frames_varint_skip(bytes, bytes_max)) != NULL) &&
        (bytes = picoquic_frames_varint_skip(bytes, bytes_max)) != NULL &&
        (bytes = picoquic_frames_varint_skip(bytes, bytes_max)) != NULL &&
        (bytes = picoquic_frames_uint8_decode(bytes, bytes_max, &cid_length)) != NULL) {
        bytes = picoquic_frames_fixed_skip(bytes, bytes_max, (uint64_t)cid_length + PICOQUIC_RESET_SECRET_SIZE);
    }

    return bytes;
}

const uint8_t* picoquic_parse_new_connection_id_frame(const uint8_t* bytes, const uint8_t* bytes_max,
    int is_mp, uint64_t * path_id,
    uint64_t* sequence, uint64_t* retire_before, uint8_t* cid_length, const uint8_t** cnxid_bytes,
    const uint8_t** secret_bytes)
{
    *path_id = 0;
    if ((bytes = picoquic_frames_varint_skip(bytes, bytes_max)) != NULL) {
        if (is_mp) {
            bytes = picoquic_frames_varint_decode(bytes, bytes_max, path_id);
        }
    }
    if (bytes != NULL &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, sequence)) != NULL &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, retire_before)) != NULL &&
        (bytes = picoquic_frames_uint8_decode(bytes, bytes_max, cid_length)) != NULL) {
        *cnxid_bytes = bytes;
        *secret_bytes = bytes + *cid_length;
        bytes = picoquic_frames_fixed_skip(bytes, bytes_max, (uint64_t)*cid_length + PICOQUIC_RESET_SECRET_SIZE);
    }

    return bytes;
}

/* A path ID is abandoned when its CID list is deleted or demoted, or when its path is demoted. */
static int picoquic_is_path_id_abandoned(picoquic_cnx_t* cnx, uint64_t unique_path_id)
{
    picoquic_local_cnxid_list_t* local_cnxid_list = picoquic_find_or_create_local_cnxid_list(cnx, unique_path_id, 0);
    int path_index = picoquic_find_path_by_unique_id(cnx, unique_path_id);

    return ((local_cnxid_list == NULL) ? unique_path_id < cnx->next_path_id_in_lists : local_cnxid_list->is_demoted) ||
        (path_index >= 0 && cnx->path[path_index]->path_is_demoted);
}

const uint8_t* picoquic_decode_new_connection_id_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, const uint8_t* bytes_max, uint64_t current_time, int is_mp)
{
    /* store the connection ID in order to support future migration, or path creation. */
    uint64_t unique_path_id = 0;
    uint64_t sequence = 0;
    uint64_t retire_before = 0;
    uint8_t cid_length = 0;
    const uint8_t* cnxid_bytes = NULL;
    const uint8_t* secret_bytes = NULL;

    if (is_mp && !cnx->is_multipath_enabled) {
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION,
            picoquic_frame_type_path_new_connection_id);
        bytes = NULL;
    }
    else {
        bytes = picoquic_parse_new_connection_id_frame(bytes, bytes_max, is_mp, &unique_path_id, &sequence, &retire_before, &cid_length, &cnxid_bytes, &secret_bytes);
    }

    if (bytes == NULL || retire_before > sequence) {
        /* TODO: should be PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION if retire_before > sequence */
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR,
            picoquic_frame_type_new_connection_id);
        bytes = NULL;
    }
    else if (cid_length == 0 || cid_length > PICOQUIC_CONNECTION_ID_MAX_SIZE) {
        /* TODO: should be PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION if retire_before > sequence */
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR,
            (is_mp) ? picoquic_frame_type_path_new_connection_id : picoquic_frame_type_new_connection_id);
        bytes = NULL;
    }
    else if (unique_path_id > cnx->max_path_id_local &&
        cnx->is_multipath_enabled) {
        /* Error -- the peer is not authorized to use this path ID */
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION,
            (is_mp) ? picoquic_frame_type_path_new_connection_id : picoquic_frame_type_new_connection_id);
        bytes = NULL;
    }
    else if (cnx->is_multipath_enabled && picoquic_is_path_id_abandoned(cnx, unique_path_id)) {
        /* Path ID already abandoned or skipped: ignore the frame, so no stash is created for it. */
    }
    else {
        picoquic_remote_cnxid_stash_t* remote_cnxid_stash = picoquic_find_or_create_remote_cnxid_stash(cnx, unique_path_id, 1);

        if (remote_cnxid_stash == NULL) {
            picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_INTERNAL_ERROR,
                picoquic_frame_type_new_connection_id, "Find or Create CNXID");
            bytes = NULL;
        }
        else {
            uint64_t transport_error = picoquic_add_remote_cnxid_to_stash(cnx, remote_cnxid_stash, retire_before,
                sequence, cid_length, cnxid_bytes, secret_bytes, NULL);
            if (transport_error == 0) {
                picoquic_test_and_signal_new_path_allowed(cnx);
                if (remote_cnxid_stash->retire_cnxid_before < retire_before) {
                    /* retire the now deprecated CIDs */
                    remote_cnxid_stash->retire_cnxid_before = retire_before;
                    transport_error = picoquic_remove_not_before_cid(cnx, unique_path_id, retire_before, current_time);
                }
            }
            if (transport_error == 0) {
                int path_index = picoquic_find_path_by_unique_id(cnx, unique_path_id);

                if (path_index >= 0 && !cnx->path[path_index]->path_is_demoted &&
                    cnx->path[path_index]->first_tuple->p_remote_cnxid == NULL) {
                    /* The path was created before a peer CID was available */
                    (void)picoquic_assign_peer_cnxid_to_tuple(cnx, cnx->path[path_index],
                        cnx->path[path_index]->first_tuple);
                }
            }
            if (transport_error != 0) {
                picoquic_connection_error(cnx, transport_error,
                    (is_mp) ? picoquic_frame_type_path_new_connection_id : picoquic_frame_type_new_connection_id);
                bytes = NULL;
            }
        }
    }

    return bytes;
}

int picoquic_process_ack_of_new_cid_frame(picoquic_cnx_t* cnx, const uint8_t* bytes,
    size_t bytes_max, int is_mp, size_t* consumed)
{
    int ret = 0;
    uint64_t unique_path_id = 0;
    uint64_t sequence = 0;
    uint64_t retire_before = 0;
    uint8_t cid_length = 0;
    const uint8_t* cnxid_bytes = NULL;
    const uint8_t* secret_bytes = NULL;

    const uint8_t * bytes_next = picoquic_parse_new_connection_id_frame(bytes, bytes + bytes_max, is_mp, &unique_path_id, &sequence, &retire_before, &cid_length, &cnxid_bytes, &secret_bytes);

    if (bytes_next != NULL) {
        picoquic_local_cnxid_list_t* local_cnxid_list;

        *consumed = bytes_next - bytes;

        local_cnxid_list = picoquic_find_or_create_local_cnxid_list(cnx, unique_path_id, 0);

        if (local_cnxid_list != NULL) {
            picoquic_local_cnxid_t* local_cnxid = local_cnxid_list->local_cnxid_first;
            /* Locate the CID being acknowledged */

            while (local_cnxid != NULL) {
                if (local_cnxid->sequence == sequence) {
                    local_cnxid->is_acked = 1;
                    break;
                }
                else {
                    local_cnxid = local_cnxid->next;
                }
            }
        }
    }
    else {
        /* Internal error -- cannot parse the stored packet */
        *consumed = bytes_max;
        ret = -1;
    }

    return ret;
}

int picoquic_check_new_cid_needs_repeat(picoquic_cnx_t* cnx, const uint8_t* bytes,
    size_t bytes_max, int is_mp, int* no_need_to_repeat)
{
    int ret = 0;
    uint64_t unique_path_id = 0;
    uint64_t sequence = 0;
    uint64_t retire_before = 0;
    uint8_t cid_length = 0;
    const uint8_t* cnxid_bytes = NULL;
    const uint8_t* secret_bytes = NULL;
    const uint8_t* bytes_next = picoquic_parse_new_connection_id_frame(bytes, bytes + bytes_max, is_mp, &unique_path_id, &sequence, &retire_before, &cid_length, &cnxid_bytes, &secret_bytes);

    *no_need_to_repeat = 1;

    if (bytes_next == NULL) {
        ret = -1;
    }
    else {
        picoquic_local_cnxid_list_t* local_cnxid_list = picoquic_find_or_create_local_cnxid_list(cnx, unique_path_id, 0);

        /* The CID of an abandoned path ID is retired: do not repeat its frame */
        if (local_cnxid_list != NULL && !(cnx->is_multipath_enabled && picoquic_is_path_id_abandoned(cnx, unique_path_id))) {
            picoquic_local_cnxid_t* local_cnxid = local_cnxid_list->local_cnxid_first;
            /* Locate the CID being acknowledged. if not present, do not repeat */

            while (local_cnxid != NULL) {
                if (local_cnxid->sequence == sequence) {
                    *no_need_to_repeat = local_cnxid->is_acked || local_cnxid->is_retired;
                    break;
                }
                else {
                    local_cnxid = local_cnxid->next;
                }
            }
        }
    }

    return ret;
}



/*
 * Format a retire connection ID frame.
 */

uint8_t * picoquic_format_retire_connection_id_frame(uint8_t* bytes, uint8_t* bytes_max, int * more_data, int * is_pure_ack, 
    int is_mp, uint64_t unique_path_id, uint64_t sequence)
{
    uint8_t * bytes0 = bytes;

    if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max,
        (is_mp)?picoquic_frame_type_path_retire_connection_id:picoquic_frame_type_retire_connection_id)) == NULL ||
        (is_mp && (bytes = picoquic_frames_varint_encode(bytes, bytes_max, unique_path_id)) == NULL) ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, sequence)) == NULL){
        bytes = bytes0;
        *more_data = 1;
    }
    else {
        *is_pure_ack = 0;
    }

    return bytes;
}


/*
 * Queue a retire connection id frame when a probe or a path is abandoned.
 */

int picoquic_queue_retire_connection_id_frame(picoquic_cnx_t * cnx, uint64_t unique_path_id, uint64_t sequence)
{
    /* Buffer sized so the call to format always succeeds */
    uint8_t frame_buffer[258];
    int is_pure_ack = 1;
    int more_data = 0;
    uint8_t * bytes_next = picoquic_format_retire_connection_id_frame(frame_buffer, frame_buffer + sizeof(frame_buffer),
        &more_data, &is_pure_ack, cnx->is_multipath_enabled, unique_path_id, sequence);
    size_t consumed = bytes_next - frame_buffer;

    return picoquic_queue_misc_frame(cnx, frame_buffer, consumed, is_pure_ack,
        picoquic_packet_context_application);
}

/*
 * Skip retire connection ID frame.
 */

const uint8_t* picoquic_skip_retire_connection_id_frame(const uint8_t* bytes, const uint8_t* bytes_max, int is_mp)
{
    
    if (is_mp) {
        for (int i = 0; i < 3 && bytes != NULL; i++) {
            bytes = picoquic_frames_varint_skip(bytes, bytes_max);
        }
    }
    else {
        bytes = picoquic_frames_varint_skip(bytes + 1, bytes_max);
    }

    return bytes;
}

/*
 * Decode retire connection ID frame.
 * Mark the corresponding paths as retired. This should trigger resending a new connection ID.
 * Applications MAY note an error if the connection ID does not exist, but then they
 * MUST be damn sure that this not just a repeat of a previous retire connection ID message...
 */
const uint8_t* picoquic_parse_retire_connection_id_frame(const uint8_t* bytes, const uint8_t* bytes_max,
    uint64_t* unique_path_id, uint64_t* sequence, int is_mp)
{
    /* This code assumes that the frame type is already skipped */
    *unique_path_id = 0;
    *sequence = 0;
    if (!is_mp) {
        bytes = picoquic_frames_varint_decode(bytes, bytes_max, sequence);
    }
    else if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, unique_path_id)) != NULL) {
        bytes = picoquic_frames_varint_decode(bytes, bytes_max, sequence);
    }
    return bytes;
}

const uint8_t* picoquic_decode_retire_connection_id_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, const uint8_t* bytes_max,
    picoquic_path_t* path_x, picoquic_local_cnxid_t* l_cid, int is_mp, uint64_t current_time)
{
    /* store the connection ID in order to support migration. */
    uint64_t sequence;
    uint64_t unique_path_id;
    /* The CID that must not be retired is the DCID of the arriving packet */
    picoquic_local_cnxid_t* arrival_cid = (l_cid != NULL) ? l_cid : path_x->first_tuple->p_local_cnxid;
    uint64_t arrival_path_id = (l_cid != NULL) ? l_cid->path_id : path_x->unique_path_id;

    if (is_mp && !cnx->is_multipath_enabled) {
        picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION,
            picoquic_frame_type_path_retire_connection_id, "Multipath is not enabled");
        bytes = NULL;
    }
    else if ((bytes = picoquic_frames_varint_skip(bytes, bytes_max)) == NULL ||
        (bytes = picoquic_parse_retire_connection_id_frame(bytes, bytes_max, &unique_path_id, &sequence, is_mp)) == NULL){
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR,
            (is_mp)?picoquic_frame_type_path_retire_connection_id:picoquic_frame_type_retire_connection_id);
    }
    else if (arrival_cid != NULL &&
        (!is_mp || arrival_path_id == unique_path_id) &&
        sequence == arrival_cid->sequence) {
        /* Cannot delete the path through which it arrives */
        picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION,
            (is_mp) ? picoquic_frame_type_path_retire_connection_id : picoquic_frame_type_retire_connection_id,
            "Cannot delete path through which packet arrives");
        bytes = NULL;
    }
    else {
        /* Go through the list of paths to find the connection ID */
        picoquic_retire_local_cnxid(cnx, unique_path_id, sequence, current_time);
    }

    return bytes;
}

/* Controling the number of repeat of the retire connection ID frame requires
 * keeping track of stashed remote CID until the retirement has been acked.
 */

int picoquic_check_retire_connection_id_needs_repeat(picoquic_cnx_t* cnx, const uint8_t* bytes,
    size_t bytes_size, int* no_need_to_repeat, int is_mp)
{
    int ret = 0;
    uint64_t sequence = 0;
    uint64_t unique_path_id = 0;
    const uint8_t* bytes_first = picoquic_frames_varint_skip(bytes, bytes + bytes_size);
    const uint8_t* bytes_next = (bytes_first == NULL)? NULL:
        picoquic_parse_retire_connection_id_frame(bytes_first, bytes + bytes_size, &unique_path_id, &sequence, is_mp);
    *no_need_to_repeat = 1;

    if (bytes_next == NULL) {
        ret = -1;
    }
    else {
        /* Check whether the CID is still in the stash, and not yet acked. 
         * Otherwise, no need to repeat the message.
         */
        picoquic_remote_cnxid_stash_t* remote_cnxid_stash = picoquic_find_or_create_remote_cnxid_stash(cnx, unique_path_id, 0);
        if (remote_cnxid_stash != NULL) {
            picoquic_remote_cnxid_t* stashed = remote_cnxid_stash->cnxid_stash_first;
            while (stashed != NULL) {
                if (stashed->sequence == sequence) {
                    *no_need_to_repeat = stashed->retire_acked;
                    break;
                }
                stashed = stashed->next;
            }
        }
    }

    return ret;
}

int picoquic_process_ack_of_retire_connection_id_frame(picoquic_cnx_t* cnx, const uint8_t* bytes,
    size_t bytes_size, size_t* consumed, int is_mp)
{
    int ret = 0;
    uint64_t sequence = 0;
    uint64_t unique_path_id = 0;
    const uint8_t* bytes_first = picoquic_frames_varint_skip(bytes, bytes + bytes_size);
    const uint8_t* bytes_next = (bytes_first == NULL) ? NULL : picoquic_parse_retire_connection_id_frame(bytes_first, bytes + bytes_size, &unique_path_id, &sequence, is_mp);

    if (bytes_next != NULL) {
        /* Check whether the retired CID is still in the stash.
         * If yes, try remove it.
         */
        *consumed = bytes_next - bytes;

        picoquic_remote_cnxid_stash_t* remote_cnxid_stash = picoquic_find_or_create_remote_cnxid_stash(cnx, unique_path_id, 0);
        if (remote_cnxid_stash != NULL) {
            picoquic_remote_cnxid_t* stashed = remote_cnxid_stash->cnxid_stash_first;
            while (stashed != NULL) {
                if (stashed->sequence == sequence) {
                    /* Only remove a CID that was retired: no path uses it anymore */
                    if (stashed->retire_sent) {
                        stashed->retire_acked = 1;
                        (void)picoquic_remove_cnxid_from_stash(cnx, remote_cnxid_stash, stashed, NULL);
                    }
                    break;
                }
                stashed = stashed->next;
            }
        }
    }
    else {
        /* Internal error -- cannot parse the stored packet */
        *consumed = bytes_size;
        ret = -1;
    }

    return ret;
}

/*
 * New Retry Token frame 
 */

uint8_t * picoquic_format_new_token_frame(uint8_t* bytes, uint8_t * bytes_max, int * more_data, int * is_pure_ack,
    uint8_t* token, size_t token_length)
{
    uint8_t* bytes0 = bytes; 
    if ((bytes = picoquic_frames_uint8_encode(bytes, bytes_max, picoquic_frame_type_new_token)) != NULL &&
        (bytes = picoquic_frames_length_data_encode(bytes, bytes_max, token_length, token)) != NULL) {
        *is_pure_ack = 0;
    }
    else {
        *more_data = 1;
        bytes = bytes0;
    }

    return bytes;
}

int picoquic_queue_new_token_frame(picoquic_cnx_t * cnx, uint8_t * token, size_t token_length)
{
    int ret = 0;
    int more_data = 0;
    int is_pure_ack = 1;
    /* Type (1) + length varint (up to 2 for a token this size) + the token itself */
    uint8_t frame_buffer[3 + PICOQUIC_NEW_TOKEN_MAX_LENGTH];
    uint8_t* bytes = picoquic_format_new_token_frame(frame_buffer, frame_buffer + sizeof(frame_buffer), &more_data, &is_pure_ack, token, token_length);

    if (bytes > frame_buffer) {
        ret = picoquic_queue_misc_frame(cnx, frame_buffer, bytes - frame_buffer, 1,
            picoquic_packet_context_application);
    }

    return ret;
}

const uint8_t* picoquic_skip_new_token_frame(const uint8_t* bytes, const uint8_t* bytes_max)
{
    return picoquic_frames_length_data_skip(bytes+1, bytes_max);
}

const uint8_t* picoquic_decode_new_token_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, const uint8_t* bytes_max,
    struct sockaddr* addr_to)
{
    /* TODO: store the new token in order to support immediate connection on some servers. */

    uint64_t length = 0;
    const uint8_t * token = NULL;

    if ((bytes = picoquic_frames_varint_decode(bytes + 1, bytes_max, &length)) != NULL) {
        token = bytes;
        bytes = picoquic_frames_fixed_skip(bytes, bytes_max, length);
    }

    if (bytes == NULL) {
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR,
            picoquic_frame_type_new_token);
    }
    else if (!cnx->client_mode) {
        picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION,
            picoquic_frame_type_new_token, "Only server can send tokens");
        bytes = NULL;
    }
    else if (length > PICOQUIC_NEW_TOKEN_MAX_LENGTH) {
        picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_INTERNAL_ERROR,
            picoquic_frame_type_new_token, "Token too long");
        bytes = NULL;
    }
    else if (addr_to != NULL && cnx->sni != NULL){
        uint8_t * ip_addr;
        uint8_t ip_addr_length;
        picoquic_get_ip_addr(addr_to, &ip_addr, &ip_addr_length);
        (void)picoquic_store_token(cnx->quic, cnx->sni, (uint16_t)strlen(cnx->sni),
            ip_addr, ip_addr_length, token, (uint16_t)length);
    }

    return bytes;
}

/*
 * STOP SENDING Frame
 */

uint8_t* picoquic_format_stop_sending_frame(picoquic_stream_head_t* stream,
    uint8_t* bytes, uint8_t* bytes_max, int* more_data, int* is_pure_ack)
{
    if (!stream->stop_sending_requested || stream->stop_sending_sent || stream->fin_received || stream->reset_received) {
        /* set this, so we will not be called again */
        stream->stop_sending_sent = 1;
    }
    else
    {
        uint8_t* bytes0 = bytes;

        if ((bytes = picoquic_frames_uint8_encode(bytes, bytes_max, picoquic_frame_type_stop_sending)) != NULL &&
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, (uint64_t)stream->stream_id)) != NULL &&
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream->local_stop_error)) != NULL
            ) {
            *is_pure_ack = 0;
            stream->stop_sending_sent = 1;
        }
        else {
            bytes = bytes0;
            *more_data = 1;
        }
    }

    return bytes;
}


/* Wire format shared by picoquic_decode_stop_sending_frame and picoquic_check_stop_sending_needs_repeat */
static const uint8_t* picoquic_parse_stop_sending_frame(const uint8_t* bytes, const uint8_t* bytes_max,
    uint64_t* stream_id, uint64_t* error_code)
{
    if ((bytes = picoquic_frames_varint_decode(bytes + 1, bytes_max, stream_id)) != NULL) {
        bytes = picoquic_frames_varint_decode(bytes, bytes_max, error_code);
    }
    return bytes;
}

const uint8_t* picoquic_decode_stop_sending_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, const uint8_t* bytes_max)
{
    uint64_t stream_id = 0;
    uint64_t error_code = 0;
    picoquic_stream_head_t* stream;

    if ((bytes = picoquic_parse_stop_sending_frame(bytes, bytes_max, &stream_id, &error_code)) == NULL)
    {
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR,
            picoquic_frame_type_stop_sending);
    }
    else if ((stream = picoquic_find_or_create_stream(cnx, stream_id, 1)) == NULL) {
        /* The stream is already finished. Should just ignore the frame */
        picoquic_log_app_message(cnx, "Received redundant stop sending for old stream %" PRIu64, stream_id);
    } else if (!IS_BIDIR_STREAM_ID(stream_id) && !IS_LOCAL_STREAM_ID(stream_id, cnx->client_mode)) {
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_STREAM_STATE_ERROR,
            picoquic_frame_type_stop_sending);
        bytes = NULL;
    } else if (!stream->stop_sending_received && !stream->reset_requested && !stream->fin_sent) {
        stream->stop_sending_received = 1;
        stream->remote_stop_error = error_code;

        if (!stream->stop_sending_signalled) {
            if (!stream->is_discarded) {
                if (cnx->callback_fn(cnx, stream->stream_id, NULL, 0, picoquic_callback_stop_sending, cnx->callback_ctx, stream->app_stream_ctx) != 0) {
                    picoquic_log_app_message(cnx, "Stop sending callback on stream %" PRIu64 " returns error 0x%x",
                        stream->stream_id, PICOQUIC_TRANSPORT_INTERNAL_ERROR);
                    picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_INTERNAL_ERROR,
                        picoquic_frame_type_stop_sending);
                }
            }
            stream->stop_sending_signalled = 1;
        }
    } else {
        /* The stream is already finished. Should just ignore the frame */
        picoquic_log_app_message(cnx, "Received stop sending for finished stream %" PRIu64, stream_id);
    }

    return bytes;
}

const uint8_t* picoquic_skip_stop_sending_frame(const uint8_t* bytes, const uint8_t* bytes_max)
{
    if ((bytes = picoquic_frames_varint_skip(bytes+1, bytes_max)) != NULL) {
        bytes = picoquic_frames_varint_skip(bytes, bytes_max);
    }
    return bytes;
}


int picoquic_check_stop_sending_needs_repeat(picoquic_cnx_t* cnx, const uint8_t* bytes, size_t bytes_size, int* no_need_to_repeat)
{
    uint64_t stream_id = 0;
    uint64_t error_code = 0;
    const uint8_t* bytes_max = bytes + bytes_size;
    picoquic_stream_head_t* stream;
    int ret = 0;

    *no_need_to_repeat = 0;

    if ((bytes = picoquic_parse_stop_sending_frame(bytes, bytes_max, &stream_id, &error_code)) == NULL)
    {
        /* If the frame cannot be decoded, do not repeat it */
        *no_need_to_repeat = 1;
    }
    else if ((stream = picoquic_find_stream(cnx, stream_id)) == NULL) {
        /* If the stream is deleted, no need to repeat this frame. */
        *no_need_to_repeat = 1;
    }
    else if (stream->fin_received || stream->reset_received) {
        /* No point repeating if the stream is closed by the peer */
        *no_need_to_repeat = 1;
    }

    return ret;
}


/*
 * STREAM frames implicitly create a stream and carry stream data.
 */

int picoquic_is_stream_frame_unlimited(const uint8_t* bytes)
{
    return PICOQUIC_BITS_CLEAR_IN_RANGE(bytes[0], picoquic_frame_type_stream_range_min, picoquic_frame_type_stream_range_max, 0x02);
}

int picoquic_parse_stream_header(const uint8_t* bytes, size_t bytes_max,
    uint64_t* stream_id, uint64_t* offset, size_t* data_length, int* fin,
    size_t* consumed)
{
    int ret = 0;
    int len = bytes[0] & 2;
    int off = bytes[0] & 4;
    uint64_t length = 0;
    size_t l_stream = 0;
    size_t l_len = 0;
    size_t l_off = 0;
    size_t byte_index = 1;

    *fin = bytes[0] & 1;

    if (bytes_max > byte_index) {
        l_stream = picoquic_varint_decode(bytes + byte_index, bytes_max - byte_index, stream_id);
        byte_index += l_stream;
    }

    if (off == 0) {
        *offset = 0;
    } else if (bytes_max > byte_index) {
        l_off = picoquic_varint_decode(bytes + byte_index, bytes_max - byte_index, offset);
        byte_index += l_off;
    }

    if (bytes_max < byte_index || l_stream == 0 || (off != 0 && l_off == 0)) {
        DBG_PRINTF("stream frame header too large: first_byte=0x%02x, bytes_max=%" PRIst,
            bytes[0], bytes_max);
        *data_length = 0;
        byte_index = bytes_max;
        ret = -1;
    } else if (len == 0) {
        *data_length = bytes_max - byte_index;
    } else {
        if (bytes_max > byte_index) {
            l_len = picoquic_varint_decode(bytes + byte_index, bytes_max - byte_index, &length);
            byte_index += l_len;
            *data_length = (size_t)length;
        }

        if (l_len == 0 || bytes_max < byte_index) {
            DBG_PRINTF("stream frame header too large: first_byte=0x%02x, bytes_max=%" PRIst,
                bytes[0], bytes_max);
            byte_index = bytes_max;
            ret = -1;
        } else if (byte_index + length > bytes_max) {
            DBG_PRINTF("stream data past the end of the packet: first_byte=0x%02x, data_length=%" PRIst ", max_bytes=%" PRIst,
                bytes[0], *data_length, bytes_max);
            ret = -1;
        }
    }

    *consumed = byte_index;
    return ret;
}

static void picoquic_stream_data_deliver(picoquic_cnx_t* cnx, picoquic_stream_head_t* stream,
    const uint8_t* bytes, size_t data_length, picoquic_call_back_event_t event)
{
    /* Once the reset is signalled, queued data and FIN are not passed to the application */
    if (!stream->stop_sending_requested && !stream->is_discarded && !stream->reset_signalled &&
        cnx->callback_fn(cnx, stream->stream_id, (uint8_t*)bytes, data_length, event,
            cnx->callback_ctx, stream->app_stream_ctx) != 0) {
        picoquic_log_app_message(cnx, "Data callback (%d, l=%zu) on stream %" PRIu64 " returns error 0x%x",
            event, data_length, stream->stream_id, PICOQUIC_TRANSPORT_INTERNAL_ERROR);
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_INTERNAL_ERROR, 0);
    }
}

static void picoquic_stream_data_chunk_callback(picoquic_cnx_t* cnx, picoquic_stream_head_t* stream,
    const uint8_t * bytes, size_t data_length)
{
    picoquic_call_back_event_t fin_now = picoquic_callback_stream_data;
    int call_back_needed = data_length > 0;

    stream->consumed_offset += data_length;
    if (!stream->reset_signalled) {
        /* Once the reset is signalled, all bytes of the stream are already counted. */
        cnx->data_received += data_length;
    }

    if (stream->consumed_offset >= stream->fin_offset && stream->fin_received && !stream->fin_signalled) {
        fin_now = picoquic_callback_stream_fin;
        stream->fin_signalled = 1;
        call_back_needed = 1;
    }
    /* A chunk that completes the reliable part goes before the reset; if it ends the stream, the reset is processed but not passed to the application. */
    if (call_back_needed) {
        picoquic_stream_data_deliver(cnx, stream, bytes, data_length, fin_now);
    }
    if (stream->reset_received && !stream->reset_signalled && stream->consumed_offset >= stream->reset_offset) {
        picoquic_signal_stream_reset(cnx, stream);
    }
}

void picoquic_stream_data_callback(picoquic_cnx_t* cnx, picoquic_stream_head_t* stream)
{
    picoquic_stream_data_node_t* data;

    while ((data = stream->first_stream_data) != NULL && data->offset <= stream->consumed_offset) {
        size_t start = (size_t)(stream->consumed_offset - data->offset);
        if (data->length >= start) {
            size_t data_length = data->length - start;
            picoquic_stream_data_chunk_callback(cnx, stream, data->bytes + start, data_length);
        }
        picoquic_remove_stream_data_node(cnx, stream, data);
    }

    /* handle the case where the fin frame does not carry any data */
    picoquic_stream_data_chunk_callback(cnx, stream, NULL, 0);
}

static int add_chunk_node(picoquic_quic_t * quic, picosplay_tree_t* tree, uint64_t offset,
    size_t length, int is_last_frame, 
    const uint8_t* bytes, int* chunk_added, picoquic_stream_data_node_t * received_data, uint64_t* nb_bytes_queued)
{
    int ret = 0;

    picoquic_stream_data_node_t* node = received_data;
    
    if (received_data == NULL || received_data->bytes != NULL || !is_last_frame) {
        if (length > PICOQUIC_MAX_PACKET_SIZE) {
            ret = PICOQUIC_ERROR_PACKET_TOO_BIG;
        }
        else if ((node = picoquic_stream_data_node_alloc(quic)) == NULL) {
            ret = PICOQUIC_ERROR_MEMORY;
        }
        else {
            node->bytes = node->data;
            /* Using memmove instead of memcpy, because the algorithm will
             * sometimes try to "pack" frames from same packet. */
            memmove(node->data, bytes, length);
            node->offset = offset;
            node->length = length;
        }
    }
    else {
        /* The pointer "bytes" is inside the received data packet.
        * update the pointers and length, and set the input_segment_node_taken flag
        * to mark ownership by the data tree.
         */
        node->bytes = bytes;
        node->offset = offset;
        node->length = length;
        quic->input_segment_node_taken = 1;
    }

    if (node != NULL){
        picosplay_insert(tree, node);
        *chunk_added = 1;
        if (nb_bytes_queued != NULL) {
            *nb_bytes_queued += length;
        }
    }

    return ret;
}

/* Common code to data stream and crypto hs stream */
int picoquic_queue_network_input(picoquic_quic_t * quic, picosplay_tree_t* tree, uint64_t consumed_offset,
    uint64_t frame_data_offset, const uint8_t* bytes, size_t length, int is_last_frame, picoquic_stream_data_node_t* received_data, int* new_data_available,
    uint64_t* nb_bytes_queued)
{
    const uint64_t input_begin = frame_data_offset;
    const uint64_t input_end = frame_data_offset + length;

    int ret = 0;

    /* Remove data that is already consumed */
    if (frame_data_offset < consumed_offset) {
        frame_data_offset = consumed_offset;
    }

    /* check for data that is already received in chunks with offset <= end */
    if (frame_data_offset < input_end) {

        picoquic_stream_data_node_t target;
        memset(&target, 0, sizeof(picoquic_stream_data_node_t));
        target.offset = frame_data_offset;

        picoquic_stream_data_node_t* prev = (picoquic_stream_data_node_t*)picosplay_find_previous(tree, &target);
        if (prev != NULL) {
            /* By definition, prev->offset <= frame_data_offset. Check whether the
             * beginning of the frame is already received and skip if necessary */
            const uint64_t prev_end = prev->offset + prev->length;
            frame_data_offset = frame_data_offset > prev_end ? frame_data_offset : prev_end;
        }

        picoquic_stream_data_node_t* next = (prev == NULL) ?
            (picoquic_stream_data_node_t*)picosplay_first(tree) :
            (picoquic_stream_data_node_t*)picosplay_next(&prev->stream_data_node);

        /* Check whether parts of the new frame are covered by already received chunks */
        while (ret == 0 && frame_data_offset < input_end && next != NULL && next->offset < input_end) {

            /* the tail of the frame overlaps with the next frame received */
            const uint64_t chunk_ofs = frame_data_offset;
            const uint64_t chunk_len = next->offset > frame_data_offset ? next->offset - frame_data_offset : 0;

            if (chunk_len > 0) {
                /* There is a gap between previous and next frame, and it will be at least partially filled */
                ret = add_chunk_node(quic, tree, chunk_ofs, (size_t)chunk_len, is_last_frame,
                    bytes + frame_data_offset - input_begin, new_data_available, received_data, nb_bytes_queued);
            }

            frame_data_offset = next->offset + next->length;
            next = (picoquic_stream_data_node_t*)picosplay_next(&next->stream_data_node);
        }

        /* no further already received chunk within the new frame */
        if (ret == 0 && frame_data_offset < input_end) {
            const uint64_t chunk_ofs = frame_data_offset;
            const uint64_t chunk_len = input_end - frame_data_offset;
            ret = add_chunk_node(quic, tree, chunk_ofs, (size_t)chunk_len, is_last_frame,
                bytes + frame_data_offset - input_begin, new_data_available, received_data, nb_bytes_queued);
        }
    }

    return ret;
}

static int picoquic_stream_network_input(picoquic_cnx_t* cnx, uint64_t stream_id,
    uint64_t offset, int fin, const uint8_t* bytes, size_t length,
    picoquic_stream_data_node_t* received_data, int is_last_frame, uint64_t current_time)
{
    int ret = 0;
    uint64_t should_notify = 0;
    /* Is there such a stream, is it still open? */
    picoquic_stream_head_t* stream;
    uint64_t new_fin_offset = offset + length;

    if ((stream = picoquic_find_or_create_stream(cnx, stream_id, 1)) == NULL) {
        if (stream_id < cnx->next_stream_id[STREAM_TYPE_FROM_ID(stream_id)]) {
            return 0;
        }
        else {
            ret = 1;  // Error already signaled
        }
    }
    else if (cnx->is_qmux && offset != stream->consumed_offset) {
        ret = picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION,
            picoquic_frame_type_stream_range_min);
    }
    else if (stream->fin_received || stream->reset_received) {
        if (fin != 0 ? stream->fin_offset != new_fin_offset : new_fin_offset > stream->fin_offset) {
            ret = picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FINAL_OFFSET_ERROR, 0);
        }
        else if (fin) {
            /* A FIN after a reset confirms the final size, whatever the order of arrival */
            stream->fin_received = 1;
        }
    }
    else if (fin && new_fin_offset < stream->fin_offset) {
        /* The final size cannot be below data already received (RFC 9000 4.5) */
        ret = picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FINAL_OFFSET_ERROR, 0);
    }
    else {
        if (fin) {
            stream->fin_received = 1;
            should_notify = 1;
            cnx->latest_receive_time = current_time;
            picoquic_update_max_stream_ID_local(cnx, stream);
        }

        if (new_fin_offset > stream->fin_offset) {
            ret = picoquic_flow_control_check_stream_offset(cnx, stream, new_fin_offset);
        }
    }

    /* If the application provided a direct receive callback, it wil receive the data as they
     * arrive. If not, the data segments are organized in a splay and passed to the
     * application in strict order.
     */

    if (ret == 0) {
#ifdef PICOQUIC_WITH_DIRECT_RECEIVE
        if (stream->direct_receive_fn != NULL) {
            ret = stream->direct_receive_fn(cnx, stream_id, fin, bytes, offset, length, stream->direct_receive_ctx);
            if (ret == PICOQUIC_STREAM_RECEIVE_COMPLETE && stream->fin_received) {
                stream->fin_signalled = 1;
                ret = 0;
            }
            else if (ret != 0) {
                uint64_t err = (ret >= PICOQUIC_ERROR_CLASS) ? PICOQUIC_TRANSPORT_INTERNAL_ERROR : (uint64_t)ret;
                ret = picoquic_connection_error(cnx, err, 0);
            }
            if (ret == 0 && !stream->reset_signalled) {
                /* Count bytes passed to the application, capped by flow control offsets so duplicates cannot inflate it. */
                cnx->data_received += length;
                if (cnx->data_received > cnx->offset_received) {
                    cnx->data_received = cnx->offset_received;
                }
            }
        } else
#endif
        if (stream->consumed_offset >= offset){
            if (new_fin_offset >= stream->consumed_offset) {
                /* Arrival of in sequence bytes */
                uint64_t delivered_index = stream->consumed_offset - offset;
                uint64_t data_length = length - delivered_index;

                /* Ugly cast, but the callback requires a non-const pointer */
                picoquic_stream_data_chunk_callback(cnx, stream, (uint8_t *)bytes + delivered_index, (size_t)data_length);
                /* Adjust the tree if needed */
                picoquic_stream_data_callback(cnx, stream);
            }
            else {
                /* Nothing to do with these incoming data, they are duplicate */
            }
        } else {
            int new_data_available = 0;
            int nb_nodes_before = stream->stream_data_tree.size;
            uint64_t nb_bytes_queued = 0;

            ret = picoquic_queue_network_input(cnx->quic, &stream->stream_data_tree, stream->consumed_offset,
                offset, bytes, length, is_last_frame, received_data, &new_data_available, &nb_bytes_queued);
            /* A split frame can insert several chunks before returning an error. */
            if (new_data_available && (stream->first_stream_data == NULL || offset < stream->first_stream_data->offset)) {
                stream->first_stream_data = (picoquic_stream_data_node_t*)picosplay_first(&stream->stream_data_tree);
            }
            cnx->nb_stream_data_nodes += (uint64_t)(stream->stream_data_tree.size - nb_nodes_before);
            stream->data_node_bytes += nb_bytes_queued;
            cnx->stream_data_node_bytes += nb_bytes_queued;
            if (ret != 0) {
                ret = picoquic_connection_error(cnx, (int64_t)ret, 0);
            }
            else if (new_data_available) {
                should_notify = 1;
                cnx->latest_receive_time = current_time;
            }

            if (ret == 0 && should_notify != 0) {
                /* check how much data there is to send */
                picoquic_stream_data_callback(cnx, stream);
            }

            if (stream->stream_data_tree.size > 128 &&
                ((uint64_t)stream->stream_data_tree.size) * 1536 > (stream->maxdata_local - stream->consumed_offset) * 6) {
                /* This simple check detects abusive scenarios, like sending lots of tiny out of
                 * order packets */
                 ret = picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_INTERNAL_ERROR, 0);
            }
            else if (picoquic_is_stream_data_excessive(cnx)) {
                /* Same check at the connection level, for tiny out of order packets spread over many streams */
                ret = picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_INTERNAL_ERROR, 0);
            }
        }
    }

    /* Either the direct receive or the data queueing can set the "fin_signalled" bit when all data expected
     * on the stream has been received. The stream can be closed when all data is sent and received */

    if (ret == 0) {
        int is_deleted = 0;

        if (stream->fin_signalled || stream->reset_signalled) {
            is_deleted = picoquic_delete_stream_if_closed(cnx, stream);
        }

        if (!is_deleted) {
            if (!stream->fin_signalled) {
                if (!stream->fin_received && !stream->reset_received && 2 * stream->consumed_offset > stream->maxdata_local) {
                    cnx->max_stream_data_needed = 1;
                }
            }
            if (stream->fin_received || (stream->reset_received && stream->consumed_offset >= stream->reset_offset)) {
                cnx->ack_ctx[picoquic_packet_context_application].act[0].ack_after_fin = 1;
                cnx->ack_ctx[picoquic_packet_context_application].act[1].ack_after_fin = 1;
            }
        }
    }

    return ret;
}

int picoquic_is_last_stream_frame(const uint8_t* bytes, const uint8_t* bytes_max)
{
    while (bytes < bytes_max && *bytes == picoquic_frame_type_padding) {
        bytes++;
    }
    return (bytes < bytes_max) ? 0 : 1;
}

const uint8_t* picoquic_decode_stream_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, const uint8_t* bytes_max,
    picoquic_stream_data_node_t* received_data, uint64_t current_time)
{
    uint64_t stream_id;
    size_t   data_length;
    uint64_t offset;
    int      fin;
    size_t   consumed;
    if (picoquic_parse_stream_header(bytes, bytes_max - bytes, &stream_id, &offset, &data_length, &fin, &consumed) != 0) {
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR, picoquic_frame_type_stream_range_min);
        bytes = NULL;
    }else if (offset + data_length >= (1ull<<62)){
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR, picoquic_frame_type_stream_range_min);
        bytes = NULL;
    }
    else {
        /* Skip the header bytes, and try to deliver the content of the frame.
        * The "is last" indication is set when we are certain that no other data
        * follows. It is used to manage the queue of stream chunks awaiting delivery.
         */
        bytes += consumed;
        if (picoquic_stream_network_input(cnx, stream_id, offset,
            fin, bytes, data_length, received_data,
            picoquic_is_last_stream_frame(bytes + data_length, bytes_max),
            current_time) != 0) {
            bytes = NULL;
        }
        else {
            bytes += data_length;
        }
    }

    return bytes;
}

/* Shared by every frame that is just a type followed by one varint payload */
static uint8_t* picoquic_format_single_varint_frame(uint8_t* bytes, const uint8_t* bytes_max,
    uint64_t frame_type, uint64_t value, int* more_data)
{
    uint8_t* bytes0 = bytes;
    if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, frame_type)) == NULL ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, value)) == NULL) {
        bytes = bytes0;
        *more_data = 1;
    }
    return bytes;
}

/* Same shape, decode side: bytes points at the (not yet skipped) frame type, of any varint width */
static const uint8_t* picoquic_skip_single_varint_frame(const uint8_t* bytes, const uint8_t* bytes_max)
{
    if ((bytes = picoquic_frames_varint_skip(bytes, bytes_max)) != NULL) {
        bytes = picoquic_frames_varint_skip(bytes, bytes_max);
    }
    return bytes;
}

static const uint8_t* picoquic_decode_single_varint_frame(const uint8_t* bytes, const uint8_t* bytes_max, uint64_t* value)
{
    if ((bytes = picoquic_frames_varint_skip(bytes, bytes_max)) != NULL) {
        bytes = picoquic_frames_varint_decode(bytes, bytes_max, value);
    }
    return bytes;
}

/* Management of BLOCKED signals
 */

uint8_t * picoquic_format_data_blocked_frame(picoquic_cnx_t * cnx, uint8_t* bytes,
    uint8_t * bytes_max, int * more_data, int * is_pure_ack)
{
    uint8_t* bytes0 = bytes;

    bytes = picoquic_format_single_varint_frame(bytes, bytes_max, picoquic_frame_type_data_blocked, cnx->maxdata_remote, more_data);
    if (bytes != bytes0) {
        *is_pure_ack = 0;
        cnx->sent_blocked_frame = 1;
    }

    return bytes;
}

uint8_t * picoquic_format_stream_data_blocked_frame(uint8_t* bytes,
    uint8_t* bytes_max, int* more_data, int* is_pure_ack, picoquic_stream_head_t* stream)
{
    uint8_t* bytes0 = bytes;

    if ((bytes=picoquic_frames_uint8_encode(bytes, bytes_max, picoquic_frame_type_stream_data_blocked)) != NULL &&
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream->stream_id)) != NULL &&
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream->maxdata_remote)) != NULL)
    {
        *is_pure_ack = 0;
        stream->stream_data_blocked_sent = 1;
    }
    else {
        *more_data = 1;
        bytes = bytes0;
    }

    return bytes;
}

uint8_t * picoquic_format_stream_blocked_frame(picoquic_cnx_t* cnx, uint8_t* bytes,
    uint8_t* bytes_max, int* more_data, int* is_pure_ack, picoquic_stream_head_t* stream)
{
    uint8_t* bytes0 = bytes;
    uint8_t f_type = 0;
    uint64_t stream_limit = 0;
    int should_not_send = 0;

    if (IS_BIDIR_STREAM_ID(stream->stream_id)) {
        f_type = picoquic_frame_type_streams_blocked_bidir;
        stream_limit = cnx->max_streams_bidir_remote;
        should_not_send = cnx->stream_blocked_bidir_sent;
    }
    else {
        f_type = picoquic_frame_type_streams_blocked_unidir;
        stream_limit = cnx->max_streams_unidir_remote;
        should_not_send = cnx->stream_blocked_unidir_sent;
    }
    if (!should_not_send) {
        if ((bytes = picoquic_frames_uint8_encode(bytes, bytes_max, f_type)) != NULL &&
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream_limit)) != NULL) {
            *is_pure_ack = 0;
            if (IS_BIDIR_STREAM_ID(stream->stream_id)) {
                cnx->stream_blocked_bidir_sent = 1;
            }
            else {
                cnx->stream_blocked_unidir_sent = 1;
            }
        }
        else {
            *more_data = 1;
            bytes = bytes0;
        }
    }

    return bytes;
}

uint8_t * picoquic_format_one_blocked_frame(picoquic_cnx_t* cnx, uint8_t* bytes,
    uint8_t* bytes_max, int* more_data, int* is_pure_ack, picoquic_stream_head_t* stream)
{
    if (stream->is_active ||
        (stream->send_queue != NULL && stream->send_queue->length > stream->send_queue->offset) ||
        (stream->reset_requested && !stream->reset_sent)) {
        /* The stream has some data to send */
        /* if the stream is not active yet, verify that it fits under
            * the max stream id limit, which depends of the type of stream */
        if (IS_CLIENT_STREAM_ID(stream->stream_id) == cnx->client_mode &&
            STREAM_RANK_FROM_ID(stream->stream_id) > ((IS_BIDIR_STREAM_ID(stream->stream_id)) ? cnx->max_streams_bidir_remote : cnx->max_streams_unidir_remote)) {
            if (!(IS_BIDIR_STREAM_ID(stream->stream_id) ? cnx->stream_blocked_bidir_sent : cnx->stream_blocked_unidir_sent))
            {
                /* Prepare a stream blocked frame */
                bytes = picoquic_format_stream_blocked_frame(cnx, bytes, bytes_max, more_data, is_pure_ack, stream);
            }
        }
        else {
            if (cnx->maxdata_remote <= cnx->data_sent && !cnx->sent_blocked_frame) {
                /* Prepare a blocked frame */
                bytes = picoquic_format_data_blocked_frame(cnx, bytes, bytes_max, more_data, is_pure_ack);
            }

            if (stream->sent_offset >= stream->maxdata_remote && !stream->stream_data_blocked_sent) {
                /* Prepare a stream data blocked frame */
                bytes = picoquic_format_stream_data_blocked_frame(bytes, bytes_max, more_data, is_pure_ack, stream);
            }
        }
    }

    return bytes;
}

uint8_t * picoquic_format_blocked_frames(picoquic_cnx_t* cnx, uint8_t* bytes, uint8_t * bytes_max, int * more_data, int * is_pure_ack)
{
    picoquic_stream_head_t* stream = picoquic_first_stream(cnx);
    picoquic_stream_head_t* hi_pri_stream = NULL;

    /* Check whether there is a high priority stream declared */
    if (cnx->high_priority_stream_id != UINT64_MAX) {
        hi_pri_stream = picoquic_find_stream(cnx, cnx->high_priority_stream_id);
    }

    /* Look for blocked streams, as long as there is message space available */
    while (stream != NULL) {
        if (hi_pri_stream == NULL || stream == hi_pri_stream) {
            bytes = picoquic_format_one_blocked_frame(cnx, bytes, bytes_max, more_data, is_pure_ack, stream);
            if (*more_data) {
                break;
            }
        }

        stream = picoquic_next_stream(stream);
    }

    return bytes;
}

/* handling of stream frames
 */

static size_t picoquic_encode_length_of_stream_frame(
    uint8_t* bytes, size_t byte_index, size_t byte_space, size_t length, size_t *start_index)
{
    if (length < byte_space) {
        if (length == byte_space - 1) {
            /* Special case: there are N bytes available, the application wants to write N-1 bytes.
             * We can encode N bytes because then we don't need a length field, just a flag in the
             * first byte. But if we had to encode "length=N-1", that would typically require 2
             * bytes, for a total of (2 + N-1)=N+1 bytes, larger than the packet size. We also
             * don't want to avoid the length field, because the encoding would be shorter than
             * the packet size, and other parts of the code might add a byte after that, e.g. padding,
             * which the receiver would mistake as data because of the "implicit length" encoding.
             * So we work against that issue by inserting a single padding byte in front of the
             * stream header.*/
            memmove(bytes + 1, bytes, byte_index);
            bytes[0] = picoquic_frame_type_padding;
            *start_index = 1;
            byte_index++;
        }
        else {
            /* Short frame, length field is required */
            /* We checked above that there are enough bytes to encode length */
            byte_index += picoquic_varint_encode(bytes + byte_index, byte_space, (uint64_t)length);
            bytes[0] |= 2; /* Indicates presence of length */
        }
    }

    return byte_index;
}

uint8_t* picoquic_provide_stream_data_buffer(void* context, size_t length, int is_fin, int is_still_active)
{
    picoquic_stream_data_buffer_argument_t * data_ctx = (picoquic_stream_data_buffer_argument_t*)context;
    uint8_t* buffer = NULL;
    size_t start_index = 0;

    if (length <= data_ctx->allowed_space) {
        data_ctx->length = length;

        if (is_fin) {
            data_ctx->is_fin = 1;
            data_ctx->bytes[0] |= 1;
        }

        data_ctx->is_still_active = is_still_active;

        data_ctx->byte_index = picoquic_encode_length_of_stream_frame(data_ctx->bytes,
            data_ctx->byte_index, data_ctx->byte_space, length, &start_index);

        buffer = data_ctx->bytes + data_ctx->byte_index;
        data_ctx->app_buffer = buffer;
    }

    return buffer;
}

uint8_t* picoquic_format_stream_frame_header(uint8_t* bytes, uint8_t* bytes_max, uint64_t stream_id, uint64_t offset)
{
    uint8_t* bytes0 = bytes;
    if ((bytes = picoquic_frames_uint8_encode(bytes, bytes_max, picoquic_frame_type_stream_range_min)) != NULL &&
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream_id)) != NULL) {
        if (offset > 0) {
            *bytes0 |= 4; /* Indicates presence of offset */
            bytes = picoquic_frames_varint_encode(bytes, bytes_max, offset);
        }
    }

    return bytes;
}

uint8_t * picoquic_format_stream_frame(picoquic_cnx_t* cnx, picoquic_stream_head_t* stream,
    uint8_t* bytes, uint8_t* bytes_max, int * more_data, int * is_pure_ack, int* is_still_active,
    int* is_closed, int * ret)
{
    int may_close = 0;
    *ret = 0;
    *is_closed = 0;

    /* Check parity */
    if (IS_CLIENT_STREAM_ID(stream->stream_id) == cnx->client_mode) {
        if (STREAM_RANK_FROM_ID(stream->stream_id) > ((IS_BIDIR_STREAM_ID(stream->stream_id)) ? cnx->max_streams_bidir_remote : cnx->max_streams_unidir_remote)) {
            /* Attempting to send data on a forbidden stream is a protocol error */
            return NULL;
        }
    }


    if (!stream->is_active &&
        (stream->send_queue == NULL || stream->send_queue->length <= stream->send_queue->offset) &&
        (!stream->fin_requested || stream->fin_sent)) {
        /* Nothing to send */
    }
    else {
        uint8_t* bytes0 = bytes;
        size_t byte_index = 0;
        size_t length = 0;

        if ((bytes = picoquic_format_stream_frame_header(bytes, bytes_max, stream->stream_id, stream->sent_offset)) == NULL) {
            bytes = bytes0;
            *more_data = 1;
        } else {
            /* Compute the length */
            size_t byte_space = bytes_max - bytes;
            size_t allowed_space = byte_space;

            /* Enforce maxdata per stream on all streams, including stream 0
             * This may result in very short encoding, but we still send whatever is
             * allowed by flow control. Doing otherwise may cause a loop if the
             * "find_ready_stream" function did not completely replicate the
             * flow control test */
            if (allowed_space > (stream->maxdata_remote - stream->sent_offset)) {
                allowed_space = (size_t)(stream->maxdata_remote - stream->sent_offset);
            }

            if (allowed_space > (cnx->maxdata_remote - cnx->data_sent)) {
                allowed_space = (size_t)(cnx->maxdata_remote - cnx->data_sent);
            }

            if (stream->is_active && stream->send_queue == NULL && !stream->fin_requested) {
                /* The application requested active polling for this stream */
                picoquic_stream_data_buffer_argument_t stream_data_context;

                stream_data_context.bytes = bytes0;
                stream_data_context.byte_index = bytes - bytes0;
                stream_data_context.allowed_space = allowed_space;
                stream_data_context.byte_space = bytes_max - bytes;
                stream_data_context.length = 0;
                stream_data_context.is_fin = 0;
                stream_data_context.is_still_active = 0;
                stream_data_context.app_buffer = NULL;

                if ((cnx->callback_fn)(cnx, stream->stream_id, (uint8_t*)&stream_data_context, allowed_space, picoquic_callback_prepare_to_send, cnx->callback_ctx, stream->app_stream_ctx) != 0) {
                    /* something went wrong */
                    picoquic_log_app_message(cnx, "Prepare to send on stream %" PRIu64 " returns error 0x%x", stream->stream_id, PICOQUIC_TRANSPORT_INTERNAL_ERROR);
                    *ret = picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_INTERNAL_ERROR, 0,
                        "Prepare to send callback");
                    bytes = bytes0; /* CHECK: SHOULD THIS BE NULL ? */
                }
                else if (stream_data_context.length == 0 && stream_data_context.is_fin == 0) {
                    /* The application did not send any data */
                    bytes = bytes0;
                    stream->is_active = stream_data_context.is_still_active;

                    picoquic_log_app_message(cnx, "Prepare to send on stream %" PRIu64 " returns without any data sent.", stream->stream_id);
                }
                else
                {
                    bytes = bytes0 + stream_data_context.byte_index + stream_data_context.length;
                    stream->sent_offset += stream_data_context.length;
                    stream->last_time_data_sent = picoquic_get_quic_time(cnx->quic);
                    cnx->data_sent += stream_data_context.length;

                    if (stream_data_context.length > 0) {
                        if (stream_data_context.app_buffer == NULL ||
                            stream_data_context.app_buffer < bytes0 ||
                            stream_data_context.app_buffer >= bytes_max) {
                            long long delta_buf = (long long)(stream_data_context.app_buffer - bytes);
                            picoquic_log_app_message(cnx, "Stream data buffer corruption, delta = %lld\n", delta_buf);
                            *ret = picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_INTERNAL_ERROR, 0,
                                "Stream data buffer corruption");
                        }
                    }

                    if (stream_data_context.is_fin) {
                        stream->is_active = 0;
                        stream->fin_requested = 1;
                        stream->fin_sent = 1;

                        picoquic_remove_output_stream(cnx, stream);

                        picoquic_update_max_stream_ID_local(cnx, stream);
                        may_close = 1;

                        if (is_still_active != NULL) {
                            *is_still_active = 0;
                        }
                    }
                    else {
                        stream->is_active = stream_data_context.is_still_active;
                        if (is_still_active != NULL) {
                            *is_still_active = stream_data_context.is_still_active;
                        }
                        if (!stream->is_active) {
                            picoquic_update_output_stream(cnx, stream);
                        }
                    }
                }
            }
            else {
                /* The application queued data for this stream */
                size_t start_index = 0;

                byte_index = bytes - bytes0;

                if (stream->send_queue == NULL) {
                    length = 0;
                }
                else {
                    length = (size_t)(stream->send_queue->length - stream->send_queue->offset);
                }

                if (length >= allowed_space) {
                    length = allowed_space;
                }

                byte_index = picoquic_encode_length_of_stream_frame(bytes0, byte_index, byte_space, length, &start_index);

                if (length > 0 && stream->send_queue != NULL && stream->send_queue->bytes != NULL) {
                    memcpy(&bytes0[byte_index], stream->send_queue->bytes + stream->send_queue->offset, length);
                    byte_index += length;

                    stream->send_queue->offset += length;
                    if (stream->send_queue->offset >= stream->send_queue->length) {
                        picoquic_stream_queue_node_t* next = stream->send_queue->next_stream_data;
                        free(stream->send_queue->bytes);
                        free(stream->send_queue);
                        stream->send_queue = next;
                    }

                    stream->sent_offset += length;
                    stream->last_time_data_sent = picoquic_get_quic_time(cnx->quic);
                    cnx->data_sent += length;
                }

                bytes = bytes0 + byte_index;

                if (stream->send_queue == NULL) {
                    if (stream->fin_requested) {
                        /* Set the fin bit -- target the start_index octet, to match behavior of length encoding */
                        stream->fin_sent = 1;
                        bytes0[start_index] |= 1;

                        picoquic_update_max_stream_ID_local(cnx, stream);
                        may_close = 1;
                    }
                }
                else if (length == 0) {
                    /* No point in sending a silly packet */
                    bytes = bytes0;
                    *more_data = 1;
                }
            }
        }

        if (*ret == 0) {
            *is_pure_ack &= (bytes == bytes0);

            if (may_close) {
                *is_closed = picoquic_delete_stream_if_closed(cnx, stream);
            }

            if (!(*is_closed)) {
                /* mark the stream as unblocked since we sent something */
                stream->stream_data_blocked_sent = 0;
                cnx->sent_blocked_frame = 0;
            }
        }
    }

    return bytes;
}

/* Organize the queue of packets containing stream data as a splay.
* TODO: replace cnx->data_repeat_last and cnx->data_repeat_first by
* root of splay.
* Replace packet->data_repeat_next and packet->data_repeat_previous
* by leaf of splay.
 */

 /* When packets containing stream data are deemed lost, they are
 * chained in the "steam data queue". The queue is managed as
 * a splay, ordered by stream priority, stream id and offset.
 */
static picosplay_node_t*picoquic_queue_data_repeat_node_create(void* value)
{
    return &((picoquic_packet_t*)value)->queue_data_repeat_node;
}

void* picoquic_queue_data_repeat_node_value(picosplay_node_t* node)
{
    return (void*)((char*)node - offsetof(struct st_picoquic_packet_t, queue_data_repeat_node));
}


int64_t picoquic_queue_data_repeat_compare(void* l, void* r)
{
    /* picosplay passes node values */
    picoquic_packet_t* lp = (picoquic_packet_t*)l;
    picoquic_packet_t* rp = (picoquic_packet_t*)r;
    int64_t ret = 0;
    /* TODO: comparison function is wrong, because the "data_repeat_frame" value
     * varies over time. Also, the result may not be unique.
     */

    /* Lower means more urgent, goes in front */
    if (lp->data_repeat_priority > rp->data_repeat_priority) {
        ret = 1;
    }
    else if (lp->data_repeat_priority < rp->data_repeat_priority) {
        ret = -1;
    }
    else {
        ret = lp->data_repeat_stream_id - rp->data_repeat_stream_id;
        if (ret == 0) {
            ret = lp->data_repeat_stream_offset - rp->data_repeat_stream_offset;
            if (ret == 0) {
                /* largest length goes in front -- split test to avoid int overflow */
                if (lp->data_repeat_stream_data_length > rp->data_repeat_stream_data_length) {
                    ret = -1;
                }
                else if (lp->data_repeat_stream_data_length < rp->data_repeat_stream_data_length) {
                    ret = 1;
                }
            }
        }
    }

    return ret;
}

void picoquic_queue_data_repeat_delete(void* tree, picosplay_node_t* node)
{
    /* Packets can be queued simultaneously for data repeat and 
    * for detection of spurious losses, so should only be recycled
    * when removed from both queues */
    picoquic_packet_t* packet = (picoquic_packet_t*)picoquic_queue_data_repeat_node_value(node);
    picoquic_cnx_t * cnx = (picoquic_cnx_t *)((void *)((char*)tree - offsetof(struct st_picoquic_cnx_t, queue_data_repeat_tree)));

    packet->is_queued_for_data_repeat = 0;
    if (!packet->is_queued_for_spurious_detection) {
        picoquic_recycle_packet(cnx->quic, packet);
    }
}

void picoquic_queue_data_repeat_init(picoquic_cnx_t* cnx) {
    picosplay_init_tree(&cnx->queue_data_repeat_tree, picoquic_queue_data_repeat_compare,
        picoquic_queue_data_repeat_node_create, picoquic_queue_data_repeat_delete, picoquic_queue_data_repeat_node_value);
} 

/* Handling of queue of packets containing data frames that 
 * should be resent, unless somehow acknowledged before that.
 */

void picoquic_dequeue_data_repeat_packet(
    picoquic_cnx_t* cnx, picoquic_packet_t* packet)
{
    picosplay_delete_hint(&cnx->queue_data_repeat_tree, &packet->queue_data_repeat_node);
}

int picoquic_queue_data_repeat_adjust(picoquic_cnx_t* cnx, picoquic_packet_t* packet)
{
    int ret = 0;
    while (packet->data_repeat_frame < packet->length) {
        uint8_t* data_byte = packet->bytes + packet->data_repeat_frame;
        if (*data_byte >= picoquic_frame_type_stream_range_min && *data_byte <= picoquic_frame_type_stream_range_max) {
            /* next frame is a stream data frame. Make sure that the pointers point to it,
            * and adjust the packet priority */
            size_t consumed;
            int fin;

            packet->data_repeat_priority = 0;
            packet->data_repeat_stream_id = 0;
            packet->data_repeat_stream_offset = 0;
            packet->data_repeat_stream_data_length = 0;

            if (picoquic_parse_stream_header(data_byte, packet->length - packet->data_repeat_frame,
                &packet->data_repeat_stream_id, &packet->data_repeat_stream_offset, 
                &packet->data_repeat_stream_data_length, &fin, &consumed) == 0) {
                /* Find the stream and its priority */
                picoquic_stream_head_t* stream = picoquic_find_stream(cnx, packet->data_repeat_stream_id);
                if (stream == NULL) {
                    packet->data_repeat_priority = 0;
                }
                else {
                    packet->data_repeat_priority = stream->stream_priority;
                }
            }
            else {
                /* Malformed packet, internal error */
                ret = -1;
            }
            break;
        }
        else {
            int forget_about_ack = 0;
            size_t consumed = 0;
            if (picoquic_skip_frame(data_byte, packet->length - packet->data_repeat_frame, &consumed, &forget_about_ack) != 0) {
                /* Malformed frame, internal error! */
                ret = -1;
                break;
            }
            else {
                packet->data_repeat_frame += consumed;
                packet->data_repeat_index = packet->data_repeat_frame;
            }
        }
    }
    return ret;
}

void picoquic_queue_data_repeat_packet(
    picoquic_cnx_t* cnx, picoquic_packet_t* packet)
{
    if (!packet->is_queued_for_data_repeat) {
        /* The stream frame, stream ID, priority are reset in the packet
         * header by the call to picoquic_queue_data_repeat_adjust */
        packet->data_repeat_frame = packet->offset;
        packet->data_repeat_index = packet->offset;
        if (picoquic_queue_data_repeat_adjust(cnx, packet) == 0 &&
            packet->data_repeat_frame < packet->length) {
            picosplay_insert(&cnx->queue_data_repeat_tree, packet);
            packet->is_queued_for_data_repeat = 1;
        }
    }
}

/* Path that must resend the current stream frame of the packet: the affinity path of its stream.
 * NULL if there is none, or if it is in PTO mode (nb_retransmit > 0), demoted, not validated or without peer CID. */
static picoquic_path_t* picoquic_data_repeat_affinity_path(picoquic_cnx_t* cnx, picoquic_packet_t* packet)
{
    picoquic_stream_head_t* stream = picoquic_find_stream(cnx, packet->data_repeat_stream_id);
    picoquic_path_t* affinity_path = (stream == NULL) ? NULL : stream->affinity_path;

    if (affinity_path != NULL && (affinity_path->nb_retransmit > 0 || affinity_path->path_is_demoted ||
        !affinity_path->first_tuple->challenge_verified || affinity_path->first_tuple->p_remote_cnxid == NULL)) {
        affinity_path = NULL;
    }
    return affinity_path;
}

/* First packet of the repeat queue that the path can send: a backup path only resends data pinned to it.
 * If path_x is NULL or multipath is off, first packet of the queue. */
picoquic_packet_t* picoquic_first_data_repeat_packet(picoquic_cnx_t* cnx, picoquic_path_t* path_x)
{
    picosplay_node_t* node = picosplay_first(&cnx->queue_data_repeat_tree);
    picoquic_packet_t* packet = (node == NULL) ? NULL : picoquic_queue_data_repeat_node_value(node);

    if (cnx->is_multipath_enabled && path_x != NULL) {
        uint64_t refused_stream_id = UINT64_MAX;

        while (packet != NULL) {
            if (packet->data_repeat_stream_id != refused_stream_id) {
                picoquic_path_t* affinity_path = picoquic_data_repeat_affinity_path(cnx, packet);
                if (affinity_path == path_x || (affinity_path == NULL && !path_x->path_is_backup)) {
                    break;
                }
                refused_stream_id = packet->data_repeat_stream_id;
            }
            node = picosplay_next(node);
            packet = (node == NULL) ? NULL : picoquic_queue_data_repeat_node_value(node);
        }
    }
    return packet;
}

/* Copy stream frame from packet to specified buffer, and update the
 * packet retransmission pointers
 */
uint8_t* picoquic_copy_stream_frame_for_retransmit(
    picoquic_cnx_t * cnx, picoquic_packet_t* packet,
    uint8_t* bytes_next, uint8_t* bytes_max)
{
    uint8_t* frame = packet->bytes + packet->data_repeat_frame;
    size_t frame_length_max = packet->length - packet->data_repeat_frame;
    uint64_t stream_id;
    uint64_t offset;
    size_t data_length;
    size_t consumed;
    size_t bytes_not_sent = 0;
    int fin;

    if (picoquic_parse_stream_header(frame, frame_length_max, &stream_id, &offset, &data_length, &fin, &consumed) != 0) {
        /* Malformed stream frame. Error. */
        bytes_next = NULL;
    }
    else {
        uint8_t* bytes_first = bytes_next;
        /* Need to find out how much is really available, based on the index in the packet */
        size_t data_available = data_length;
        uint8_t* frame_bytes = frame + consumed;
        int is_needed = 1;
        if (packet->data_repeat_index > packet->data_repeat_frame + consumed) {
            size_t already_sent = packet->data_repeat_index - packet->data_repeat_frame - consumed;
            if (already_sent <= data_length) {
                offset += already_sent;
                frame_bytes += already_sent;
                data_available -= already_sent;
            }
            else {
                /* This is really an internal error! */
                offset += data_length;
                frame_bytes += data_length;
                data_available = 0;
            }
        }
        /* Check that these bytes are needed.
         * The code only deletes a stream context if all the stream bytes have been acknowledged,
         * including the FIN flag which is counted as a final octet after the max offset.
         * If the stream is deleted or reset, there is no need to send again any stream data frame for that stream.
         * If all the octets in the frame are acknowledged, including the FIN bit if present, there is
         * also no need to send the frame again.
         */
        if (cnx != NULL) {
            picoquic_stream_head_t* stream = picoquic_find_stream(cnx, stream_id);
            if (stream == NULL || (stream->reset_sent && (offset > stream->reliable_size)) || 
                picoquic_check_sack_list(&stream->sack_list, offset, offset + data_available - ((fin) ? 0 : 1))) {
                /* That frame is not needed anymore */
                is_needed = 0;
            }
        }
        if (is_needed) {
            /* Need to check how much can be encoded in the packet:
             * Header (with or without FIN), stream_id, offset, length.
             */
            if ((bytes_next = picoquic_format_stream_frame_header(bytes_next, bytes_max, stream_id, offset)) == NULL ||
                bytes_next == bytes_max) {
                /* Cannot encode anything! -- need to wait for another opportunity */
                bytes_not_sent = data_available;
                bytes_next = bytes_first;
            }
            else {
                uint8_t* before_length = bytes_next;
                if ((bytes_next = picoquic_frames_varint_encode(bytes_next, bytes_max, data_available)) != NULL &&
                    (bytes_next = picoquic_frames_fixed_copy(bytes_next, bytes_max, frame_bytes, data_available)) != NULL) {
                    /* Can encode everything in a natural way */
                    *bytes_first |= 2; /* length is present */
                    *bytes_first |= fin; /* fin OK */
                }
                else if (before_length + data_available <= bytes_max) {
                    /* everything fits if we remove the length, but we may need to insert initial padding */
                    size_t space_available = bytes_max - before_length;
                    size_t pad_required = space_available - data_available;
                    bytes_next = before_length;
                    *bytes_first |= fin; /* fin OK */
                    if (pad_required > 0) {
                        memmove(bytes_first + pad_required, bytes_first, before_length - bytes_first);
                        for (size_t i = 0; i < pad_required; i++) {
                            bytes_first[i] = 0;
                        }
                        bytes_next += pad_required;
                    }
                    memcpy(bytes_next, frame_bytes, data_available);
                    bytes_next += data_available;
                }
                else {
                    /* buffer is too short -- do not send the FIN bit, do not set the length, just copy bytes */
                    size_t available = bytes_max - before_length;
                    if (available < PICOQUIC_MIN_STREAM_DATA_FRAGMENT) {
                        bytes_not_sent = data_available;
                        bytes_next = bytes_first;
                    }
                    else {
                        bytes_next = before_length;
                        memcpy(bytes_next, frame_bytes, available);
                        bytes_next += available;
                        bytes_not_sent = data_available - available;
                    }
                }
            }
        }

        if (bytes_not_sent == 0) {
            /* Progress frame index to next byte after data frame */
            packet->data_repeat_index = packet->data_repeat_frame + consumed + data_length;
            packet->data_repeat_frame = packet->data_repeat_index;
        }
        else if (bytes_not_sent < data_length) {
            /* Progress index to next byte not sent */
            packet->data_repeat_index = packet->data_repeat_frame + consumed + data_length - bytes_not_sent;
        }
    }

    return bytes_next;
}

/* Copying a frame will:
* 1- Copy the bytes from the stream frame.
* 2- If this does not exhaust the frame, reset the "index", return.
* 3- If this does exhaust the frame:
*    - Remove the packet from the splay, because the order will change
*    - Try to adjust the packet.
*    - If there is a second stream frame, re-insert the packet,
*      if not, recycle it, exit the per packet logic.
* 
* The function picoquic_copy_stream_frames_for_retransmit will
* make repeated calls to picoquic_copy_single_stream_frame_for_retransmit,
* until the packet is full or all frames at the specified priority
* level have been copied.
*/
uint8_t* picoquic_copy_single_stream_frame_for_retransmit(picoquic_cnx_t* cnx, picoquic_packet_t* packet,
    uint8_t* bytes_next, uint8_t* bytes_max, int* more_data, int * packet_dequeued, int* is_pure_ack)
{
    /* Assume that the "data_repeat_frame" and "data_repeat_index are
    * properly initialized when the packet is placed in the queue */
    size_t last_frame = packet->data_repeat_frame;
    if (packet->data_repeat_frame < packet->length) {
        /* Copy the current stream frame. */
        uint8_t* data_byte = packet->bytes + packet->data_repeat_frame;
        if (*data_byte >= picoquic_frame_type_stream_range_min && *data_byte <= picoquic_frame_type_stream_range_max) {
            /* next frame is a stream data frame. Try to add its content */
            uint8_t* bytes_first = bytes_next;
            bytes_next = picoquic_copy_stream_frame_for_retransmit(cnx, packet, bytes_next, bytes_max);
            if (bytes_next != NULL && bytes_next > bytes_first) {
                /* added something */
                *is_pure_ack &= 0;
            }
        }
    }
    /* Adjust to the next stream data boundary */
    if (packet->data_repeat_frame < packet->length &&
        picoquic_queue_data_repeat_adjust(cnx, packet) != 0) {
        /* signal an error */
        bytes_next = NULL;
    }
    /* Check whether the packet is completely processed, and can be dequeued */
    if (packet->data_repeat_frame >= packet->length) {
        /* Nothing left in this pasket. It can be safely dequeued */
        picoquic_dequeue_data_repeat_packet(cnx, packet);
        *packet_dequeued = 1;
    }
    else if (packet->data_repeat_frame > last_frame) {
        /* There is another stream frame after this one.  Dequeue with
        * caution, then requeue */
        int was_queued = packet->is_queued_for_spurious_detection;
        packet->is_queued_for_spurious_detection = 1;
        picosplay_delete_hint(&cnx->queue_data_repeat_tree, &packet->queue_data_repeat_node);
        packet->is_queued_for_spurious_detection = was_queued;
        (void)picosplay_insert(&cnx->queue_data_repeat_tree, packet);
        packet->is_queued_for_data_repeat = 1;
        *more_data |= 1;
    }
    else {
        *more_data |= 1;
    }

    return (bytes_next);
}

/* try_again: nothing copied, but frames left the queue, so the next frame or a ready stream may go out. */
uint8_t* picoquic_copy_stream_frames_for_retransmit(picoquic_cnx_t* cnx, picoquic_path_t* path_x,
    uint8_t* bytes_next, uint8_t* bytes_max, uint64_t current_priority, int* more_data, int* is_pure_ack,
    int* try_again)
{
    int more_retransmit = 0;
    int packet_dequeued = 0;
    int is_queue_changed = 0;
    uint8_t* bytes_first = bytes_next;
    picoquic_packet_t* packet = NULL;
    do {
        packet_dequeued = 0;
        packet = picoquic_first_data_repeat_packet(cnx, path_x);
        if (packet == NULL) {
            break;
        } else if (packet->data_repeat_priority > current_priority) {
            more_retransmit = 1;
            break;
        }
        else {
            size_t last_frame = packet->data_repeat_frame;
            more_retransmit = 0;
            bytes_next = picoquic_copy_single_stream_frame_for_retransmit(cnx, packet,
                bytes_next, bytes_max, &more_retransmit, &packet_dequeued, is_pure_ack);
            /* A dequeued packet may be recycled: do not read it */
            is_queue_changed |= (packet_dequeued || packet->data_repeat_frame != last_frame);
        }
    } while (bytes_next != NULL && packet_dequeued /* bytes_first < bytes_next */ && bytes_next < bytes_max);

    /* The call to copy frame can fail if the data in memory is somehow corrupted,
    * which mainly happens if we are engaged in fuzzing. In that case, we 
    * need to generate an internal error, but also let the pointer to
    * a reasonable value */
    if (bytes_next == NULL) {
        (void)picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_INTERNAL_ERROR, 0, "data frame was fuzzed, cannot be resent");
        bytes_next = bytes_first;
    }
    else if (bytes_next == bytes_first && is_queue_changed) {
        *try_again = 1;
    }

    if (packet_dequeued) {
        more_retransmit = (picoquic_first_data_repeat_packet(cnx, path_x) != NULL);
    }

    *more_data |= more_retransmit;

    return bytes_next;
}


/*
 * Crypto HS frames
 */

int picoquic_is_tls_stream_ready(picoquic_cnx_t* cnx)
{
    int ret = 0;

    for (int epoch = 0; epoch < 4; epoch++) {
        picoquic_stream_head_t* stream = &cnx->tls_stream[epoch];

        if (stream->send_queue != NULL &&
            stream->send_queue->length > stream->send_queue->offset &&
            cnx->crypto_context[epoch].aead_encrypt != NULL) {
            ret = 1;
            break;
        }
    }

    return ret;
}

const uint8_t* picoquic_parse_crypto_hs_frame(const uint8_t* bytes,
    const uint8_t* bytes_max, uint64_t * offset, uint64_t * data_length,
    const uint8_t** data_bytes)
{
    if ((bytes = picoquic_frames_varint_decode(bytes + 1, bytes_max, offset)) != NULL &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, data_length)) != NULL)
    {
        *data_bytes = bytes;
        bytes = picoquic_frames_fixed_skip(bytes, bytes_max, *data_length);

    }
    return bytes;
}


const uint8_t* picoquic_decode_crypto_hs_frame(picoquic_cnx_t* cnx, const uint8_t* bytes,
    const uint8_t* bytes_max,
    picoquic_stream_data_node_t* received_data,
    int epoch)
{
    uint64_t offset;
    uint64_t data_length;
    const uint8_t* data_bytes;

    if ((bytes = picoquic_parse_crypto_hs_frame(bytes, bytes_max, &offset, &data_length, &data_bytes)) == NULL) {
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR, picoquic_frame_type_crypto_hs);
    } else {
        picoquic_stream_head_t* stream = &cnx->tls_stream[epoch];

        if (stream->consumed_offset < offset &&
            stream->consumed_offset + PICOQUIC_MAX_CRYPTO_BUFFER_GAP < offset + data_length) {
            picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_CRYPTO_BUFFER_EXCEEDED, picoquic_frame_type_crypto_hs);
            bytes = NULL;
        }
        else {
            int new_data_available;
            int ret = picoquic_queue_network_input(cnx->quic, &stream->stream_data_tree, stream->consumed_offset,
                offset, data_bytes, (size_t)data_length, picoquic_is_last_stream_frame(bytes, bytes_max),
                received_data, &new_data_available, NULL);

            if (ret != 0) {
                picoquic_connection_error(cnx, (int64_t)ret, picoquic_frame_type_crypto_hs);
                bytes = NULL;
            }
            else if (stream->stream_data_tree.size > 128) {
                /* The peer is sending lots of tiny packets, which is something attackers
                * would do. */
                ret = picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_INTERNAL_ERROR, picoquic_frame_type_crypto_hs);
            }
        }
    }

    return bytes;
}

static picoquic_stream_head_t* picoquic_crypto_stream_from_ptype(picoquic_cnx_t * cnx, picoquic_packet_type_enum p_type)
{
    picoquic_stream_head_t* stream = NULL;

    switch (p_type) {
    case picoquic_packet_initial:
        stream = &cnx->tls_stream[picoquic_epoch_initial];
        break;
    case picoquic_packet_0rtt_protected:
        stream = &cnx->tls_stream[picoquic_epoch_0rtt];
        break;
    case picoquic_packet_handshake:
        stream = &cnx->tls_stream[picoquic_epoch_handshake];
        break;
    case picoquic_packet_1rtt_protected:
        stream = &cnx->tls_stream[picoquic_epoch_1rtt];
        break;
    default:
        break;
    }

    return stream;
}

int picoquic_process_ack_of_crypto_frame(picoquic_cnx_t* cnx, const uint8_t* bytes,
    size_t bytes_size, picoquic_packet_type_enum p_type, size_t* consumed)
{
    int ret = 0;
    uint64_t offset = 0;
    uint64_t data_length = 0;
    const uint8_t* data_bytes = 0;
    const uint8_t* byte_zero = bytes;

    if ((bytes = picoquic_parse_crypto_hs_frame(bytes, bytes + bytes_size, &offset, &data_length, &data_bytes)) == NULL) {
        *consumed = bytes_size;
        ret = -1;
    }
    else {
        picoquic_stream_head_t* stream = picoquic_crypto_stream_from_ptype(cnx, p_type);
        *consumed = (bytes - byte_zero);

        if (stream != NULL) {
            (void)picoquic_update_sack_list(&stream->sack_list,
                offset, offset + data_length - 1, 0);
        }
    }

    return ret;
}

int picoquic_check_crypto_frame_needs_repeat(picoquic_cnx_t* cnx, const uint8_t* bytes,
    size_t bytes_size, picoquic_packet_type_enum p_type, int* no_need_to_repeat)
{
    int ret = 0;
    uint64_t offset = 0;
    uint64_t data_length = 0;
    const uint8_t* data_bytes = 0;

    if ((bytes = picoquic_parse_crypto_hs_frame(bytes, bytes + bytes_size, &offset, &data_length, &data_bytes)) == NULL) {
        *no_need_to_repeat = 1;
        ret = -1;
    }
    else {
        picoquic_stream_head_t* stream = picoquic_crypto_stream_from_ptype(cnx, p_type);

        if (stream == NULL) {
            /* Stream was deleted, probably already closed */
            *no_need_to_repeat = 1;
        }
        else {
            /* Check whether the ack was already received */
            *no_need_to_repeat = picoquic_check_sack_list(&stream->sack_list, offset, offset + data_length - 1);
        }
    }

    return ret;
}

uint8_t* picoquic_format_crypto_hs_frame(picoquic_stream_head_t* stream, uint8_t* bytes, uint8_t* bytes_max, int* more_data, int* is_pure_ack)
{
    uint8_t* bytes0 = bytes;

    if (stream->send_queue != NULL && stream->send_queue->length > stream->send_queue->offset) {
        /* Check that there is enough room for at least 2 content bytes */
        if ((bytes = picoquic_frames_uint8_encode(bytes, bytes_max, picoquic_frame_type_crypto_hs)) != NULL &&
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream->sent_offset)) != NULL) {
            /* As there is enough room, estimate the actual length, then encode the packet */
            size_t length = stream->send_queue->length - (size_t)stream->send_queue->offset;
            uint8_t* bytes_l;

            if (length > (uint64_t)(bytes_max - bytes)) {
                length = bytes_max - bytes;
            }

            if ((bytes_l = picoquic_frames_varint_encode(bytes, bytes_max, length)) == NULL) {
                *more_data = 1;
                bytes = bytes0;
            }
            else {
                if (length > (uint64_t)(bytes_max - bytes_l)) {
                    length = bytes_max - bytes_l;
                    bytes = picoquic_frames_varint_encode(bytes, bytes_max, length);
                }
                else {
                    bytes = bytes_l;
                }
                if (bytes != NULL && length > 0) {
                    memcpy(bytes, stream->send_queue->bytes + stream->send_queue->offset, length);
                    bytes += length;

                    stream->send_queue->offset += length;
                    if (stream->send_queue->offset >= stream->send_queue->length) {
                        picoquic_stream_queue_node_t* next = stream->send_queue->next_stream_data;
                        free(stream->send_queue->bytes);
                        free(stream->send_queue);
                        stream->send_queue = next;
                    }

                    stream->sent_offset += length;
                    *is_pure_ack = 0;
                }
            }
        }
        else {
            *more_data = 1;
            bytes = bytes0;
        }
    }

    return bytes;
}

/*
 * ACK Frames
 */

int picoquic_parse_ack_header(uint8_t const* bytes, size_t bytes_max,
    uint64_t* num_block, uint64_t* path_id,
    uint64_t* largest, uint64_t* ack_delay, size_t* consumed,
    uint8_t ack_delay_exponent)
{
    int ret = 0;
    size_t byte_index = picoquic_decode_varint_length(bytes[0]);
    size_t l_largest = 0;
    size_t l_delay = 0;
    size_t l_blocks = 0;
    size_t l_path_id = 0;
    int ack_delay_overflow = 0;

    if (path_id != NULL && bytes_max > byte_index) {
        l_path_id = picoquic_varint_decode(bytes + byte_index, bytes_max - byte_index, path_id);
        byte_index += l_path_id;
    }

    if (bytes_max > byte_index) {
        l_largest = picoquic_varint_decode(bytes + byte_index, bytes_max - byte_index, largest);
        byte_index += l_largest;
    }

    if (bytes_max > byte_index) {
        l_delay = picoquic_varint_decode(bytes + byte_index, bytes_max - byte_index, ack_delay);
        /* The decoded value can be up to 2^62-1 and the exponent up to 20. Check for overflow! */
        if (*ack_delay > (UINT64_MAX >> ack_delay_exponent)) {
            ack_delay_overflow = 1;
        }
        else {
            *ack_delay <<= ack_delay_exponent;
        }
        byte_index += l_delay;
    }

    if (bytes_max > byte_index) {
        l_blocks = picoquic_varint_decode(bytes + byte_index, bytes_max - byte_index, num_block);
        byte_index += l_blocks;
    }

    if (l_largest == 0 || l_delay == 0 || l_blocks == 0 || bytes_max < byte_index ||
        ack_delay_overflow || (path_id != NULL && l_path_id == 0)) {
        DBG_PRINTF("ack frame fixed header too large: first_byte=0x%02x, bytes_max=%" PRIst,
            bytes[0], bytes_max);
        byte_index = bytes_max;
        ret = -1;
    }

    *consumed = byte_index;
    return ret;
}

picoquic_packet_t* picoquic_check_spurious_retransmission(picoquic_cnx_t* cnx,
    picoquic_packet_context_enum pc, picoquic_packet_context_t * pkt_ctx,
    uint64_t start_of_range, uint64_t end_of_range, uint64_t current_time,
    picoquic_packet_t* p, picoquic_ack_frame_data_t* ack_data)
{
    while (p != NULL && p->sequence_number >= start_of_range) {
        picoquic_packet_t* should_delete = NULL;

        if ( p->sequence_number <= end_of_range) {

            uint64_t spurious_rtt = current_time - p->send_time;
            uint64_t reorder_delay = pkt_ctx->latest_time_acknowledged - p->send_time;
            uint64_t reorder_gap = pkt_ctx->highest_acknowledged - p->sequence_number;
            picoquic_path_t * old_path = p->send_path;

            /* If the packet contained an ACK frame, perform the ACK of ACK pruning logic.
             * Record stream data as acknowledged, signal datagram frames as acknowledged.
             */
            picoquic_process_ack_of_frames(cnx, p, 1);


            /* Update congestion control and statistics */
            if (picoquic_is_packet_after_cc_reset(p)) {
                old_path->nb_spurious++;
                /* If this was the
                 * packet that triggered a retransmit, reset the retransmit count */
                if (p->sequence_number >= picoquic_get_ack_number(cnx, old_path, pc)) {
                    picoquic_set_path_nb_retransmit(old_path, 0);
                }

                /* Record the updated delay and CC data in packet context
                 * TODO: verify that accounting for acked data at this point is correct.
                 */
                picoquic_record_ack_packet_data(ack_data, p);

                if (p->length + p->checksum_overhead > old_path->send_mtu) {
                    old_path->send_mtu = p->length + p->checksum_overhead;
                    if (old_path->send_mtu > old_path->send_mtu_max_tried) {
                        old_path->send_mtu_max_tried = old_path->send_mtu;
                    }
                    old_path->mtu_probe_sent = 0; 
                }

                if (spurious_rtt > old_path->max_spurious_rtt) {
                    old_path->max_spurious_rtt = spurious_rtt;
                }

                if (reorder_delay > old_path->max_reorder_delay) {
                    old_path->max_reorder_delay = reorder_delay;
                }

                if (reorder_gap > old_path->max_reorder_gap) {
                    old_path->max_reorder_gap = reorder_gap;
                }

                if (p->is_loss_bytes_counted) {
                    old_path->total_bytes_lost = (old_path->total_bytes_lost > p->length) ?
                        old_path->total_bytes_lost - p->length : 0;
                }

                if (cnx->congestion_alg != NULL && p->is_loss_notified) {
                    picoquic_per_ack_state_t ack_state = { 0 };
                    ack_state.pc = pc;
                    ack_state.lost_packet_number = p->sequence_number;
                    ack_state.is_timer_loss = p->is_timer_loss;
                    cnx->congestion_alg->alg_notify(cnx, old_path, picoquic_congestion_notification_spurious_repeat,
                       &ack_state, current_time);
                }
            }

            cnx->nb_spurious++;
            should_delete = p;
        }

        p = p->packet_next;

        if (should_delete != NULL) {
            picoquic_dequeue_retransmitted_packet(cnx, pkt_ctx, should_delete);
        }
    }

    return p;
}

/* Record the gap between two acked numbers, clipped to the previous highest ack, if it can hold two lost packets. */
void picoquic_record_ack_gap(picoquic_ack_frame_data_t* ack_data, uint64_t below, uint64_t above)
{
    if (ack_data->is_previous_set && ack_data->nb_gaps < PICOQUIC_ACK_GAPS_MAX) {
        uint64_t gap_below = (below < ack_data->previous_highest_acked) ? ack_data->previous_highest_acked : below;

        if (above > gap_below + 2) {
            picoquic_ack_gap_t* gap = &ack_data->gaps[ack_data->nb_gaps];
            memset(gap, 0, sizeof(picoquic_ack_gap_t));
            gap->below = gap_below;
            gap->above = above;
            ack_data->nb_gaps++;
        }
    }
}

/* Record a packet declared lost in the gap that holds it, if it is ack eliciting. */
void picoquic_record_lost_in_ack_gaps(picoquic_ack_frame_data_t* ack_data, picoquic_packet_t* lost_packet)
{
    int is_found = 0;

    for (int i = 0; !is_found && i < ack_data->nb_gaps; i++) {
        picoquic_ack_gap_t* gap = &ack_data->gaps[i];

        if (lost_packet->sequence_number > gap->below && lost_packet->sequence_number < gap->above) {
            is_found = 1;
            if (picoquic_is_packet_ack_eliciting(lost_packet)) {
                if (gap->nb_lost == 0 || lost_packet->send_time < gap->lost_first_sent_time) {
                    gap->lost_first_sent_time = lost_packet->send_time;
                }
                if (gap->nb_lost == 0 || lost_packet->send_time > gap->lost_last_sent_time) {
                    gap->lost_last_sent_time = lost_packet->send_time;
                }
                if (gap->nb_lost == 0 || lost_packet->sequence_number > gap->lost_highest) {
                    gap->lost_highest = lost_packet->sequence_number;
                }
                gap->nb_lost++;
            }
        }
    }
}

/* Record the packets of the gaps already declared lost, newest first as in the spurious check. */
static void picoquic_record_retransmitted_in_ack_gaps(picoquic_packet_context_t* pkt_ctx, picoquic_ack_frame_data_t* ack_data)
{
    picoquic_packet_t* p = pkt_ctx->retransmitted_newest;

    while (p != NULL && p->sequence_number > ack_data->previous_highest_acked) {
        picoquic_record_lost_in_ack_gaps(ack_data, p);
        p = p->packet_next;
    }
}

void picoquic_dequeue_old_retransmitted_packets(picoquic_cnx_t* cnx, picoquic_packet_context_t * pkt_ctx)
{
    picoquic_packet_t* p = pkt_ctx->retransmitted_oldest;

    if (p != NULL) {
        uint64_t oldest_possible = pkt_ctx->latest_time_acknowledged;

        if (oldest_possible > PICOQUIC_SPURIOUS_RETRANSMIT_DELAY_MAX) {
            oldest_possible -= PICOQUIC_SPURIOUS_RETRANSMIT_DELAY_MAX;

            while (p != NULL && p->send_time < oldest_possible) {
                picoquic_packet_t* should_delete = p;

                p = p->packet_previous;

                if (should_delete != NULL) {
                    picoquic_dequeue_retransmitted_packet(cnx, pkt_ctx, should_delete);
                }
            }
        }
    }
}

void picoquic_estimate_path_bandwidth(picoquic_cnx_t * cnx, picoquic_path_t* path_x, uint64_t send_time,
    uint64_t delivered_prior, uint64_t delivered_time_prior, uint64_t delivered_sent_prior,
    uint64_t delivery_time, int rs_is_path_limited)
{
    if (send_time >= path_x->delivered_sent_last) {
        if (path_x->delivered_time_last == 0) {
            /* No estimate yet, need to initialize the variables */
            path_x->delivered_last = path_x->delivered;
            path_x->delivered_time_last = delivery_time;
            path_x->delivered_sent_last = send_time;
        }
        else {
            uint64_t receive_interval = delivery_time - delivered_time_prior;

            if (receive_interval > PICOQUIC_BANDWIDTH_TIME_INTERVAL_MIN) {
                uint64_t delivered = path_x->delivered - delivered_prior;
                uint64_t send_interval = send_time - delivered_sent_prior;
                uint64_t bw_estimate;

                if (send_interval > receive_interval) {
                    receive_interval = send_interval;
                }

                bw_estimate = PICOQUIC_RATE_FROM_BYTES(delivered, receive_interval);

                path_x->bandwidth_estimate = bw_estimate;
                if (!rs_is_path_limited || bw_estimate > path_x->bandwidth_estimate) {
                    if (path_x == cnx->path[0]){
                        if (cnx->remote_parameters.min_ack_delay > 0) {
                            /* Compute the desired value of the ack frequency*/
                            uint64_t ack_gap;
                            uint64_t ack_delay_max;
                            picoquic_compute_ack_gap_and_delay(cnx, cnx->path[0]->rtt_min, cnx->remote_parameters.min_ack_delay,
                                bw_estimate, 1, &ack_gap, &ack_delay_max);
                            if (ack_gap != cnx->ack_gap_local) {
                                cnx->is_ack_frequency_updated = 1;
                            }
                        }
                    }
                }

                /* Bandwidth was estimated, update the references */
                path_x->delivered_last = path_x->delivered;
                path_x->delivered_time_last = delivery_time;
                path_x->delivered_sent_last = send_time;
                path_x->delivered_last_packet = delivered_prior;
                path_x->last_bw_estimate_path_limited = rs_is_path_limited;
                if (path_x->delivered_limited_index != 0 &&
                    path_x->delivered >= path_x->delivered_limited_index) {
                    path_x->delivered_limited_index = 0;
                }
                /* Statistics */
                if (bw_estimate > path_x->bandwidth_estimate_max) {
                    path_x->bandwidth_estimate_max = bw_estimate;
                }
            }
        }
    }
}

void picoquic_estimate_max_path_bandwidth(picoquic_path_t* path_x, uint64_t send_time,
    uint64_t delivery_time)
{
    /* Test whether there is enough time since the last max bandwidth estimate */
    if (send_time >= path_x->max_sample_sent_time) {
        if (path_x->max_sample_sent_time == 0) {
            /* No sample set yet, need to initialize the variables */
            path_x->max_sample_delivered = path_x->delivered;
            path_x->max_sample_acked_time = delivery_time;
            path_x->max_sample_sent_time = send_time;
        }
        else {
            /* Compute a max bandwidth estimate */
            uint64_t receive_interval = delivery_time - path_x->max_sample_acked_time;

            if (receive_interval > PICOQUIC_MAX_BANDWIDTH_TIME_INTERVAL_MIN) {
                uint64_t delivered = path_x->delivered - path_x->max_sample_delivered;
                uint64_t send_interval = send_time - path_x->max_sample_sent_time;
                uint64_t bw_estimate;

                if (send_interval > receive_interval) {
                    receive_interval = send_interval;
                }

                bw_estimate = PICOQUIC_RATE_FROM_BYTES(delivered, receive_interval);
                /* Retain if larger than previous estimate */
                if (bw_estimate > path_x->peak_bandwidth_estimate) {
                    path_x->peak_bandwidth_estimate = bw_estimate;
                }

                /* Change the reference point if estimate duration is long enough */
                path_x->max_sample_delivered = path_x->delivered;
                path_x->max_sample_acked_time = delivery_time;
                path_x->max_sample_sent_time = send_time;
            }
        }
    }
}

/* The frequency of our own ACKs is set locally if the peer did not send an ACK FREQUENCY frame,
 * and is not expected to send one. If both peers support the extension, wait for the peer's frame. */
int picoquic_is_ack_policy_local(picoquic_cnx_t* cnx)
{
    return (cnx->ack_frequency_sequence_remote == UINT64_MAX &&
        (cnx->local_parameters.min_ack_delay == 0 || cnx->remote_parameters.min_ack_delay == 0));
}

/* Compute the desired number of packets coalesce in a single ACK, and the ACK delay.
 * This will be used to compute the value sent to the peer in the ACK FREQUENCY frame,
 * using the bandwidth estimate computed from received ACKs (is_peer_request = 1).
 * If the frequency of our own ACKs is set locally, this will be computed
 * using the estimated received rate (is_peer_request = 0).
 * The computed value is only used if it is not overriden:
 * - For the Initial and Handshake contexts the gap is always 1.
 * - If "ack_after_fin" is set the gap is always 1.
 * - If packets are received out of order and the peer is sensitive, the gap is 1.
 */

static uint64_t picoquic_compute_packets_in_window(picoquic_cnx_t* cnx, uint64_t data_rate, int is_peer_request)
{
    uint64_t nb_packets = 0;

    if (is_peer_request) {
        nb_packets = ((cnx->path[0]->cwin) / cnx->path[0]->send_mtu);
        /* TODO: in the case of BBR, the number of packets in transit is not
         * a function of CWIN, but rather rtt estimate * bottleneck bandwidth.
         * The current formulation works, but we could be more precise.
         */
    }
    else {
        /* Estimate the number of packets in flight from datarate and RTT */
        uint64_t rtt_bytes_times_1000000 = data_rate * cnx->path[0]->smoothed_rtt;
        uint64_t rtt_packets_times_1000000 = rtt_bytes_times_1000000 / cnx->path[0]->send_mtu;
        nb_packets = (rtt_packets_times_1000000 + 999999) / 1000000;
    }
    if (nb_packets < 2) {
        nb_packets = 2;
    }
    return nb_packets;
}

static uint64_t picoquic_compute_ack_gap(picoquic_cnx_t* cnx, uint64_t data_rate, uint64_t nb_packets, int is_peer_request)
{
    uint64_t ack_gap;
    uint64_t ack_gap_min = 2;

    if (is_peer_request && !cnx->path[0]->is_ssthresh_initialized) {
        nb_packets /= 2;
    }
    if (cnx->path[0]->rtt_min < 4 * PICOQUIC_ACK_DELAY_MIN) {
        uint64_t mult = 4;
        if (cnx->path[0]->rtt_min > PICOQUIC_ACK_DELAY_MIN) {
            mult = ((uint64_t)(4 * PICOQUIC_ACK_DELAY_MIN)) / cnx->path[0] ->rtt_min;
        }
        nb_packets *= mult;
    }

    ack_gap = (nb_packets + 3) / 4;

    if (data_rate > PICOQUIC_BANDWIDTH_MEDIUM) {
        if (cnx->path[0]->rtt_min > PICOQUIC_TARGET_RENO_RTT) {
            ack_gap_min = 10;
        }
        else {
            ack_gap_min = 4;
        }
    }

    if (ack_gap < ack_gap_min) {
        ack_gap = ack_gap_min;
    }
    else if (ack_gap > 32) {
        if (cnx->is_multipath_enabled ||
            cnx->congestion_alg == NULL ||
            cnx->congestion_alg->congestion_algorithm_number == PICOQUIC_CC_ALGO_NUMBER_NEW_RENO ||
            cnx->congestion_alg->congestion_algorithm_number == PICOQUIC_CC_ALGO_NUMBER_FAST
            ) {
            /* TODO: better understand combination of ack delay and multipath! */
            ack_gap = 32;
        }
        else {
            ack_gap = 32 + ((nb_packets - 128) / 8);
            if (ack_gap > 64) {
                ack_gap = 64;
            }
        }
    }

    return ack_gap;
}

uint64_t picoquic_compute_ack_delay_max(picoquic_cnx_t* cnx, uint64_t rtt, uint64_t remote_min_ack_delay, int is_peer_request)
{
    uint64_t ack_delay_max = rtt / 4;

    if (!is_peer_request && !cnx->path[0]->is_ssthresh_initialized) {
        ack_delay_max /= 2;
    }

    if (ack_delay_max > PICOQUIC_ACK_DELAY_MAX) {
        ack_delay_max = PICOQUIC_ACK_DELAY_MAX;
    }

    if (ack_delay_max < remote_min_ack_delay) {
        ack_delay_max = remote_min_ack_delay;
    }

    return ack_delay_max;
}

void picoquic_compute_ack_gap_and_delay(picoquic_cnx_t* cnx, uint64_t rtt, uint64_t remote_min_ack_delay,
    uint64_t data_rate, int is_peer_request, uint64_t* ack_gap, uint64_t* ack_delay_max)
{
    uint64_t nb_packets = picoquic_compute_packets_in_window(cnx, data_rate, is_peer_request);

    *ack_delay_max = picoquic_compute_ack_delay_max(cnx, rtt, remote_min_ack_delay, is_peer_request);
    *ack_gap = picoquic_compute_ack_gap(cnx, data_rate, nb_packets, is_peer_request);

    if (2 * cnx->path[0]->smoothed_rtt > 3 * cnx->path[0]->rtt_min) {
        uint64_t return_data_rate = 0;

        /* This code kicks in when the smoothed RTT is larger than 1.5 times the RTT Min.
         * If that is the case, the default computation of ACK gap and ACK delay may
         * be wrong, and a more conservative computation is required.
         * This code assume that ACK gap and ACK delay are already computed using
         * the default algorithms.
         */
        if (is_peer_request) {
            return_data_rate = cnx->path[0]->receive_rate_max;
        }
        else {
            return_data_rate = cnx->path[0]->bandwidth_estimate;
        }

        if (nb_packets < 2) {
            nb_packets = 2;
        }
        if (return_data_rate > 0) {
            /* Estimate of ACK size = L2 + IPv6 + UDP + padded ACK */
            const uint64_t ack_size = 12 + 40 + 8 + 55;
            /* Estimate of ACK transmission time *in microseconds */
            uint64_t ack_transmission_time = (ack_size * 1000000) / return_data_rate;
            /* if ACK transmission time > ack delay, perform correction */
            if (ack_transmission_time > * ack_delay_max) {
                *ack_delay_max = ack_transmission_time;
                if (*ack_delay_max > PICOQUIC_ACK_DELAY_MAX) {
                    *ack_delay_max = PICOQUIC_ACK_DELAY_MAX;
                }
                /* The requested ack delay must never be lower than the
                 * min_ack_delay advertised by the peer. */
                if (*ack_delay_max < remote_min_ack_delay) {
                    *ack_delay_max = remote_min_ack_delay;
                }
            }
            /* if ack gap smaller than ack time fraction of CWIN, perform correction */
            uint64_t rtt_target = (cnx->path[0]->smoothed_rtt + cnx->path[0]->rtt_min) / 2;

            if (!cnx->path[0]->is_ssthresh_initialized) {
                nb_packets /= 2;
            }

            uint64_t nb_ack_per_rtt = (*ack_gap > 0) ? (nb_packets + *ack_gap - 1) / (*ack_gap):nb_packets;
            if (nb_ack_per_rtt * (*ack_delay_max) > rtt_target) {
                uint64_t nb_acks_max = cnx->path[0]->smoothed_rtt / (*ack_delay_max);
                if (nb_acks_max <= 1) {
                    *ack_gap = nb_packets;
                }
                else {
                    uint64_t ack_gap_min = (nb_packets + nb_acks_max - 1) / nb_acks_max;
                    if (*ack_gap < ack_gap_min) {
                        *ack_gap = ack_gap_min;
                    }
                }
            }
        }
    }
    if (cnx->path[0]->rtt_min < *ack_delay_max * 4 && *ack_gap > 32) {
        *ack_gap = 32;
    }
}

static int picoquic_is_ack_path_limited(picoquic_path_t* old_path, picoquic_packet_t* acked_packet)
{
    int is_path_limited = acked_packet->delivered_app_limited;

    if (!is_path_limited && old_path->delivered_limited_index != 0 &&
        old_path->delivered >= acked_packet->length) {
        uint64_t delivered_before_ack = old_path->delivered - acked_packet->length;

        is_path_limited = (delivered_before_ack < old_path->delivered_limited_index);
    }

    return is_path_limited;
}

void picoquic_record_ack_packet_data(picoquic_ack_frame_data_t* ack_data, picoquic_packet_t* acked_packet)
{
    /* Packets of a deleted path have no send path, and are not counted. */
    if (acked_packet->send_path != NULL && acked_packet->send_path == ack_data->acked_path) {
        int is_path_limited = picoquic_is_ack_path_limited(ack_data->acked_path, acked_packet);

        if (!ack_data->is_set) {
            ack_data->largest_sent_time = acked_packet->send_time;
            ack_data->delivered_prior = acked_packet->delivered_prior;
            ack_data->delivered_time_prior = acked_packet->delivered_time_prior;
            ack_data->delivered_sent_prior = acked_packet->delivered_sent_prior;
            ack_data->lost_prior = acked_packet->lost_prior;
            ack_data->inflight_prior = acked_packet->inflight_prior;
            ack_data->rs_is_path_limited = is_path_limited;
            ack_data->is_set = 1;
        }
        else if (is_path_limited) {
            ack_data->rs_is_path_limited = 1;
        }
        ack_data->data_acked += acked_packet->length;
        ack_data->nb_acked_after_reset++;
    }
}

/* RFC 9002 7.6.2: in one gap, two ack eliciting packets lost after the RTT was initialized, sent over more than the duration. */
int picoquic_is_persistent_congestion(picoquic_cnx_t* cnx, picoquic_ack_frame_data_t* ack_data, uint64_t* lost_packet_number)
{
    int ret = 0;
    picoquic_path_t* path_x = ack_data->acked_path;

    if (ack_data->nb_gaps > 0 && path_x->rtt_init_time != 0) {
        uint64_t rtt_var_term = 4 * path_x->rtt_variant;
        uint64_t duration;

        if (rtt_var_term < PICOQUIC_TIMER_GRANULARITY) {
            rtt_var_term = PICOQUIC_TIMER_GRANULARITY;
        }
        duration = PICOQUIC_PERSISTENT_CONGESTION_THRESHOLD *
            (path_x->smoothed_rtt + rtt_var_term + picoquic_peer_max_ack_delay(cnx));
        for (int i = 0; ret == 0 && i < ack_data->nb_gaps; i++) {
            picoquic_ack_gap_t* gap = &ack_data->gaps[i];

            if (gap->nb_lost >= 2 && gap->lost_first_sent_time > path_x->rtt_init_time &&
                gap->lost_last_sent_time > gap->lost_first_sent_time + duration) {
                ret = 1;
                /* A lost packet, so the CC compares a real loss with its recovery sequence. */
                *lost_packet_number = gap->lost_highest;
            }
        }
    }
    return ret;
}

/* Once an ACK frame is decoded, update the delays, losses and congestion control of the acked path. */
void picoquic_process_ack_frame_data(picoquic_cnx_t* cnx, int epoch, int pc, uint64_t current_time,
    uint64_t time_stamp, picoquic_ack_frame_data_t* ack_data)
{
    picoquic_path_t* acked_path = ack_data->acked_path;
    uint64_t lost_before_ack = acked_path->total_bytes_lost;
    uint64_t loss_ranges_before_ack = acked_path->nb_loss_ranges_found;
    uint64_t nb_bytes_newly_lost = 0;
    uint64_t persistent_lost_number = 0;

    if (ack_data->is_set) {
        picoquic_update_path_rtt(cnx, acked_path, epoch,
            ack_data->largest_sent_time, current_time, ack_data->ack_delay, time_stamp);

        picoquic_estimate_path_bandwidth(cnx, acked_path, ack_data->largest_sent_time,
            ack_data->delivered_prior, ack_data->delivered_time_prior, ack_data->delivered_sent_prior,
            (time_stamp == 0) ? current_time : time_stamp,
            ack_data->rs_is_path_limited);

        picoquic_estimate_max_path_bandwidth(acked_path, ack_data->largest_sent_time,
            (time_stamp == 0) ? current_time : time_stamp);
    }
    /* Also detect losses when the frame only acked packets sent before a CC reset */
    if ((ack_data->is_set || ack_data->is_new_ack) &&
        epoch == picoquic_epoch_1rtt && cnx->cnx_state >= picoquic_state_client_ready_start) {
        /* Losses are detected in the number space of the acked path. */
        picoquic_queue_retransmit_on_ack(cnx, acked_path, ack_data, current_time);
        nb_bytes_newly_lost = acked_path->total_bytes_lost - lost_before_ack;

        if (picoquic_is_persistent_congestion(cnx, ack_data, &persistent_lost_number)) {
            acked_path->nb_persistent_congestion++;
            if (cnx->congestion_alg != NULL) {
                picoquic_per_ack_state_t ack_state = { 0 };
                ack_state.pc = pc;
                ack_state.lost_packet_number = persistent_lost_number;
                cnx->congestion_alg->alg_notify(cnx, acked_path,
                    picoquic_congestion_notification_persistent_congestion,
                    &ack_state, current_time);
            }
        }
    }
    if (ack_data->is_set) {
        if (cnx->congestion_alg != NULL && acked_path->rtt_sample > 0) {
            picoquic_per_ack_state_t ack_state = { 0 };
            ack_state.pc = pc;
            ack_state.rtt_measurement = acked_path->rtt_sample;
            ack_state.send_delay = ack_data->largest_sent_time - ack_data->delivered_sent_prior;
            ack_state.one_way_delay = acked_path->one_way_delay_sample;
            ack_state.nb_bytes_acknowledged = ack_data->data_acked;
            ack_state.nb_bytes_newly_lost = nb_bytes_newly_lost;
            ack_state.nb_loss_ranges_newly_lost = acked_path->nb_loss_ranges_found - loss_ranges_before_ack;
            if (cnx->cnx_state == picoquic_state_ready) {
                /* Spurious loss corrections can bring total_bytes_lost below lost_prior. */
                ack_state.nb_bytes_lost_since_packet_sent = (acked_path->total_bytes_lost > ack_data->lost_prior) ?
                    acked_path->total_bytes_lost - ack_data->lost_prior : 0;
            }
            else {
                /* the count of lost bytes is very unreliable before the handshake completes.
                * for example, if the RTT is high, it includes initial packets declared lost,
                * although the loss is declaration is spurious. These extra losses can throw
                * the CC algorithm off track. Hence the need to be conservative.
                 */
                ack_state.nb_bytes_lost_since_packet_sent = nb_bytes_newly_lost;
            }
            ack_state.nb_bytes_delivered_since_packet_sent = acked_path->delivered - ack_data->delivered_prior;
            ack_state.inflight_prior = ack_data->inflight_prior;
            ack_state.is_app_limited = ack_data->rs_is_path_limited;
            /* CWIN limited at any time since the acked packet was sent, i.e., in the last round trip. */
            ack_state.is_cwnd_limited = (acked_path->last_cwin_blocked_time >= ack_data->largest_sent_time);
            acked_path->is_lost_feedback_notified = 0;
            cnx->congestion_alg->alg_notify(cnx, acked_path,
                picoquic_congestion_notification_acknowledgement,
                &ack_state, current_time);
        }
    }
}

static picoquic_packet_t* picoquic_find_acked_packet(picoquic_packet_context_t* pkt_ctx,
    uint64_t largest, uint64_t current_time, int* is_new_ack)
{
    picoquic_packet_t* packet = pkt_ctx->pending_first;

    /* Check whether this is a new acknowledgement */
    if (largest > pkt_ctx->highest_acknowledged || pkt_ctx->highest_acknowledged == UINT64_MAX) {

        pkt_ctx->highest_acknowledged = largest;
        pkt_ctx->highest_acknowledged_time = current_time;
        *is_new_ack = 1;

        while (packet != NULL && packet->packet_next != NULL && packet->sequence_number < largest) {
            packet = packet->packet_next;
        }
    }

    return packet;
}

static int picoquic_process_ack_of_ack_body(
    picoquic_sack_list_t* sack_list, uint64_t largest, uint64_t num_block,
    uint8_t* bytes, size_t bytes_max, size_t* consumed, int is_ecn)
{
    int ret = 0;
    size_t byte_index = *consumed;
    picoquic_sack_item_t* previous_sack_item = NULL;

    /* Process each successive range */

    while (1) {
        uint64_t range;
        size_t l_range;
        uint64_t block_to_block;

        if (byte_index >= bytes_max) {
            ret = -1;
            break;
        }

        l_range = picoquic_varint_decode(bytes + byte_index, bytes_max - byte_index, &range);
        if (l_range == 0) {
            byte_index = bytes_max;
            ret = -1;
            break;
        }
        else {
            byte_index += l_range;
        }

        range++;
        if (largest + 1 < range) {
            DBG_PRINTF("ack range error: largest=%" PRIx64 ", range=%" PRIx64, largest, range);
            ret = -1;
            break;
        }

        if (range > 0) {
            previous_sack_item = picoquic_process_ack_of_ack_range(sack_list, previous_sack_item, largest + 1 - range, largest);
        }

        if (num_block-- == 0)
            break;

        /* Skip the gap */

        if (byte_index >= bytes_max) {
            ret = -1;
            break;
        }
        else {
            size_t l_gap = picoquic_varint_decode(bytes + byte_index, bytes_max - byte_index, &block_to_block);
            if (l_gap == 0) {
                byte_index = bytes_max;
                ret = -1;
                break;
            }
            else {
                byte_index += l_gap;
                block_to_block += 1; /* Add 1, since there are never 0 gaps -- see spec. */
                block_to_block += range;
            }
        }

        if (largest < block_to_block) {
            DBG_PRINTF("ack gap error: largest=%" PRIx64 ", range=%" PRIx64 ", gap=%" PRIu64,
                largest, range, block_to_block - range);
            ret = -1;
            break;
        }

        largest -= block_to_block;
    }

    if (ret == 0 && is_ecn) {
        if (byte_index >= bytes_max) {
            ret = -1;
        }
        else {
            for (int ecnx = 0; ecnx < 3; ecnx++) {
                uint64_t ecn;
                size_t l_ecn = picoquic_varint_decode(bytes + byte_index, bytes_max - byte_index, &ecn);
                if (l_ecn == 0) {
                    byte_index = bytes_max;
                    ret = -1;
                    break;
                }
                else {
                    byte_index += l_ecn;
                }
            }
        }
    }

    *consumed = byte_index;

    return ret;
}

int picoquic_process_ack_of_ack_frame(
    picoquic_sack_list_t* sack_list, uint8_t* bytes, size_t bytes_max, size_t* consumed, int is_ecn)
{
    int ret;
    uint64_t largest;
    uint64_t ack_delay;
    uint64_t num_block;

    ret = picoquic_parse_ack_header(bytes, bytes_max, &num_block, NULL, &largest, &ack_delay, consumed, 0);

    if (ret == 0) {
        ret = picoquic_process_ack_of_ack_body(sack_list, largest, num_block, bytes, bytes_max, consumed, is_ecn);
    }

    return ret;
}

/* Forward declaration of skip frame function */
static const uint8_t* picoquic_skip_ack_frame_maybe_ecn(const uint8_t* bytes, const uint8_t* bytes_max, int is_ecn, int has_path);

/* For PATH_ACK frame, ACK of ACK needs to retrieve the ACK context associated with the path */
int picoquic_process_ack_of_path_ack_frame(
    picoquic_cnx_t * cnx, uint8_t* bytes, size_t bytes_max, size_t* consumed, int is_ecn)
{
    int ret;
    uint64_t largest;
    uint64_t ack_delay;
    uint64_t num_block;
    uint64_t path_id = 0;

    ret = picoquic_parse_ack_header(bytes, bytes_max, &num_block, &path_id, &largest, &ack_delay, consumed, 0);

    if (ret == 0) {
        picoquic_ack_context_t* ack_ctx = NULL;
        if (cnx->is_multipath_enabled) {
            int path_index = picoquic_find_path_by_unique_id(cnx, path_id);
            if (path_index >= 0) {
                ack_ctx = &cnx->path[path_index]->ack_ctx;
            }
        }

        if (ack_ctx == NULL) {
            /* skip ack frame */
            const uint8_t* bytes_next = picoquic_skip_ack_frame_maybe_ecn(bytes, bytes + bytes_max, is_ecn, 1);
            if (bytes_next == NULL) {
                ret = -1;
                *consumed = bytes_max;
            }
            else {
                *consumed = bytes_next - bytes;
            }
        }
        else {
            ret = picoquic_process_ack_of_ack_body(&ack_ctx->sack_list, largest, num_block, bytes, bytes_max, consumed, is_ecn);
        }
    }

    return ret;
}

int picoquic_check_frame_needs_repeat(picoquic_cnx_t* cnx, const uint8_t* bytes,
    size_t bytes_max, picoquic_packet_type_enum p_type, 
    int* no_need_to_repeat, int* do_not_detect_spurious, int *is_preemptive_needed)
{
    int ret = 0;
    int fin;
    size_t data_length;
    uint64_t stream_id;
    uint64_t offset;
    uint64_t maxdata;
    uint64_t max_stream_rank;
    picoquic_stream_head_t* stream = NULL;
    size_t consumed = 0;

    *no_need_to_repeat = 0;

    if (PICOQUIC_IN_RANGE(bytes[0], picoquic_frame_type_stream_range_min, picoquic_frame_type_stream_range_max)) {
        ret = picoquic_parse_stream_header(bytes, bytes_max,
            &stream_id, &offset, &data_length, &fin, &consumed);

        if (ret == 0) {
            stream = picoquic_find_stream(cnx, stream_id);
            if (stream == NULL) {
                /* the stream was destroyed. That only happens if it was fully acked. */
                *no_need_to_repeat = 1;
            }
            else {
                if (stream->reset_sent && offset > stream->reliable_size) {
                    *no_need_to_repeat = 1;
                }
                else {
                    /* Check whether the ack was already received */
                    *no_need_to_repeat = picoquic_check_sack_list(&stream->sack_list, offset, offset + data_length - ((fin) ? 0 : 1));
                }

                if (is_preemptive_needed != NULL && stream->fin_sent) {
                    *is_preemptive_needed |= 1;
                }
            }
        }
    }
    else {
        const uint8_t* p_last_byte = bytes + bytes_max;
        switch (bytes[0]) {
        case picoquic_frame_type_max_data:
            if ((bytes = picoquic_decode_single_varint_frame(bytes, p_last_byte, &maxdata)) == NULL) {
                /* Malformed frame, do not retransmit */
                *no_need_to_repeat = 1;
            }
            else if (maxdata < cnx->maxdata_local || maxdata <= cnx->maxdata_local_acked) {
                /* already updated or already acknowledged */
                *no_need_to_repeat = 1;
            }
            break;
        case picoquic_frame_type_max_stream_data:
            if ((bytes = picoquic_frames_varint_decode(bytes + 1, p_last_byte, &stream_id)) == NULL ||
                (bytes = picoquic_frames_varint_decode(bytes, p_last_byte, &maxdata)) == NULL) {
                /* Malformed frame, do not retransmit */
                *no_need_to_repeat = 1;
            }
            else if ((stream = picoquic_find_stream(cnx, stream_id)) == NULL) {
                /* No such stream do not retransmit */
                *no_need_to_repeat = 1;
            }
            else if (stream->fin_received || stream->reset_received || stream->stop_sending_sent) {
                /* Stream stopped, no need to increase the window */
                *no_need_to_repeat = 1;
            }
            else if (maxdata < stream->maxdata_local || maxdata <= stream->maxdata_local_acked) {
                /* Stream max data already increased or acked */
                *no_need_to_repeat = 1;
            }
            break;
        case picoquic_frame_type_max_streams_bidir:
        case picoquic_frame_type_max_streams_unidir:
            ret = picoquic_check_max_streams_frame_needs_repeat(cnx, bytes, p_last_byte, no_need_to_repeat);
            break;
        case picoquic_frame_type_data_blocked:
            if ((bytes = picoquic_decode_single_varint_frame(bytes, p_last_byte, &maxdata)) == NULL) {
                /* Malformed frame, do not retransmit */
                *no_need_to_repeat = 1;
            }
            else if (maxdata < cnx->maxdata_remote) {
                /* already updated */
                *no_need_to_repeat = 1;
            }
            else {
                /* Only repeat if the sent flag is still there */
                *no_need_to_repeat = !cnx->sent_blocked_frame;
            }
            break;
        case picoquic_frame_type_streams_blocked_bidir:
            if ((bytes = picoquic_frames_varint_decode(bytes + 1, p_last_byte, &max_stream_rank)) == NULL) {
                /* Malformed frame, do not retransmit */
                *no_need_to_repeat = 1;
            }
            else if (cnx->max_streams_bidir_remote > max_stream_rank) {
                /* Streams bidir already increased */
                *no_need_to_repeat = 1;
            }
            else {
                /* Only repeat if the sent flag is still there */
                *no_need_to_repeat = !cnx->stream_blocked_bidir_sent;
            }
            break;
        case picoquic_frame_type_streams_blocked_unidir:
            if ((bytes = picoquic_frames_varint_decode(bytes + 1, p_last_byte, &max_stream_rank)) == NULL) {
                /* Malformed frame, do not retransmit */
                *no_need_to_repeat = 1;
            }
            else if (cnx->max_streams_unidir_remote > max_stream_rank) {
                /* Streams unidir already increased */
                *no_need_to_repeat = 1;
            }
            else {
                /* Only repeat if the sent flag is still there */
                *no_need_to_repeat = !cnx->stream_blocked_unidir_sent;
            }
            break;
        case picoquic_frame_type_stream_data_blocked:
            if ((bytes = picoquic_frames_varint_decode(bytes + 1, p_last_byte, &stream_id)) == NULL ||
                (bytes = picoquic_frames_varint_decode(bytes, p_last_byte, &maxdata)) == NULL) {
                /* Malformed frame, do not retransmit */
                *no_need_to_repeat = 1;
            }
            else if ((stream = picoquic_find_stream(cnx, stream_id)) == NULL) {
                /* No such stream do not retransmit */
                *no_need_to_repeat = 1;
            }
            else if (stream->fin_requested || stream->fin_sent || stream->reset_sent) {
                /* Stream stopped, no need to increase the window */
                *no_need_to_repeat = 1;
            }
            else if (maxdata < stream->maxdata_remote || !stream->stream_data_blocked_sent) {
                /* Stream max data already increased */
                *no_need_to_repeat = 1;
            }
            break;
        case picoquic_frame_type_path_challenge:
            /* Path challenge repeat follows its own logic. */
            *no_need_to_repeat = 1;
            break;
        case picoquic_frame_type_path_response:
            /* On the client side, challenge responses generally ought to be repeated in order to maximise
             * chances of handshake success. However, doing so on the server side may create a "blowback"
             * in case of attacks, if the initial challenge was set from an unreachable address, or if the
             * source address of the path challenge was forged.
             * If the node has sent several path responses, only the last one ought to be repeated.
             * If the path on which the response was sent is abandoned, there is no need to repeat
             * this frame. If the path is validated, then the response should always be repeated.
             */
            *no_need_to_repeat = picoquic_should_repeat_path_response_frame(cnx, bytes, bytes_max);
            break;
        case picoquic_frame_type_datagram:
        case picoquic_frame_type_datagram_l:
            /* Datagrams are never repeated. */
            *no_need_to_repeat = 1;
            *do_not_detect_spurious = 0;
            break;
        case picoquic_frame_type_handshake_done:
            /* No need to retransmit if one was previously acked */
            if (cnx->is_handshake_done_acked) {
                *no_need_to_repeat = 1;
            }
            break;
        case picoquic_frame_type_new_token:
            /* No need to retransmit if one was previously acked */
            if (cnx->is_new_token_acked) {
                *no_need_to_repeat = 1;
            }
            break;
        case picoquic_frame_type_crypto_hs:
            ret = picoquic_check_crypto_frame_needs_repeat(cnx, bytes, bytes_max, p_type, no_need_to_repeat);
            break;
        case picoquic_frame_type_new_connection_id:
            ret = picoquic_check_new_cid_needs_repeat(cnx, bytes, bytes_max, 0, no_need_to_repeat);
            break;
        case picoquic_frame_type_retire_connection_id:
            ret = picoquic_check_retire_connection_id_needs_repeat(cnx, bytes, bytes_max, no_need_to_repeat, 0);
            break;
        case picoquic_frame_type_reset_stream:
            ret = picoquic_check_reset_stream_needs_repeat(cnx, bytes, bytes_max, no_need_to_repeat);
            break;
        case picoquic_frame_type_stop_sending:
            ret = picoquic_check_stop_sending_needs_repeat(cnx, bytes, bytes_max, no_need_to_repeat);
            break;
        case picoquic_frame_type_reset_stream_at:
            ret = picoquic_check_reset_stream_at_needs_repeat(cnx, bytes, bytes_max, no_need_to_repeat);
            break;
        default: {
            uint64_t frame_id64;
            const uint8_t* type_bytes = bytes;
            const uint8_t* p_bytes_max = bytes + bytes_max;
            *no_need_to_repeat = 0;
            if ((bytes = picoquic_frames_varint_decode(bytes, p_bytes_max, &frame_id64)) != NULL) {
                switch (frame_id64) {
                case picoquic_frame_type_ack_frequency: {
                    uint64_t seq;
                    uint64_t packets;
                    uint64_t microsec;
                    uint8_t ignore_order;
                    uint64_t reordering_threshold;

                    if ((bytes = picoquic_parse_ack_frequency_frame(bytes, p_bytes_max,
                        &seq, &packets, &microsec, &ignore_order, &reordering_threshold)) == NULL) {
                        ret = -1;
                    } else if (seq != cnx->ack_frequency_sequence_local) {
                        /* Only repeat the last frame sent, older ones are obsolete */
                        *no_need_to_repeat = 1;
                    }
                    break;
                }
                case picoquic_frame_type_immediate_ack:
                    *no_need_to_repeat = 0;
                    break;
                case picoquic_frame_type_path_ack:
                case picoquic_frame_type_path_ack_ecn:
                case picoquic_frame_type_time_stamp:
                    *no_need_to_repeat = 1;
                    break;
                case picoquic_frame_type_path_abandon:
                    (void)picoquic_path_abandon_frame_needs_repeat(cnx, bytes,
                        p_bytes_max, no_need_to_repeat);
                    break;
                case picoquic_frame_type_path_backup:
                case picoquic_frame_type_path_available:
                    (void)picoquic_path_available_or_backup_frame_need_repeat(cnx, bytes,
                        p_bytes_max, no_need_to_repeat);
                    break;
                case picoquic_frame_type_max_path_id:
                    (void)picoquic_max_path_id_frame_needs_repeat(cnx, bytes,
                        p_bytes_max, no_need_to_repeat);
                    break;
                case picoquic_frame_type_paths_blocked:
                    (void)picoquic_paths_blocked_frame_needs_repeat(cnx, bytes,
                        p_bytes_max, no_need_to_repeat);
                    break;
                case picoquic_frame_type_path_cid_blocked:
                    (void)picoquic_path_cid_blocked_frame_needs_repeat(cnx, bytes,
                        p_bytes_max, no_need_to_repeat);
                    break;
                case picoquic_frame_type_path_new_connection_id:
                    ret = picoquic_check_new_cid_needs_repeat(cnx, type_bytes, bytes_max, 1, no_need_to_repeat);
                    break;
                case picoquic_frame_type_path_retire_connection_id:
                    ret = picoquic_check_retire_connection_id_needs_repeat(cnx, type_bytes, bytes_max, no_need_to_repeat, 1);
                    break;
                case picoquic_frame_type_observed_address_v4:
                case picoquic_frame_type_observed_address_v6:
                    /* Repeated by picoquic_prepare_observed_address_frame on the path the address belongs to */
                   *no_need_to_repeat = 1;
                   *do_not_detect_spurious = 0;
                    break;
                default:
                    *no_need_to_repeat = 0;
                    break;
                }
            }
            break;
        }
        }
    }

    return ret;
}

int picoquic_process_ack_of_stream_frame(picoquic_cnx_t* cnx, uint8_t* bytes,
    size_t bytes_max, size_t* consumed)
{
    int ret;
    int fin;
    size_t data_length;
    uint64_t stream_id;
    uint64_t offset;
    picoquic_stream_head_t* stream = NULL;

    /* skip stream frame */
    ret = picoquic_parse_stream_header(bytes, bytes_max,
        &stream_id, &offset, &data_length, &fin, consumed);

    if (ret == 0) {
        *consumed += data_length;

        /* record the ack range for the stream */
        stream = picoquic_find_stream(cnx, stream_id);
        if (stream != NULL) {
            (void)picoquic_update_sack_list(&stream->sack_list,
                offset, offset + data_length - ((fin) ? 0 : 1), 0);

            picoquic_delete_stream_if_closed(cnx, stream);
        }
    }

    return ret;
}

/* If the packet contained an ACK frame, perform the ACK of ACK pruning logic.
 * Record stream data as acknowledged, signal datagram frames as acknowledged.
 */
void picoquic_process_ack_of_frames(picoquic_cnx_t* cnx, picoquic_packet_t* p, 
    int is_spurious)
{
    int ret = 0;
    size_t byte_index;
    int frame_is_pure_ack = 0;
    size_t frame_length = 0;

    if (p->ptype == picoquic_packet_0rtt_protected) {
        cnx->nb_zero_rtt_acked++;
    }

    byte_index = p->offset;

    while (ret == 0 && byte_index < p->length) {
        uint64_t ftype = p->bytes[byte_index];

        if (PICOQUIC_IN_RANGE(ftype, picoquic_frame_type_stream_range_min, picoquic_frame_type_stream_range_max)) {
            ret = picoquic_process_ack_of_stream_frame(cnx, &p->bytes[byte_index], p->length - byte_index, &frame_length);
            byte_index += frame_length;
            if (p->send_path != NULL) {
                if (p->send_time > p->send_path->last_time_acked_data_frame_sent) {
                    p->send_path->last_time_acked_data_frame_sent = p->send_time;
                }
            }
        }
        else if (ftype == picoquic_frame_type_ack || ftype == picoquic_frame_type_ack_ecn) {
                ret = picoquic_process_ack_of_ack_frame(&cnx->ack_ctx[p->pc].sack_list,
                    &p->bytes[byte_index], p->length - byte_index, &frame_length, ftype&1);
                byte_index += frame_length;
        }
        else {
            switch (ftype) {
            case picoquic_frame_type_path_ack:
                ret = picoquic_process_ack_of_path_ack_frame(cnx, &p->bytes[byte_index], p->length - byte_index, &frame_length, 0);
                byte_index += frame_length;
                break;
            case picoquic_frame_type_path_ack_ecn:
                ret = picoquic_process_ack_of_path_ack_frame(cnx, &p->bytes[byte_index], p->length - byte_index, &frame_length, 1);
                byte_index += frame_length;
                break;
            case picoquic_frame_type_handshake_done:
                cnx->is_handshake_done_acked = 1;
                byte_index += 1;
                break;
            case picoquic_frame_type_new_connection_id:
                ret = picoquic_process_ack_of_new_cid_frame(cnx, &p->bytes[byte_index], p->length - byte_index, 0, &frame_length);
                byte_index += frame_length;
                break;
            case picoquic_frame_type_retire_connection_id:
                ret = picoquic_process_ack_of_retire_connection_id_frame(cnx, &p->bytes[byte_index], p->length - byte_index, &frame_length, 0);
                byte_index += frame_length;
                break;
            case picoquic_frame_type_crypto_hs:
                ret = picoquic_process_ack_of_crypto_frame(cnx, &p->bytes[byte_index], p->length - byte_index, p->ptype, &frame_length);
                byte_index += frame_length;
                break;
            case picoquic_frame_type_new_token:
                ret = picoquic_skip_frame(&p->bytes[byte_index],
                    p->length - byte_index, &frame_length, &frame_is_pure_ack);
                byte_index += frame_length;
                cnx->is_new_token_acked = 1;
                break;
            case picoquic_frame_type_max_data:
                ret = picoquic_process_ack_of_max_data_frame(cnx, &p->bytes[byte_index], p->length - byte_index, &frame_length);
                byte_index += frame_length;
                break;
            case picoquic_frame_type_max_stream_data:
                ret = picoquic_process_ack_of_max_stream_data_frame(cnx, &p->bytes[byte_index], p->length - byte_index, &frame_length);
                byte_index += frame_length;
                break;
            case picoquic_frame_type_max_streams_bidir:
            case picoquic_frame_type_max_streams_unidir:
                ret = picoquic_process_ack_of_max_streams_frame(cnx, &p->bytes[byte_index], p->length - byte_index, &frame_length);
                byte_index += frame_length;
                break;
            case picoquic_frame_type_reset_stream:
                ret = picoquic_process_ack_of_reset_stream_frame(cnx, &p->bytes[byte_index], p->length - byte_index, &frame_length);
                byte_index += frame_length;
                break;
            case picoquic_frame_type_reset_stream_at:
                ret = picoquic_process_ack_of_reset_stream_at_frame(cnx, &p->bytes[byte_index], p->length - byte_index, &frame_length);
                byte_index += frame_length;
                break;
            default:
                if (PICOQUIC_IN_RANGE(ftype, picoquic_frame_type_datagram, picoquic_frame_type_datagram_l)) {
                    uint8_t frame_id;
                    uint64_t content_length;
                    uint8_t* content_bytes;

                    if (p->send_path != NULL && p->send_time > p->send_path->last_time_acked_data_frame_sent) {
                        p->send_path->last_time_acked_data_frame_sent = p->send_time;
                    }
                    /* Parse and skip type and length */
                    content_bytes = picoquic_decode_datagram_frame_header(&p->bytes[byte_index], &p->bytes[p->length],
                        &frame_id, &content_length);

                    if ((cnx->callback_fn)(cnx, p->send_time, content_bytes, (size_t)content_length,
                        (is_spurious) ? picoquic_callback_datagram_spurious : picoquic_callback_datagram_acked,
                        cnx->callback_ctx, NULL) != 0) {
                        /* Close the connection, but process the frames that remain in the packet */
                        (void)picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_INTERNAL_ERROR,
                            picoquic_frame_type_datagram, (is_spurious) ? "Datagram spurious callback failed." : "Datagram acked callback failed.");
                    }
                    ret = picoquic_skip_frame(&p->bytes[byte_index],
                        p->length - byte_index, &frame_length, &frame_is_pure_ack);
                    byte_index += frame_length;
                    break;
                }
                else {
                    size_t l_ftype = picoquic_varint_decode(&p->bytes[byte_index], p->length - byte_index, &ftype);
                    if (l_ftype == 0) {
                        byte_index = p->length;
                        ret = PICOQUIC_ERROR_INVALID_FRAME;
                        break;
                    }
                    switch (ftype) {
                    case picoquic_frame_type_path_new_connection_id:
                        ret = picoquic_process_ack_of_new_cid_frame(cnx, &p->bytes[byte_index], p->length - byte_index, 1, &frame_length);
                        byte_index += frame_length;
                        break;
                    case picoquic_frame_type_path_retire_connection_id:
                        ret = picoquic_process_ack_of_retire_connection_id_frame(cnx, &p->bytes[byte_index], p->length - byte_index, &frame_length, 1);
                        byte_index += frame_length;
                        break;
                    case picoquic_frame_type_ack_frequency:
                        ret = picoquic_process_ack_of_ack_frequency_frame(cnx, &p->bytes[byte_index], p->length - byte_index, &frame_length);
                        byte_index += frame_length;
                        break;
                    case picoquic_frame_type_max_path_id:
                        ret = picoquic_process_ack_of_max_path_id_frame(cnx, &p->bytes[byte_index], p->length - byte_index, &frame_length);
                        byte_index += frame_length;
                        break;
                    case picoquic_frame_type_paths_blocked:
                        ret = picoquic_process_ack_of_paths_blocked_frame(cnx, &p->bytes[byte_index], p->length - byte_index, &frame_length);
                        byte_index += frame_length;
                        break;
                    case picoquic_frame_type_path_cid_blocked:
                        ret = picoquic_process_ack_of_path_cid_blocked_frame(cnx, &p->bytes[byte_index], p->length - byte_index, &frame_length);
                        byte_index += frame_length;
                        break;
                    case picoquic_frame_type_path_abandon:
                        ret = picoquic_process_ack_of_path_abandon_frame(cnx, &p->bytes[byte_index], p->length - byte_index, &frame_length);
                        byte_index += frame_length;
                        break;
                    case picoquic_frame_type_observed_address_v4:
                    case picoquic_frame_type_observed_address_v6:
                        ret = picoquic_process_ack_of_observed_address_frame(p->send_path, &p->bytes[byte_index], p->length - byte_index, ftype, l_ftype, &frame_length);
                        byte_index += frame_length;
                        break;
                    default:
                        ret = picoquic_skip_frame(&p->bytes[byte_index],
                            p->length - byte_index, &frame_length, &frame_is_pure_ack);
                        byte_index += frame_length;
                        break;
                    }
                }
            }

        }
    }
}

static int picoquic_process_ack_range(
    picoquic_cnx_t* cnx, picoquic_packet_context_enum pc, picoquic_packet_context_t * pkt_ctx,
    uint64_t highest, uint64_t range, picoquic_packet_t** ppacket,
    uint64_t current_time, picoquic_ack_frame_data_t* ack_data)
{
    picoquic_packet_t* p = *ppacket;
    int ret = 0;

    /* Compare the range to the retransmit queue */
    while (p != NULL && range > 0) {
        if (p->sequence_number > highest) {
            p = p->packet_previous;
        } else {
            if (p->sequence_number == highest) {
                picoquic_packet_t* next = p->packet_previous;
                picoquic_path_t * old_path = p->send_path;

                if (p->is_ack_trap) {
                    ret = picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION, picoquic_frame_type_ack);
                    break;
                }

                if (picoquic_is_packet_after_cc_reset(p)) {
                    old_path->delivered += p->length;
                    /* Track timer for the packet */
                    if (p->sequence_number >= picoquic_get_ack_number(cnx, old_path, pc)) {
                        picoquic_set_path_nb_retransmit(old_path, 0);
                    }

                    picoquic_record_ack_packet_data(ack_data, p);
                    /* If packet is larger than the current MTU, update the MTU */
                    if ((p->length + p->checksum_overhead) == old_path->send_mtu) {
                        old_path->nb_mtu_losses = 0;
                    } else if ((p->length + p->checksum_overhead) > old_path->send_mtu) {
                        old_path->send_mtu = p->length + p->checksum_overhead;
                        old_path->mtu_probe_sent = 0;
                    }
                }
                else if (old_path != NULL && old_path == ack_data->acked_path) {
                    ack_data->nb_acked_before_reset++;
                }

                /* If the packet contained an ACK frame, perform the ACK of ACK pruning logic.
                 * Record stream data as acknowledged, signal datagram frames as acknowledged.
                 */
                picoquic_process_ack_of_frames(cnx, p, 0);

                /* Keep track of reception of ACK of 1RTT data */
                if (p->ptype == picoquic_packet_1rtt_protected &&
                    (cnx->cnx_state == picoquic_state_client_ready_start ||
                        cnx->cnx_state == picoquic_state_server_false_start)) {
                    /* Transition to client ready state.
                     * The handshake is complete, all the handshake packets are implicitly acknowledged */
                    picoquic_ready_state_transition(cnx, current_time);
                }
                (void)picoquic_dequeue_retransmit_packet(cnx, pkt_ctx, p, 1, 0);
                p = next;
            }

            range--;
            highest--;
        }
    }

    *ppacket = p;
    return ret;
}

const uint8_t* picoquic_decode_ack_frame(picoquic_cnx_t* cnx, const uint8_t* bytes,
    const uint8_t* bytes_max, uint64_t current_time, int epoch, int is_ecn, int has_path_id, picoquic_packet_data_t* packet_data)
{
    uint64_t path_id = 0;
    uint64_t num_block;
    uint64_t largest;
    uint64_t ack_delay;
    size_t   consumed;
    picoquic_packet_context_enum pc = picoquic_context_from_epoch(epoch);
    uint64_t ecnx3[3] = { 0, 0, 0 };
    uint64_t ftype = (has_path_id) ?
        ((is_ecn) ? picoquic_frame_type_path_ack_ecn : picoquic_frame_type_path_ack) :
        ((is_ecn) ? picoquic_frame_type_ack_ecn : picoquic_frame_type_ack);
    picoquic_packet_context_t* pkt_ctx = &cnx->pkt_ctx[pc];
    uint64_t largest_in_path = 0;
    picoquic_path_t * ack_path = cnx->path[0];
    picoquic_path_t* ecn_ack_path = NULL;
    int is_ecn_after_cc_reset = 1;
    picoquic_ack_frame_data_t ack_data;

    memset(&ack_data, 0, sizeof(ack_data));
    ack_data.acked_path = cnx->path[0];

    if (picoquic_parse_ack_header(bytes, bytes_max-bytes, &num_block,
        (has_path_id)?&path_id:NULL,
        &largest, &ack_delay, &consumed,
        cnx->remote_parameters.ack_delay_exponent) != 0) {
        bytes = NULL;
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR, ftype);
    }
    else if (has_path_id && !cnx->is_multipath_enabled) {
        bytes = NULL;
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION, ftype);
    }
    else {
        if (pc == picoquic_packet_context_application) {
            if (cnx->is_multipath_enabled) {
                int path_index = picoquic_find_path_by_unique_id(cnx, path_id);
                if (path_index < 0) {
                    /* No such path ID. Ignore frame. TODO: error if never seen? */
                    bytes = picoquic_skip_ack_frame_maybe_ecn(bytes, bytes_max, is_ecn, has_path_id);
                    return bytes;
                }
                else {
                    pkt_ctx = &cnx->path[path_index]->pkt_ctx;
                    ack_data.acked_path = cnx->path[path_index];
                    ack_path = ack_data.acked_path;
                }
            }
        }

        if (largest >= pkt_ctx->send_sequence) {
            bytes = NULL;
            picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION, ftype);
        }
        else {
            bytes += consumed;

            /* Attempt to update the RTT */
            int is_new_ack = 0;
            uint64_t previous_highest_acked = pkt_ctx->highest_acknowledged;
            picoquic_packet_t* top_packet = picoquic_find_acked_packet(pkt_ctx, largest, current_time, &is_new_ack);
            picoquic_packet_t* p_retransmitted_previous = pkt_ctx->retransmitted_newest;

            /* The previous highest ack starts the persistent congestion interval. */
            ack_data.previous_highest_acked = previous_highest_acked;
            ack_data.is_previous_set = is_new_ack && previous_highest_acked != UINT64_MAX;

            if (top_packet != NULL && is_new_ack) {
                largest_in_path = top_packet->sequence_number;
                ack_path = top_packet->send_path;
                ecn_ack_path = ack_path;
                is_ecn_after_cc_reset = picoquic_is_packet_after_cc_reset(top_packet);
                ack_data.is_new_ack = 1;

                if (pkt_ctx->latest_time_acknowledged < top_packet->send_time) {
                    pkt_ctx->latest_time_acknowledged = top_packet->send_time;
                }
                cnx->latest_receive_time = current_time;
                /* The ack delay only applies to the largest packet, not to older ones. */
                ack_data.ack_delay = ack_delay;
            }

            do {
                uint64_t range;
                uint64_t block_to_block;

                if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &range)) == NULL) {
                    DBG_PRINTF("Malformed ACK RANGE, %d blocks remain.\n", (int)num_block);
                    picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR, ftype);
                    bytes = NULL;
                    break;
                }

                range++;
                if (largest + 1 < range) {
                    DBG_PRINTF("ack range error: largest=%" PRIx64 ", range=%" PRIx64, largest, range);
                    picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR, ftype);
                    bytes = NULL;
                    break;
                }

                if (picoquic_process_ack_range(cnx, pc, pkt_ctx, largest, range, &top_packet, current_time, &ack_data) != 0) {
                    bytes = NULL;
                    break;
                }

                if (range > 0) {
                    p_retransmitted_previous = picoquic_check_spurious_retransmission(cnx, pc, pkt_ctx,
                        largest + 1 - range, largest, current_time, p_retransmitted_previous, &ack_data);
                }

                if (num_block == 0) {
                    /* Last gap, down to the previous highest ack. */
                    picoquic_record_ack_gap(&ack_data, ack_data.previous_highest_acked, largest + 1 - range);
                }

                if (num_block-- == 0)
                    break;

                /* Skip the gap */
                if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &block_to_block)) == NULL) {
                    DBG_PRINTF("    Malformed ACK GAP, %d blocks remain.\n", (int)num_block);
                    picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR, ftype);
                    bytes = NULL;
                    break;
                }

                block_to_block += 1; /* add 1, since zero is ruled out by varint, see spec. */
                block_to_block += range;

                if (largest < block_to_block) {
                    DBG_PRINTF("ack gap error: largest=%" PRIx64 ", range=%" PRIx64 ", gap=%" PRIu64,
                        largest, range, block_to_block - range);
                    picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR, ftype);
                    bytes = NULL;
                    break;
                }

                /* Gap between this range and the next one, most recent first. */
                picoquic_record_ack_gap(&ack_data, largest - block_to_block, largest + 1 - range);
                largest -= block_to_block;
            } while (bytes != NULL);

            if (bytes != NULL && ack_data.nb_gaps > 0) {
                /* Recorded before old packets are dequeued: a PTO may have declared them lost during the gap. */
                picoquic_record_retransmitted_in_ack_gaps(pkt_ctx, &ack_data);
            }
            picoquic_dequeue_old_retransmitted_packets(cnx, pkt_ctx);
            if (ecn_ack_path == NULL && ack_data.is_set) {
                /* An ACK can fill a gap without advancing the largest acknowledged number. */
                ecn_ack_path = ack_path = ack_data.acked_path;
            }
        }
    }

    if (bytes != 0 && is_ecn) {
        for (int ecnx = 0; bytes != NULL && ecnx < 3; ecnx++) {
            bytes = picoquic_frames_varint_decode(bytes, bytes_max, &ecnx3[ecnx]);
        }
    }

    if (bytes != 0 && is_ecn) {
        uint64_t delta_ect0 = 0;
        uint64_t delta_ect1 = 0;
        uint64_t delta_ce = 0;

        if (ecnx3[0] > pkt_ctx->ecn_ect0_last_reported) {
            delta_ect0 = ecnx3[0] - pkt_ctx->ecn_ect0_last_reported;
            pkt_ctx->ecn_ect0_last_reported = ecnx3[0];
        }
        if (ecnx3[1] > pkt_ctx->ecn_ect1_last_reported) {
            delta_ect1 = ecnx3[1] - pkt_ctx->ecn_ect1_last_reported;
            pkt_ctx->ecn_ect1_last_reported = ecnx3[1];
        }
        if (ecnx3[2] > pkt_ctx->ecn_ce_last_reported) {
            delta_ce = ecnx3[2] - pkt_ctx->ecn_ce_last_reported;
            pkt_ctx->ecn_ce_last_reported = ecnx3[2];
        }
        if (!is_ecn_after_cc_reset) {
            /* Path totals feed congestion control: skip marks on packets sent before the last CC reset */
            delta_ect0 = 0;
            delta_ect1 = 0;
            delta_ce = 0;
        }
        else if (ack_data.nb_acked_before_reset > 0) {
            /* The frame also acks packets sent before the reset: charge at most one mark per newly acked later packet */
            uint64_t nb_eligible = ack_data.nb_acked_after_reset;
            delta_ce = (delta_ce > nb_eligible) ? nb_eligible : delta_ce;
            nb_eligible -= delta_ce;
            delta_ect0 = (delta_ect0 > nb_eligible) ? nb_eligible : delta_ect0;
            nb_eligible -= delta_ect0;
            delta_ect1 = (delta_ect1 > nb_eligible) ? nb_eligible : delta_ect1;
        }
        if (pc == picoquic_packet_context_application && ecn_ack_path != NULL) {
            ecn_ack_path->ecn_ect0_total_remote += delta_ect0;
            ecn_ack_path->ecn_ect1_total_remote += delta_ect1;
            ecn_ack_path->ecn_ce_total_remote += delta_ce;
        }
        /* A mark on a datagram is counted in the number space of each coalesced packet: only signal it for 1-RTT */
        if (pc == picoquic_packet_context_application && delta_ce > 0 && cnx->congestion_alg != NULL) {
            picoquic_per_ack_state_t ack_state = { 0 };
            ack_state.pc = pc;
            ack_state.lost_packet_number = largest_in_path;
            cnx->congestion_alg->alg_notify(cnx, ack_path,
                picoquic_congestion_notification_ecn_ec,
                &ack_state, current_time);
        }
    }

    if (bytes != NULL) {
        picoquic_process_ack_frame_data(cnx, epoch, pc, current_time,
            (packet_data == NULL) ? 0 : packet_data->last_time_stamp_received, &ack_data);
    }

    return bytes;
}


uint8_t* picoquic_format_ack_frame_in_context(picoquic_cnx_t* cnx, uint8_t* bytes, uint8_t* bytes_max,
    int* more_data, uint64_t current_time, picoquic_ack_context_t* ack_ctx, int* need_time_stamp,
    uint64_t multipath_sequence, int is_opportunistic)
{
    uint64_t num_block = 0;
    uint64_t ack_delay = 0;
    uint64_t ack_range = 0;
    uint64_t ack_gap = 0;
    uint64_t lowest_acknowledged = 0;
    int is_ecn = ack_ctx->sending_ecn_ack;
    uint8_t* after_stamp = bytes;
    uint64_t ack_type_byte = (multipath_sequence == UINT64_MAX) ?
        (((is_ecn) ? picoquic_frame_type_ack_ecn : picoquic_frame_type_ack)) :
        (((is_ecn) ? picoquic_frame_type_path_ack_ecn : picoquic_frame_type_path_ack));

    /* Check that there something to acknowledge */
    int not_needed = picoquic_sack_list_is_empty(&ack_ctx->sack_list);
    if (!not_needed && !ack_ctx->act[is_opportunistic].ack_needed &&
        ack_ctx->sack_list.ack_tree.size == 1) {
        picoquic_sack_item_t* last_sack = picoquic_sack_last_item(&ack_ctx->sack_list);
        not_needed = (last_sack->nb_times_sent[is_opportunistic] >= PICOQUIC_MAX_ACK_RANGE_REPEAT);
    }
    if (!not_needed){
        uint8_t* num_block_byte = NULL;
        picoquic_sack_item_t* last_sack = picoquic_sack_last_item(&ack_ctx->sack_list);

        if (current_time > ack_ctx->time_stamp_largest_received) {
            ack_delay = current_time - ack_ctx->time_stamp_largest_received;
            ack_delay >>= cnx->local_parameters.ack_delay_exponent;
        }

        if (*need_time_stamp) {
            /* When sending multiple acks in a frame, send the time stamp only once */
            bytes = picoquic_format_time_stamp_frame(cnx, bytes, bytes_max, more_data, current_time);
            after_stamp = bytes;
            *need_time_stamp = 0;
        }

        if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, ack_type_byte)) != NULL &&
            (multipath_sequence == UINT64_MAX ||
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, multipath_sequence)) != NULL) &&
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, picoquic_sack_item_range_end(last_sack))) != NULL &&
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, ack_delay)) != NULL) {
            /* Reserve one byte for the number of blocks */
            num_block_byte = bytes++;
            /* Encode the size of the first ack range */
            ack_range = picoquic_sack_item_range_end(last_sack) - picoquic_sack_item_range_start(last_sack);
            bytes = picoquic_frames_varint_encode(bytes, bytes_max, ack_range);
        }
        if (bytes == NULL || num_block_byte == NULL) {
            bytes = after_stamp;
            *more_data = 1;
        }
        else {
            /* Implement adaptive tuning of lowest repeat range */
            int nb_sent_max_acked = 0;
            int nb_sent_max_skip = 0;
            picoquic_sack_item_t* next_sack = picoquic_sack_previous_item(last_sack);

            /* Update send count for the top range */
            picoquic_sack_item_record_sent(&ack_ctx->sack_list, last_sack, is_opportunistic);

            /* Find the parameters of range selection: max number of repeats, 
             * highest range splits required.
             */
            picoquic_sack_select_ack_ranges(&ack_ctx->sack_list, last_sack, 32, 
                is_opportunistic, &nb_sent_max_acked, &nb_sent_max_skip);

            /* Set the lowest acknowledged */
            lowest_acknowledged = picoquic_sack_item_range_start(last_sack);
            while (num_block < 32 && next_sack != NULL) {
                if (picoquic_sack_item_nb_times_sent(next_sack, is_opportunistic) <= nb_sent_max_acked) {
                    if (picoquic_sack_item_nb_times_sent(next_sack, is_opportunistic) == nb_sent_max_acked &&
                        nb_sent_max_skip > 0) {
                        nb_sent_max_skip--;
                    }
                    else {
                        uint8_t* bytes_start_range = bytes;
                        ack_gap = lowest_acknowledged - picoquic_sack_item_range_end(next_sack) - 2; /* per spec */
                        ack_range = picoquic_sack_item_range_end(next_sack) - picoquic_sack_item_range_start(next_sack);

                        if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, ack_gap)) == NULL ||
                            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, ack_range)) == NULL) {
                            bytes = bytes_start_range;
                            *more_data = 1;
                            break;
                        }
                        else {
                            picoquic_sack_item_record_sent(&ack_ctx->sack_list, next_sack, is_opportunistic);
                            lowest_acknowledged = picoquic_sack_item_range_start(next_sack);
                            num_block++;
                        }
                    }
                }
                next_sack = picoquic_sack_previous_item(next_sack);
            }
            /* When numbers are lower than 64, varint encoding fits on one byte */
            *num_block_byte = (uint8_t)num_block;

            /* Remember the ACK value and time */
            if (!is_opportunistic) {
                ack_ctx->act[0].highest_ack_sent = picoquic_sack_list_last(&ack_ctx->sack_list);
                ack_ctx->act[0].highest_ack_sent_time = current_time;
            }
            else {
                ack_ctx->act[1].highest_ack_sent = picoquic_sack_list_last(&ack_ctx->sack_list);
                ack_ctx->act[1].highest_ack_sent_time = current_time;
            }
        }

        if (bytes > after_stamp && is_ecn) {
            /* Try to encode the ECN bytes */
            uint8_t* bytes_ecn = bytes;
            if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, ack_ctx->ecn_ect0_total_local)) == NULL ||
                (bytes = picoquic_frames_varint_encode(bytes, bytes_max, ack_ctx->ecn_ect1_total_local)) == NULL ||
                (bytes = picoquic_frames_varint_encode(bytes, bytes_max, ack_ctx->ecn_ce_total_local)) == NULL)
            {
                bytes = bytes_ecn;
                *more_data = 1;
                *after_stamp = picoquic_frame_type_ack;
            }
        }
    }

    if (bytes > after_stamp){
        if (is_opportunistic) {
            /* TODO: should non opportunistic sending also reset these flags? */
            ack_ctx->act[1].ack_needed = 0;
            ack_ctx->act[1].ack_after_fin = 0;
            ack_ctx->act[1].out_of_order_received = 0;
        }
        else {
            cnx->is_immediate_ack_required = 0;
            ack_ctx->act[0].ack_needed = 0;
            ack_ctx->act[0].ack_after_fin = 0;
            ack_ctx->act[0].out_of_order_received = 0;
            ack_ctx->act[0].is_immediate_ack_required = 0;
        }
    }

    return bytes;
}


uint8_t * picoquic_format_ack_frame(picoquic_cnx_t* cnx, uint8_t* bytes, uint8_t * bytes_max, 
    int * more_data, uint64_t current_time, picoquic_packet_context_enum pc, int is_opportunistic)
{
    int need_time_stamp = (pc == picoquic_packet_context_application && cnx->is_time_stamp_sent);
    picoquic_ack_context_t* ack_ctx = NULL;

    if (cnx->is_multipath_enabled && pc == picoquic_packet_context_application) {
        int ack_still_needed = 0;
        int ack_after_fin = 0;
        for (int path_id = 0; path_id < cnx->nb_paths; path_id++) {
            if (bytes != NULL) {
                ack_ctx = &cnx->path[path_id]->ack_ctx;
                /* Adding test to verify that we do not send too many acks after demotion. */
                if (cnx->path[path_id]->path_is_demoted &&
                    !ack_ctx->act[is_opportunistic].ack_needed &&
                    ack_ctx->sack_list.ack_tree.size == 1) {
                    picoquic_sack_item_t* last_sack = picoquic_sack_last_item(&ack_ctx->sack_list);
                    if (last_sack->nb_times_sent[is_opportunistic] >= PICOQUIC_MIN_ACK_RANGE_REPEAT) {
                        continue;
                    }
                }
                bytes = picoquic_format_ack_frame_in_context(cnx, bytes, bytes_max, more_data,
                    current_time, ack_ctx, &need_time_stamp, cnx->path[path_id]->unique_path_id, is_opportunistic);
                if (is_opportunistic) {
                    ack_still_needed |= ack_ctx->act[1].ack_needed;
                    ack_after_fin |= ack_ctx->act[1].ack_after_fin;
                } else {
                    ack_still_needed |= ack_ctx->act[0].ack_needed;
                    ack_after_fin |= ack_ctx->act[0].ack_after_fin;
                }
            }
        }
        if (is_opportunistic) {
            cnx->ack_ctx[pc].act[1].ack_needed = ack_still_needed;
            cnx->ack_ctx[pc].act[1].ack_after_fin = ack_after_fin;
        }
        else {
            cnx->ack_ctx[pc].act[0].ack_needed = ack_still_needed;
            cnx->ack_ctx[pc].act[0].ack_after_fin = ack_after_fin;
        }
    }
    else {
        bytes = picoquic_format_ack_frame_in_context(cnx, bytes, bytes_max, more_data,
            current_time, &cnx->ack_ctx[pc], &need_time_stamp, UINT64_MAX, is_opportunistic);
    }

    return bytes;
}

void picoquic_set_ack_needed(picoquic_cnx_t* cnx, uint64_t current_time, picoquic_packet_context_enum pc,
    picoquic_path_t * path_x, int is_immediate_ack_required)
{
    if (pc == picoquic_packet_context_application &&
        cnx->is_multipath_enabled) {
        /* TODO: this code seems wrong */
        path_x->ack_ctx.act[0].is_immediate_ack_required |= is_immediate_ack_required;
        if (!path_x->ack_ctx.act[0].ack_needed) {
            path_x->ack_ctx.act[0].ack_needed = 1;
            path_x->ack_ctx.act[0].time_oldest_unack_packet_received = current_time;
            path_x->ack_ctx.act[1].ack_needed = 1;
            path_x->ack_ctx.act[1].time_oldest_unack_packet_received = current_time;
        }
    }
    if (!cnx->ack_ctx[pc].act[0].ack_needed) {
        cnx->ack_ctx[pc].act[0].is_immediate_ack_required |= is_immediate_ack_required;
        cnx->ack_ctx[pc].act[0].ack_needed = 1;
        cnx->ack_ctx[pc].act[0].time_oldest_unack_packet_received = current_time;
        cnx->ack_ctx[pc].act[1].ack_needed = 1;
        cnx->ack_ctx[pc].act[1].time_oldest_unack_packet_received = current_time;
    }
}

uint64_t picoquic_ack_gap_override_if_needed(picoquic_cnx_t* cnx, int path_index)
{
    uint64_t ack_gap = cnx->ack_gap_remote;
    if (cnx->is_multipath_enabled) {
        if (!cnx->path[path_index]->path_is_demoted &&
            !cnx->path[path_index]->first_tuple->challenge_failed &&
            !cnx->path[path_index]->first_tuple->response_required &&
            cnx->path[path_index]->first_tuple->challenge_verified &&
            cnx->path[path_index]->received < 100 * PICOQUIC_MAX_PACKET_SIZE) {
            ack_gap = 2;
        }
    }
    else if (cnx->nb_packets_received < 128) {
        ack_gap = 2;
    }

    return ack_gap;
}

int picoquic_is_ack_needed_in_ctx(picoquic_cnx_t* cnx, picoquic_ack_context_t* ack_ctx, uint64_t current_time,
    int path_index, uint64_t * next_wake_time, picoquic_packet_context_enum pc, int is_opportunistic)
{
    int ret = 0;

    if (ack_ctx->act[is_opportunistic].ack_needed) {
        if (ack_ctx->act[is_opportunistic].is_immediate_ack_required) {
            ret = 1;
        }
        else if (pc != picoquic_packet_context_application || ack_ctx->act[is_opportunistic].ack_after_fin) {
            ret = 1;
            ack_ctx->act[is_opportunistic].ack_after_fin = 0;
        }
        else if (ack_ctx->act[is_opportunistic].out_of_order_received && !cnx->ack_ignore_order_remote) {
            ret = 1;
        }
        else
        {
            uint64_t ack_gap = picoquic_ack_gap_override_if_needed(cnx, path_index);

            if (ack_ctx->act[is_opportunistic].highest_ack_sent + ack_gap <= picoquic_sack_list_last(&ack_ctx->sack_list) ||
                ack_ctx->act[is_opportunistic].time_oldest_unack_packet_received + cnx->ack_delay_remote <= current_time) {
                ret = 1;
            }
            else {
                if (ack_ctx->act[is_opportunistic].time_oldest_unack_packet_received + cnx->ack_delay_remote < *next_wake_time) {
                    *next_wake_time = ack_ctx->act[is_opportunistic].time_oldest_unack_packet_received + cnx->ack_delay_remote;
                    SET_LAST_WAKE(cnx->quic, PICOQUIC_FRAME);
                }
            }
        }
    }
    else if (ack_ctx->act[is_opportunistic].highest_ack_sent + 8 <= picoquic_sack_list_last(&ack_ctx->sack_list) &&
        ack_ctx->act[is_opportunistic].highest_ack_sent_time + cnx->ack_delay_remote <= current_time) {
        /* Force sending an ack-of-ack from time to time, as a low priority action */
        if (picoquic_sack_list_last(&ack_ctx->sack_list) == UINT64_MAX) {
            ret = 0;
        }
        else {
            ret = 1;
        }
    }

    return ret;
}

int picoquic_is_ack_needed(picoquic_cnx_t* cnx, uint64_t current_time, uint64_t* next_wake_time,
    picoquic_packet_context_enum pc, int is_opportunistic)
{
    int ret = picoquic_is_ack_needed_in_ctx(cnx, &cnx->ack_ctx[pc], current_time, 0, next_wake_time, 
        pc, is_opportunistic);

    if (pc == picoquic_packet_context_application) {
        if (cnx->is_multipath_enabled) {
            for (int i = 0; ret == 0 && i < cnx->nb_paths; i++) {
                ret |= picoquic_is_ack_needed_in_ctx(cnx, &cnx->path[i]->ack_ctx, current_time, i,
                    next_wake_time, pc, is_opportunistic);
            }
        }
    }
    return ret;

}

/*
 * Connection close frame
 */

uint8_t * picoquic_format_connection_close_frame(picoquic_cnx_t* cnx,
    uint8_t* bytes, uint8_t* bytes_max, int * more_data, int * is_pure_ack)
{
    uint8_t* bytes0 = bytes;

    if ((bytes = picoquic_frames_uint8_encode(bytes, bytes_max, picoquic_frame_type_connection_close)) != NULL &&
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, cnx->local_error)) != NULL &&
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, cnx->offending_frame_type)) != NULL &&
        (bytes = picoquic_frames_charz_encode(bytes, bytes_max, cnx->local_error_reason)) != NULL) {
        *is_pure_ack = 0;
    }
    else {
        bytes = bytes0;
        *more_data = 1;
    }
    return bytes;
}

const uint8_t* picoquic_decode_connection_close_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, const uint8_t* bytes_max)
{
    uint64_t reason_length = 0;

    if ((bytes = picoquic_frames_varint_decode(bytes + 1, bytes_max, &cnx->remote_error)) != NULL &&
        (bytes = picoquic_frames_varint_skip(bytes, bytes_max)) != NULL &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &reason_length)) != NULL){
        const uint8_t* first_byte = bytes;
        if (reason_length != 0 &&
            (bytes = picoquic_frames_fixed_skip(bytes, bytes_max, reason_length)) != NULL &&
            cnx->remote_error_reason == NULL) {
            cnx->remote_error_reason = picoquic_string_create((char*)first_byte, (size_t)reason_length);
        }
    }

    if (bytes == NULL) {
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR,
            picoquic_frame_type_connection_close);
    }
    else {
        picoquic_state_enum old_state = cnx->cnx_state;
        cnx->cnx_state = (cnx->cnx_state < picoquic_state_client_ready_start || cnx->crypto_context[picoquic_epoch_1rtt].aead_decrypt == NULL) ? picoquic_state_disconnected : picoquic_state_closing_received;

        if (cnx->cnx_state != old_state && cnx->cnx_state == picoquic_state_disconnected) {
            (void)(cnx->callback_fn)(cnx, 0, NULL, 0, picoquic_callback_close, cnx->callback_ctx, NULL);
        }
    }

    return bytes;
}

/*
 * Application close frame
 */

uint8_t * picoquic_format_application_close_frame(picoquic_cnx_t* cnx,
    uint8_t* bytes, uint8_t* bytes_max, int* more_data, int* is_pure_ack)
{
    uint8_t* bytes0 = bytes;

    if ((bytes = picoquic_frames_uint8_encode(bytes, bytes_max, picoquic_frame_type_application_close)) != NULL &&
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, cnx->application_error)) != NULL &&
        (bytes = picoquic_frames_charz_encode(bytes, bytes_max, cnx->local_error_reason)) != NULL) {
        *is_pure_ack = 0;
    }
    else {
        bytes = bytes0;
        *more_data = 1;
    }
    return bytes;
}

const uint8_t* picoquic_decode_application_close_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, const uint8_t* bytes_max)
{
    uint64_t reason_length = 0;

    if ((bytes = picoquic_frames_varint_decode(bytes + 1, bytes_max, &cnx->remote_application_error)) != NULL &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &reason_length)) != NULL){
        const uint8_t* first_byte = bytes;
        if (reason_length != 0 &&
            (bytes = picoquic_frames_fixed_skip(bytes, bytes_max, reason_length)) != NULL &&
            cnx->remote_error_reason == NULL) {
            cnx->remote_error_reason = picoquic_string_create((char*)first_byte, (size_t)reason_length);
        }
    }

    if (bytes == NULL) {
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR,
            picoquic_frame_type_application_close);
    }
    else {
        cnx->cnx_state = (cnx->cnx_state < picoquic_state_client_ready_start) ? picoquic_state_disconnected : picoquic_state_closing_received;
        (void)(cnx->callback_fn)(cnx, 0, NULL, 0, picoquic_callback_application_close, cnx->callback_ctx, NULL);
    }

    return bytes;
}



/*
 * Max data frame
 */

#define PICOQUIC_MAX_MAXDATA UINT64_MAX
#define PICOQUIC_MAX_MAXDATA_1K (PICOQUIC_MAX_MAXDATA >> 10)
#define PICOQUIC_MAX_MAXDATA_1K_MASK (PICOQUIC_MAX_MAXDATA << 10)

uint8_t * picoquic_format_max_data_frame(picoquic_cnx_t* cnx, uint8_t * bytes, uint8_t * bytes_max,
    int * more_data, int * is_pure_ack, uint64_t maxdata_increase)
{
    uint8_t * bytes0 = bytes;

    bytes = picoquic_format_single_varint_frame(bytes, bytes_max, picoquic_frame_type_max_data, cnx->maxdata_local + maxdata_increase, more_data);
    if (bytes != bytes0) {
        cnx->maxdata_local += maxdata_increase;
        *is_pure_ack = 0;
    }

    return bytes;
}

/* Out of order nodes may use at most 6 times the flow control window, counting 1536 bytes per node */
int picoquic_is_stream_data_excessive(picoquic_cnx_t* cnx)
{
    uint64_t window = cnx->maxdata_local - cnx->data_received;

    if (cnx->quic->max_data_limit == 0) {
        /* The advertised window cannot shrink: use the autotuned gap, or the bytes actually held if larger */
        uint64_t tuned = (cnx->max_data_gap > cnx->stream_data_node_bytes) ? cnx->max_data_gap : cnx->stream_data_node_bytes;
        window = (tuned < window) ? tuned : window;
    }

    return cnx->nb_stream_data_nodes > 128 && cnx->nb_stream_data_nodes * 1536 > window * 6;
}

/* Epochs last 4 RTT, using the largest RTT of all paths */
static uint64_t picoquic_max_data_gap_epoch(picoquic_cnx_t* cnx)
{
    uint64_t rtt = cnx->path[0]->smoothed_rtt;

    for (int i = 1; i < cnx->nb_paths; i++) {
        if (cnx->path[i]->smoothed_rtt > rtt) {
            rtt = cnx->path[i]->smoothed_rtt;
        }
    }
    /* Never zero, since the decay divides by it */
    return (rtt > 0) ? 4 * rtt : 1;
}

/* Grow the gap if a quarter of it is consumed within an epoch, halve it for each epoch otherwise */
void picoquic_update_max_data_gap(picoquic_cnx_t* cnx, uint64_t current_time)
{
    uint64_t consumed = cnx->data_received - cnx->data_reset;
    int is_active = 4 * (consumed - cnx->max_data_gap_epoch_consumed) >= cnx->max_data_gap;
    uint64_t epoch_duration = 0;
    int is_new_epoch = 1;

    if (cnx->max_data_gap_epoch_end == 0) {
        /* First call, start the first epoch */
    }
    else if (current_time <= cnx->max_data_gap_epoch_end) {
        if (!is_active) {
            is_new_epoch = 0;
        }
        else if (cnx->max_data_gap < PICOQUIC_MAX_DATA_GAP_MAX) {
            cnx->max_data_gap += picoquic_cc_increased_window(cnx, cnx->max_data_gap);
            if (cnx->max_data_gap > PICOQUIC_MAX_DATA_GAP_MAX) {
                cnx->max_data_gap = PICOQUIC_MAX_DATA_GAP_MAX;
            }
        }
    }
    else {
        /* Late update: consumption can spare the expired epoch, not the epochs missed after it */
        uint64_t nb_epochs;

        epoch_duration = picoquic_max_data_gap_epoch(cnx);
        nb_epochs = (current_time - cnx->max_data_gap_epoch_end) / epoch_duration + ((is_active) ? 0 : 1);

        if (nb_epochs > 0 && cnx->max_data_gap > cnx->max_data_gap_min) {
            cnx->max_data_gap = (nb_epochs >= 64) ? 0 : (cnx->max_data_gap >> nb_epochs);
            if (cnx->max_data_gap < cnx->max_data_gap_min) {
                cnx->max_data_gap = cnx->max_data_gap_min;
            }
            /* Nodes accepted under the larger gap must fit the reduced one */
            if (picoquic_is_stream_data_excessive(cnx)) {
                picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_INTERNAL_ERROR, 0);
            }
        }
    }

    if (is_new_epoch) {
        if (epoch_duration == 0) {
            epoch_duration = picoquic_max_data_gap_epoch(cnx);
        }
        cnx->max_data_gap_epoch_end = current_time + epoch_duration;
        cnx->max_data_gap_epoch_consumed = consumed;
    }
}

/* MAX_DATA increase, 0 if none: refresh once 1/4 of the application window or 1/2 of the autotuned gap is used */
uint64_t picoquic_max_data_increase(picoquic_cnx_t* cnx, uint64_t current_time)
{
    uint64_t window = cnx->quic->max_data_limit;
    uint64_t credit_min = (3 * window) / 4;
    uint64_t increase = 0;

    if (window == 0) {
        if (cnx->max_data_gap_min == 0) {
            /* Zero until the application opens the window, then latched */
            cnx->max_data_gap_min = cnx->max_data_gap;
        }
        if (cnx->max_data_gap_min > 0) {
            /* Credit at least one packet, so small windows cannot stall or send tiny updates */
            if (cnx->max_data_gap_min < PICOQUIC_MAX_PACKET_SIZE) {
                cnx->max_data_gap_min = PICOQUIC_MAX_PACKET_SIZE;
            }
            if (cnx->max_data_gap < cnx->max_data_gap_min) {
                cnx->max_data_gap = cnx->max_data_gap_min;
            }
            picoquic_update_max_data_gap(cnx, current_time);
            window = cnx->max_data_gap;
            credit_min = window / 2;
        }
    }
    if (cnx->data_received + credit_min > cnx->maxdata_local) {
        increase = cnx->data_received + window - cnx->maxdata_local;
    }
    return increase;
}

const uint8_t* picoquic_decode_max_data_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, const uint8_t* bytes_max)
{
    uint64_t maxdata;

    if ((bytes = picoquic_decode_single_varint_frame(bytes, bytes_max, &maxdata)) == NULL) {
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR, picoquic_frame_type_max_data);
    } else if (maxdata > cnx->maxdata_remote) {
        cnx->maxdata_remote = maxdata;
        cnx->sent_blocked_frame = 0;
    }

    return bytes;
}

int picoquic_process_ack_of_max_data_frame(picoquic_cnx_t* cnx, const uint8_t* bytes,
    size_t bytes_max, size_t* consumed)
{
    int ret = 0;
    uint64_t maxdata;

    const uint8_t* bytes_next = picoquic_decode_single_varint_frame(bytes, bytes+bytes_max, &maxdata);

    if (bytes_next != NULL) {
        *consumed = bytes_next - bytes;

        if (maxdata > cnx->maxdata_local_acked) {
            cnx->maxdata_local_acked = maxdata;
        }
    }
    else {
        /* Internal error -- cannot parse the stored packet */
        *consumed = bytes_max;
        ret = -1;
    }

    return ret;
}

/*
 * Max stream data frame
 */

uint8_t* picoquic_format_max_stream_data_frame(picoquic_cnx_t* cnx, picoquic_stream_head_t* stream,
    uint8_t* bytes, uint8_t* bytes_max, int* more_data, int* is_pure_ack, uint64_t new_max_data)
{
    uint8_t* bytes0 = bytes;

    if ((bytes = picoquic_frames_uint8_encode(bytes, bytes_max, picoquic_frame_type_max_stream_data)) != NULL &&
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, stream->stream_id)) != NULL &&
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, new_max_data)) != NULL) {
        stream->maxdata_local = new_max_data;
        if (new_max_data > cnx->max_stream_data_local) {
            cnx->max_stream_data_local = new_max_data;
        }
        *is_pure_ack = 0;
    }
    else {
        *more_data = 1;
        bytes = bytes0;
    }

    return bytes;
}


/* Wire format shared by picoquic_decode_max_stream_data_frame and picoquic_process_ack_of_max_stream_data_frame */
static const uint8_t* picoquic_parse_max_stream_data_frame(const uint8_t* bytes, const uint8_t* bytes_max,
    uint64_t* stream_id, uint64_t* maxdata)
{
    if ((bytes = picoquic_frames_varint_decode(bytes + 1, bytes_max, stream_id)) != NULL) {
        bytes = picoquic_frames_varint_decode(bytes, bytes_max, maxdata);
    }
    return bytes;
}

const uint8_t* picoquic_decode_max_stream_data_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, const uint8_t* bytes_max)
{
    uint64_t stream_id;
    uint64_t maxdata = 0;
    picoquic_stream_head_t* stream = NULL;

    if ((bytes = picoquic_parse_max_stream_data_frame(bytes, bytes_max, &stream_id, &maxdata)) == NULL)
    {
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR, picoquic_frame_type_max_stream_data);
    }
    else if (!IS_BIDIR_STREAM_ID(stream_id) && !IS_LOCAL_STREAM_ID(stream_id, cnx->client_mode)) {
        /* the local host cannot send data, and thus cannot use max stream data */
        bytes = NULL;
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_STREAM_STATE_ERROR,
            picoquic_frame_type_reset_stream);
    }
    else if ((stream = picoquic_find_stream(cnx, stream_id)) == NULL) {
        /* Maybe not an error if the stream is already closed, so just be tolerant */
        stream = picoquic_create_missing_streams(cnx, stream_id, 1);
    }
    
    if (stream != NULL && maxdata > stream->maxdata_remote) {
        stream->maxdata_remote = maxdata;
        if (maxdata > cnx->max_stream_data_remote) {
            cnx->max_stream_data_remote = maxdata;
        }
        picoquic_update_output_stream(cnx, stream);
    }


    return bytes;
}

int picoquic_process_ack_of_max_stream_data_frame(picoquic_cnx_t* cnx, const uint8_t* bytes,
    size_t bytes_size, size_t* consumed)
{
    int ret = 0;
    uint64_t stream_id;
    uint64_t maxdata;
    const uint8_t* bytes_next;
    const uint8_t * bytes_max = bytes + bytes_size;

    if ((bytes_next = picoquic_parse_max_stream_data_frame(bytes, bytes_max, &stream_id, &maxdata)) != NULL) {
        picoquic_stream_head_t* stream;
        *consumed = bytes_next - bytes;

        if ((stream = picoquic_find_stream(cnx, stream_id)) != NULL) {
            if (maxdata > stream->maxdata_local_acked) {
                stream->maxdata_local_acked = maxdata;
            }
        }
    }
    else {
        /* Internal error -- cannot parse the stored packet */
        *consumed = bytes_size;
        ret = -1;
    }

    return ret;
}

uint8_t * picoquic_format_required_max_stream_data_frames(picoquic_cnx_t* cnx,
    uint8_t* bytes, uint8_t * bytes_max, int * more_data, int * is_pure_ack)
{
    uint8_t* bytes0;
    picoquic_stream_head_t* stream = picoquic_first_stream(cnx);

    while (stream != NULL) {
        if (!stream->fin_received && !stream->use_app_flow_control) {
            uint64_t new_window = picoquic_cc_increased_window(cnx, stream->maxdata_local);

            if (!stream->reset_received && 2 * stream->consumed_offset > stream->maxdata_local) {
                bytes0 = bytes;

                if ((bytes = picoquic_format_max_stream_data_frame(cnx, stream, bytes, bytes_max, more_data, is_pure_ack, stream->maxdata_local + new_window)) == bytes0) {
                    /* not enough space for this frame. */
                    break;
                }
            }
        }
        stream = picoquic_next_stream(stream);
    }

    if (stream == NULL) {
        cnx->max_stream_data_needed = 0;
    }

    return bytes;
}

/*
 * Max stream ID frames
 */

uint8_t * picoquic_format_max_streams_frame_if_needed(picoquic_cnx_t* cnx,
    uint8_t* bytes, uint8_t * bytes_max, int * more_data, int * is_pure_ack)
{
    uint8_t* bytes0 = bytes;

    if (2*cnx->max_streams_bidir_local_computed + 
        cnx->local_parameters.initial_max_streams_bidi > 2*cnx->max_streams_bidir_local) {
        uint64_t new_bidir_local = cnx->max_streams_bidir_local +
            cnx->local_parameters.initial_max_streams_bidi;
        if ((bytes = picoquic_frames_uint8_encode(bytes, bytes_max, picoquic_frame_type_max_streams_bidir)) != NULL &&
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, new_bidir_local)) != NULL) {
            cnx->max_streams_bidir_local = new_bidir_local;
            *is_pure_ack = 0;
            bytes0 = bytes;
        } else {
            *more_data = 1;
            bytes = bytes0;
        }
    }
    
    if (2*cnx->max_streams_unidir_local_computed +
        cnx->local_parameters.initial_max_streams_uni > 2*cnx->max_streams_unidir_local) {
        uint64_t new_unidir_local = cnx->max_streams_unidir_local + cnx->local_parameters.initial_max_streams_uni;

        if ((bytes = picoquic_frames_uint8_encode(bytes, bytes_max, picoquic_frame_type_max_streams_unidir)) != NULL &&
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, new_unidir_local)) != NULL) {
            cnx->max_streams_unidir_local = new_unidir_local;
            *is_pure_ack = 0;
        }
        else {
            *more_data = 1;
            bytes = bytes0;
        }
    }

    return bytes;
}

void picoquic_update_max_stream_ID_local(picoquic_cnx_t* cnx, picoquic_stream_head_t* stream)
{
    if (cnx->client_mode != IS_CLIENT_STREAM_ID(stream->stream_id) && !stream->max_stream_updated) {
        /* This is a remotely initiated stream */
        if ((stream->fin_received && stream->consumed_offset >= stream->fin_offset) ||
            (stream->reset_received && stream->consumed_offset >= stream->reset_offset)) {
            /* Receive is complete */
            if (IS_BIDIR_STREAM_ID(stream->stream_id)) {
                if (stream->fin_sent || stream->reset_sent)
                {
                    /* Sending is complete */
                    stream->max_stream_updated = 1;
                    cnx->max_streams_bidir_local_computed += 1;
                }
            } else {
                /* No need to check receive complete on uni directional streams */
                stream->max_stream_updated = 1;
                cnx->max_streams_unidir_local_computed += 1;
            }
        }
    }
}

const uint8_t* picoquic_decode_max_streams_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, const uint8_t* bytes_max, int max_streams_frame_type)
{
    uint64_t max_stream_rank;

    if ((bytes = picoquic_frames_varint_decode(bytes + 1, bytes_max, &max_stream_rank)) == NULL) {
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR, max_streams_frame_type);
    }
    else if (max_stream_rank > (1ull << 60)) {
        (void)picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR, max_streams_frame_type);
        bytes = NULL;
    }
    else {
        if (max_streams_frame_type == picoquic_frame_type_max_streams_bidir) {
            /* Bidir */
            if (max_stream_rank > cnx->max_streams_bidir_remote) {
                uint64_t old_limit = cnx->max_streams_bidir_remote;
                cnx->max_streams_bidir_remote = max_stream_rank;
                picoquic_add_output_streams(cnx, old_limit, max_stream_rank, 1);
                cnx->stream_blocked_bidir_sent = 0;
            }
        }
        else {
            /* Unidir */
            if (max_stream_rank > cnx->max_streams_unidir_remote) {
                uint64_t old_limit = cnx->max_streams_unidir_remote;
                cnx->max_streams_unidir_remote = max_stream_rank;
                picoquic_add_output_streams(cnx, old_limit, max_stream_rank, 0);
                cnx->stream_blocked_unidir_sent = 0;
            }
        }
    }

    return bytes;
}

int picoquic_process_ack_of_max_streams_frame(picoquic_cnx_t* cnx, const uint8_t* bytes,
    size_t bytes_size, size_t* consumed)
{
    int ret = 0;
    uint64_t max_stream_rank;
    const uint8_t* bytes_next;
    const uint8_t* bytes_max = bytes + bytes_size;

    if ((bytes_next = picoquic_frames_varint_decode(bytes + 1, bytes_max, &max_stream_rank)) != NULL) {
        *consumed = bytes_next - bytes;
        if (bytes[0] == picoquic_frame_type_max_streams_bidir) {
            if (max_stream_rank > cnx->max_streams_bidir_acked) {
                cnx->max_streams_bidir_acked = max_stream_rank;
            }
        }
        else {
            if (max_stream_rank > cnx->max_streams_unidir_acked) {
                cnx->max_streams_unidir_acked = max_stream_rank;
            }
        }
    }
    else {
        /* Internal error -- cannot parse the stored packet */
        *consumed = bytes_size;
        ret = -1;
    }

    return ret;
}

int picoquic_check_max_streams_frame_needs_repeat(picoquic_cnx_t* cnx, const uint8_t* bytes,
    const uint8_t * p_last_byte, int* no_need_to_repeat)
{
    int ret = 0;
    uint64_t max_stream_rank = 0;

    if (picoquic_frames_varint_decode(bytes + 1, p_last_byte, &max_stream_rank) == NULL) {
        /* Malformed frame, do not retransmit */
        *no_need_to_repeat = 1;
    }
    else {
        if (bytes[0] == picoquic_frame_type_max_streams_bidir) {
            if (max_stream_rank <= cnx->max_streams_bidir_acked ||
                cnx->max_streams_bidir_local > max_stream_rank) {
                /* Streams bidir already increased or already acked  */
                *no_need_to_repeat = 1;
            }
        }
        else {
            if (max_stream_rank <= cnx->max_streams_unidir_acked ||
                cnx->max_streams_unidir_local > max_stream_rank) {
                /* Streams unidir already increased or acked */
                *no_need_to_repeat = 1;
            }
        }
    }

    return ret;
}


/* Common code for datagrams and misc frames
 */

uint8_t * picoquic_format_first_misc_or_dg_frame(uint8_t* bytes, uint8_t * bytes_max,
    int * more_data, int * is_pure_ack, picoquic_misc_frame_header_t* misc_frame,
    picoquic_misc_frame_header_t** first, picoquic_misc_frame_header_t** last)
{
    uint8_t* frame = ((uint8_t*)misc_frame) + sizeof(picoquic_misc_frame_header_t);
    uint8_t* next_bytes = picoquic_frames_fixed_copy(bytes, bytes_max, frame, misc_frame->length);

    if (next_bytes == NULL) {
        *more_data = 1;
    } else {
        bytes = next_bytes;
        *is_pure_ack &= misc_frame->is_pure_ack;
        picoquic_delete_misc_or_dg(first, last, misc_frame);
    }

    return bytes;
}

/* Check whether miscellaneous frames are ready in packet context
 */
picoquic_misc_frame_header_t* picoquic_find_first_misc_frame(picoquic_cnx_t* cnx, picoquic_packet_context_enum pc)
{
    picoquic_misc_frame_header_t* misc_frame = cnx->first_misc_frame;

    while (misc_frame != NULL && misc_frame->pc != pc) {
        misc_frame = misc_frame->next_misc_frame;
    }
    return misc_frame;
}

/*
* Sending of miscellaneous frames in context
*/

uint8_t* picoquic_format_misc_frames_in_context(picoquic_cnx_t* cnx, uint8_t* bytes, uint8_t* bytes_max,
    int* more_data, int* is_pure_ack, picoquic_packet_context_enum pc)
{
    picoquic_misc_frame_header_t* misc_frame;
    /* If present, send misc frame */
    while ((misc_frame = picoquic_find_first_misc_frame(cnx, pc)) != NULL) {
        uint8_t* bytes_misc = bytes;
        int frame_is_pure_ack = misc_frame->is_pure_ack;

        bytes = picoquic_format_first_misc_or_dg_frame(bytes, bytes_max, more_data, is_pure_ack,
            misc_frame, &cnx->first_misc_frame, &cnx->last_misc_frame);
        if (bytes <= bytes_misc) {
            break;
        }
        else {
            *is_pure_ack &= frame_is_pure_ack;
        }
    }

    return bytes;
}

/*
 * Path Challenge and Response frames
 */

/* Shared by every frame that is a type followed by one fixed 8-byte value, not a varint */
static uint8_t* picoquic_format_fixed_uint64_frame(uint8_t* bytes, uint8_t* bytes_max,
    uint64_t frame_type, uint64_t value, int* more_data)
{
    uint8_t* bytes0 = bytes;
    if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, frame_type)) == NULL ||
        (bytes = picoquic_frames_uint64_encode(bytes, bytes_max, value)) == NULL) {
        bytes = bytes0;
        *more_data = 1;
    }
    return bytes;
}

uint8_t* picoquic_format_path_challenge_frame(uint8_t* bytes, uint8_t* bytes_max, int* more_data, int* is_pure_ack,
    uint64_t challenge)
{
    uint8_t* bytes0 = bytes;
    bytes = picoquic_format_fixed_uint64_frame(bytes, bytes_max, picoquic_frame_type_path_challenge, challenge, more_data);
    if (bytes != bytes0) {
        *is_pure_ack = 0;
    }
    return bytes;
}


const uint8_t* picoquic_decode_path_challenge_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, const uint8_t* bytes_max,
    picoquic_path_t * path_x, struct sockaddr* addr_from, struct sockaddr* addr_to)
{
    uint64_t challenge_response;

    if ((bytes = picoquic_frames_uint64_decode(bytes + 1, bytes_max, &challenge_response)) == NULL) {
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR, picoquic_frame_type_path_challenge);
    }
    else {
        /*
         * Queue a response frame as response to path challenge, if the
         * path is defined and matching */
        if (path_x == NULL) {
            picoquic_log_app_message(cnx, "%s", "Incoming challenge ignored, path=NULL.\n");
        }
        else {
            int is_valid = 0;

            /* We must verify that the addresses "fro" and "to" match the peer address if known. */
            picoquic_tuple_t* tuple = path_x->first_tuple;
            while (tuple != NULL) {
                if (addr_from == NULL ||
                    picoquic_compare_addr(addr_from, (struct sockaddr*)&tuple->peer_addr) == 0) {
                    /* If the source address matches, we must verify that the destination
                    * address also matches. Given how the socket code works there will be cases
                    * when the local port is now yet known. In that case, we only compare
                    * the IP address component . Otherwise, we compare the whole address.
                    */
                    if (addr_to == NULL ||
                        (picoquic_get_addr_port((struct sockaddr*)&tuple->local_addr) == 0 &&
                            picoquic_compare_ip_addr(addr_to, (struct sockaddr*)&tuple->local_addr) == 0) ||
                        picoquic_compare_addr(addr_to, (struct sockaddr*)&tuple->local_addr) == 0) {
                        is_valid = 1;
                        tuple->challenge_response = challenge_response;
                        tuple->response_required = 1;
                        break;
                    }
                }
                tuple = tuple->next_tuple;
            }

            if (!is_valid) {
                char buf1[128], buf2[128], buf3[128], buf4[128];
                picoquic_log_app_message(cnx,
                    "Path challenge[%" PRIu64 "] from %s to %s ignored, wrong addresses, expected %s - %s.\n",
                    path_x->unique_path_id,
                    picoquic_addr_text(addr_from, buf1, sizeof(buf1)),
                    picoquic_addr_text(addr_to, buf2, sizeof(buf2)),
                    picoquic_addr_text((struct sockaddr*)&path_x->first_tuple->peer_addr, buf3, sizeof(buf3)),
                    picoquic_addr_text((struct sockaddr*)&path_x->first_tuple->local_addr, buf4, sizeof(buf4))
                );
            }
            else if (!cnx->client_mode && cnx->local_parameters.migration_disabled) {
                /* We do not expect path challenges, unless they are on the default path
                * and match the preferred address.
                 */
                if (cnx->local_parameters.preferred_address.is_defined) {
                    /* TODO: verify that this is going to the preferred address. */
                    cnx->local_parameters.migration_disabled = 0;
                    picoquic_log_app_message(cnx, "Enabling migration after preferred address validation on path %" PRIu64, path_x->unique_path_id);
                }
                else {
                    picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION, picoquic_frame_type_path_challenge, "Migration is disabled");
                }
            }
        }
    }

    return bytes;
}

uint8_t * picoquic_format_path_response_frame(uint8_t* bytes, uint8_t* bytes_max, int* more_data, int* is_pure_ack,
    uint64_t challenge)
{
    uint8_t* bytes0 = bytes;
    bytes = picoquic_format_fixed_uint64_frame(bytes, bytes_max, picoquic_frame_type_path_response, challenge, more_data);
    if (bytes != bytes0) {
        *is_pure_ack = 0;
    }
    return bytes;
}

const uint8_t* picoquic_decode_path_response_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, const uint8_t* bytes_max,
    picoquic_path_t * path_x, uint64_t current_time)
{
    uint64_t response;

    if ((bytes = picoquic_frames_uint64_decode(bytes+1, bytes_max, &response)) == NULL) {
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR, picoquic_frame_type_path_response);
    } else {
        /* Per QUIC V1, path responses must come on the same path. Ignore them if this cannot be verified. */
        if (path_x != NULL) {
            uint64_t challenge_time = 0;
            int found_challenge = 0;
            picoquic_tuple_t* tuple = path_x->first_tuple;
            picoquic_tuple_t* previous_tuple = NULL;

            while (tuple != NULL) {
                /* Only match challenges already sent or counted as lost, on a tuple that has a peer CID */
                if (tuple->p_remote_cnxid != NULL) {
                    for (int ichal = 0; ichal < tuple->challenge_repeat_count; ichal++) {
                        if (response == tuple->challenge[ichal]) {
                            found_challenge = 1;
                            if (ichal == 0) {
                                challenge_time = tuple->challenge_time_first;
                            }
                            break;
                        }
                    }
                }
                if (found_challenge) {
                    break;
                }
                previous_tuple = tuple;
                tuple = tuple->next_tuple;
            }

            if (found_challenge && !tuple->challenge_verified) {
                tuple->challenge_verified = 1;
                tuple->is_address_validated = 1;
                tuple->is_nat_rebinding = 0;
                /* The verified tuple becomes tuple 0 of the path */
                if (previous_tuple != NULL /* && cnx->client_mode */) {
                    picoquic_promote_tuple_to_default(path_x, tuple, previous_tuple, current_time);
                }
                /* The validated tuple is now the default: a later return must not restore an older snapshot */
                path_x->pre_reset.is_valid = 0;
                path_x->is_cc_reset_unverified = 0;
                /* After a reset, the challenge round trip is the first RTT sample of the path */
                if (challenge_time > 0) {
                    picoquic_update_path_rtt(cnx, path_x, -1, challenge_time, current_time, 0, 0);
                }
                if (cnx->are_path_callbacks_enabled &&
                    cnx->callback_fn(cnx, path_x->unique_path_id, NULL, 0, picoquic_callback_path_available,
                        cnx->callback_ctx, path_x->app_path_ctx) != 0) {
                    picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_INTERNAL_ERROR,
                        picoquic_frame_type_path_response, "path available callback");
                    bytes = NULL;
                }
            }
        }
    }

    return bytes;
}

int picoquic_should_repeat_path_response_frame(picoquic_cnx_t* cnx, const uint8_t* bytes,
    size_t bytes_max)
{
    /* On the client side, challenge responses generally ought to be repeated in order to maximise
    * chances of handshake success. However, doing so on the server side may create a "blowback"
    * in case of attacks, if the initial challenge was set from an unreachable address, or if the
    * source address of the path challenge was forged.
    * If the node has sent several path responses, only the last one ought to be repeated.
    * If the path on which the response was sent is abandoned, there is no need to repeat
    * this frame. If the path is validated, then the response should always be repeated.
    */
    int should_repeat = 0;
    uint64_t response;
    if (picoquic_frames_uint64_decode(bytes + 1, bytes + bytes_max, &response) != NULL) {
        /* malformed frames will not be repeated */
        /* find the path on which the challenge was sent. */
        int path_index = -1;

        for (int i = 0; i < cnx->nb_paths; i++) {
            if (cnx->path[i]->first_tuple->challenge_response == response) {
                path_index = i;
                break;
            }
        }

        if (path_index >= 0 &&
            (cnx->path[path_index]->first_tuple->challenge_verified ||
                (cnx->client_mode && !cnx->path[path_index]->first_tuple->challenge_failed))) {
            should_repeat = 1;
        }
        else {
            should_repeat = 0;
        }
    }

    return should_repeat;
}

/* Handling of blocked frames.
 */

const uint8_t* picoquic_decode_blocked_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, const uint8_t* bytes_max)
{
    if ((bytes = picoquic_skip_single_varint_frame(bytes, bytes_max)) == NULL) {
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR,
            picoquic_frame_type_data_blocked);
    }
    return bytes;
}


const uint8_t* picoquic_decode_stream_blocked_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, const uint8_t* bytes_max)
{
    uint64_t stream_id = 0;

    if ((bytes = picoquic_frames_varint_decode(bytes + 1, bytes_max, &stream_id)) == NULL ||
        (bytes = picoquic_frames_varint_skip(bytes,   bytes_max)) == NULL)
    {
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR, 
            picoquic_frame_type_stream_data_blocked);
    }
    else if (!IS_BIDIR_STREAM_ID(stream_id) && IS_LOCAL_STREAM_ID(stream_id, cnx->client_mode)) {
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_STREAM_STATE_ERROR,
            picoquic_frame_type_stream_data_blocked);
        bytes = NULL;
    }
    return bytes;
}


const uint8_t* picoquic_decode_streams_blocked_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, const uint8_t* bytes_max, uint8_t frame_id)
{
    uint64_t stream_limit = 0;
    if ((bytes = picoquic_frames_varint_decode(bytes+1, bytes_max, &stream_limit)) == NULL) {
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR, 
            frame_id);
    }
    else {
        uint64_t local_limit= (frame_id == picoquic_frame_type_streams_blocked_unidir) ?
            cnx->max_streams_unidir_local : cnx->max_streams_bidir_local;
        if (stream_limit > local_limit) {
            picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_STREAM_LIMIT_ERROR, frame_id);
        }
    }
    return bytes;
}


const uint8_t* picoquic_skip_0len_frame(const uint8_t* bytes, const uint8_t* bytes_max)
{
    uint8_t frame = bytes[0];
    do {
        bytes++;
    } while (bytes < bytes_max && *bytes == frame);
    return bytes;
}

/* Handling of Handshake Done frame. 
 * The decode function is defined here, as well as a queue function.
 * There is no prepare function or skip function for this single byte frame.
 */
const uint8_t* picoquic_decode_handshake_done_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, uint64_t current_time)
{
    if (!cnx->client_mode) {
        DBG_PRINTF("Handshake done (0x%x) not expected from client", picoquic_frame_type_handshake_done);
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION, picoquic_frame_type_handshake_done);
        bytes = NULL;
    }
    else {
        bytes++;

        /* The connection is now confirmed */
        if (cnx->cnx_state == picoquic_state_client_ready_start) {
            /* Transition to client ready state.
             * The handshake is complete, all the handshake packets are implicitly acknowledged */
            picoquic_ready_state_transition(cnx, current_time);
        }
        else if (cnx->cnx_state < picoquic_state_client_ready_start) {
            DBG_PRINTF("Handshake done (0x%x) not expected in state %d", picoquic_frame_type_handshake_done, cnx->cnx_state);
            picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION, picoquic_frame_type_handshake_done);
            bytes = NULL;
        }
    }
    return bytes;
}

int picoquic_queue_handshake_done_frame(picoquic_cnx_t* cnx)
{
    uint8_t frame_buffer = picoquic_frame_type_handshake_done;

    return picoquic_queue_misc_frame(cnx, &frame_buffer, 1, 0, picoquic_packet_context_application);
}

/* Handling of datagram frames.
 * We follow the spec in
 * https://datatracker.ietf.org/doc/html/draft-ietf-quic-datagram
 */

const uint8_t* picoquic_skip_datagram_frame(const uint8_t* bytes, const uint8_t* bytes_max)
{
    uint8_t frame_id = *bytes++;
    unsigned int has_length = frame_id & 1;

    if (has_length) {
        uint64_t length = 0;
        if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &length)) != NULL) {
            bytes = picoquic_frames_fixed_skip(bytes, bytes_max, length);
        }
    }
    else {
        bytes = bytes_max;
    }

    return bytes;
}

uint8_t* picoquic_decode_datagram_frame_header(uint8_t* bytes, const uint8_t* bytes_max,
    uint8_t* frame_id, uint64_t* length)
{
    if (bytes != NULL) {
        *frame_id = *bytes++;
        if ((*frame_id) & 1) {
            if ((bytes = (uint8_t *)picoquic_frames_varint_decode(bytes, bytes_max, length)) != NULL &&
                picoquic_frames_fixed_skip(bytes, bytes_max, *length) == NULL) {
                bytes = NULL;
            }
        }
        else {
            *length = bytes_max - bytes;
        }
    }
    return bytes;
}

const uint8_t* picoquic_decode_datagram_frame(picoquic_cnx_t* cnx, picoquic_path_t * path_x, const uint8_t* bytes, const uint8_t* bytes_max)
{
    uint8_t frame_id = *bytes++;
    unsigned int has_length = frame_id & 1;
    uint64_t length = 0;

    if (has_length) {
        if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &length)) == NULL ||
            length > (uint64_t)(bytes_max - bytes)) {
            picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR,
                frame_id);
            bytes = NULL;
        }
        else if (length >= cnx->local_parameters.max_datagram_frame_size) {
            picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION,
                frame_id);
            bytes = NULL;
        }
    }
    else {
        length = bytes_max - bytes;
        if (length >= cnx->local_parameters.max_datagram_frame_size) {
            picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION,
                frame_id);
            bytes = NULL;
        }
    }

    if (bytes != NULL) {
        /* submit the data to the app */
        if (cnx->callback_fn(cnx, (cnx->are_path_callbacks_enabled)?path_x->unique_path_id:0, (uint8_t*)bytes,
            (size_t)length, picoquic_callback_datagram, cnx->callback_ctx, NULL) != 0) {
            picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_INTERNAL_ERROR, picoquic_frame_type_datagram);
            bytes = NULL;
        }
    }
    if (bytes != NULL){
        bytes += length;
    }

    return bytes;
}

uint8_t * picoquic_format_datagram_frame(uint8_t* bytes, uint8_t* bytes_max, int* more_data, int* is_pure_ack, size_t length, const uint8_t* src)
{
    uint8_t* bytes0 = bytes;

    if ((bytes = picoquic_frames_uint8_encode(bytes, bytes_max, picoquic_frame_type_datagram_l)) != NULL &&
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, length)) != NULL &&
        (bytes = picoquic_frames_fixed_copy(bytes, bytes_max, src, length)) != NULL) {
        *is_pure_ack = 0;
    }
    else {
        *more_data = 1;
        bytes = bytes0;
    }

    return bytes;
}

int picoquic_queue_datagram_frame(picoquic_cnx_t * cnx, size_t length, const uint8_t * src)
{
    int ret = 0;
    PICOQUIC_THREAD_CHECK(cnx->quic);

    if (length > PICOQUIC_DATAGRAM_QUEUE_CAUTIOUS_LENGTH) {
        if (length >= cnx->local_parameters.max_datagram_frame_size ||
            length >= cnx->remote_parameters.max_datagram_frame_size ||
            length + 21 + cnx->quic->local_cnxid_length > cnx->path[0]->send_mtu) {
            ret = PICOQUIC_ERROR_DATAGRAM_TOO_LONG;
        }
    }
    if (ret == 0) {
        size_t consumed = 0;
        uint8_t frame_buffer[PICOQUIC_MAX_PACKET_SIZE];
        int more_data = 0;
        int is_pure_ack = 1;
        uint8_t* bytes_next = picoquic_format_datagram_frame(frame_buffer, frame_buffer + sizeof(frame_buffer), &more_data, &is_pure_ack, length, src);
        consumed = bytes_next - frame_buffer;

        if (cnx->remote_parameters_received && consumed > cnx->remote_parameters.max_datagram_frame_size) {
            ret = PICOQUIC_ERROR_DATAGRAM_TOO_LONG;
        }
        else if (consumed > 0) {
            ret = picoquic_queue_misc_or_dg_frame(cnx, &cnx->first_datagram, &cnx->last_datagram,
                frame_buffer, consumed, 0, picoquic_packet_context_application);
        }
        else {
            ret = PICOQUIC_ERROR_FRAME_BUFFER_TOO_SMALL;
        }
    }
    return ret;
}

/* TODO: this is overly complicated because the datagram queue stores frames instead of datagram content */

/* Drop the datagrams queued before the peer limit was known, if they exceed it */
void picoquic_drop_queued_datagrams_too_long(picoquic_cnx_t* cnx)
{
    picoquic_misc_frame_header_t* misc_frame = cnx->first_datagram;

    while (misc_frame != NULL) {
        picoquic_misc_frame_header_t* next_frame = misc_frame->next_misc_frame;

        if (misc_frame->length > cnx->remote_parameters.max_datagram_frame_size) {
            picoquic_log_app_message(cnx, "Deleting queued datagram frame length %zu, peer limit %u",
                misc_frame->length, (unsigned int)cnx->remote_parameters.max_datagram_frame_size);
            picoquic_delete_misc_or_dg(&cnx->first_datagram, &cnx->last_datagram, misc_frame);
        }
        misc_frame = next_frame;
    }
}

uint8_t * picoquic_format_first_datagram_frame(picoquic_cnx_t* cnx, uint8_t* bytes,
    uint8_t *bytes_max, int is_first_in_packet, int * more_data, int * is_pure_ack)
{
    if (bytes + cnx->first_datagram->length <= bytes_max) {
        bytes = picoquic_format_first_misc_or_dg_frame(bytes, bytes_max, more_data, is_pure_ack,
            cnx->first_datagram, &cnx->first_datagram, &cnx->last_datagram);
    } else {
        int is_sent = 0;
        uint8_t* frame_content = ((uint8_t*)cnx->first_datagram) + sizeof(picoquic_misc_frame_header_t);

        if (frame_content[0] == picoquic_frame_type_datagram_l) {
            /* It might be possible to squeeze the size by removing the length */
            size_t header_length = 1 + picoquic_varint_skip(frame_content + 1);
            size_t data_length = cnx->first_datagram->length - header_length;
            size_t min_length = data_length + 1;

            if (bytes + min_length <= bytes_max) {
                while (bytes + min_length < bytes_max) {
                    *bytes++ = picoquic_frame_type_padding;
                }
                *bytes++ = picoquic_frame_type_datagram;
                if ((bytes = picoquic_frames_fixed_copy(bytes, bytes_max, frame_content + header_length, data_length)) != NULL) {
                    picoquic_delete_misc_or_dg(&cnx->first_datagram, &cnx->last_datagram, cnx->first_datagram);
                    is_sent = 1;
                }
            }
        }
        if (!is_sent && is_first_in_packet) {
            picoquic_log_app_message(cnx, "Deleting datagram length %zu, larger than %zu, MTU %zu",
                cnx->first_datagram->length, bytes_max - bytes, cnx->path[0]->send_mtu);
            picoquic_delete_misc_or_dg(&cnx->first_datagram, &cnx->last_datagram, cnx->first_datagram);
        }

        *more_data |= (cnx->first_datagram != NULL);
    }

    return bytes;
}

/* Provide a datagram buffer for the length specified by the application.
 * The stack called with a pointer to the available space, which may extend
 * to the end of the packet. There are several interesting cases:
 * - if type + coded length + required space exceeds available:
 *     MUST use "undetermined length" encoding.
 *     if length < available space: 
 *         add bits of padding in front of the type field,
 *     return the buffer after type.
 * - else:
 *     set the low level type bit to 1 to show presence of length
 *     encode the length after the type
 *     return the buffer after length   
 */

typedef struct st_picoquic_datagram_buffer_argument_t {
    picoquic_cnx_t* cnx;
    picoquic_path_t* path_x;
    uint8_t* bytes0; /* Points to the beginning of the encoding of the datagram frame */
    uint8_t* bytes; /* Position after encoding the datagram frame type */
    uint8_t* bytes_max; /* Pointer to the end of the packet */
    uint8_t* after_data; /* Pointer to end of data written by app */
    size_t allowed_space; /* Data size from bytes to end of packet */
    int is_active; /* Whether the application has more datagrams ready to send or not. */
    int is_old_api; /* Whether the old buffer API was called. */
    int was_called; /* Whether the API was called. */
} picoquic_datagram_buffer_argument_t;

uint8_t* picoquic_provide_datagram_buffer_ex(void* context, size_t length, picoquic_datagram_active_enum is_active)
{
    picoquic_datagram_buffer_argument_t* data_ctx = (picoquic_datagram_buffer_argument_t*)context;
    uint8_t* buffer = NULL;

    data_ctx->is_active = ((int)is_active) & 1;
    data_ctx->was_called = 1;

    if (!data_ctx->is_old_api) {
        /* We apply the state change at this point, rather than after the return of the
        * callback, so as to minimize "developer surprise". If the  application calls
        * "picoquic_mark_datagram_ready" after this call, the value set by the
        * application will stick.
        * There are two active flag: global, if the application is ready to send datagrams
        * on any stream, and per path, if the application wants to send datagrams
        * again on that path.
        */
        data_ctx->cnx->is_datagram_ready = is_active;
        if (data_ctx->path_x != NULL) {
            data_ctx->path_x->is_datagram_ready = ((int)is_active)>>1;
        }
    }

    if (length > 0 && length <= data_ctx->allowed_space) {
        /* Compute the length of header and length field */
        uint8_t* after_length = picoquic_frames_varint_encode(
            data_ctx->bytes, data_ctx->bytes_max, length);
        if (after_length == NULL || after_length + length > data_ctx->bytes_max) {
            /* Too long! */
            uint8_t* bytes = picoquic_frames_varint_encode(data_ctx->bytes0,
                data_ctx->bytes_max, picoquic_frame_type_datagram);
            uint8_t* tail = bytes + length;
            if (tail < data_ctx->bytes_max) {
                size_t delta = data_ctx->bytes_max - tail;
                memset(data_ctx->bytes0, picoquic_frame_type_padding, delta);
                bytes = picoquic_frames_varint_encode(data_ctx->bytes0 + delta,
                    data_ctx->bytes_max, picoquic_frame_type_datagram);
            }
            data_ctx->after_data = bytes + length;
            buffer = bytes;
        }
        else {
            buffer = after_length;
            data_ctx->after_data = after_length + length;
        }
    }

    return buffer;
}

uint8_t* picoquic_provide_datagram_buffer(void* context, size_t length)
{
    return picoquic_provide_datagram_buffer_ex(context, length, picoquic_datagram_not_active);
}

/* Ready for datagram callback.
 * Called if the application has declared such readiness.
 * Provides context in "buffer" space
 * Application will then call picoquic_provide_datagram_buffer if
 * datagram is actually available, and then fill the number of specified.
 * The picoquic_provide_datagram_buffer will set the "still listening" bit
 */

uint8_t* picoquic_format_ready_datagram_frame(picoquic_cnx_t* cnx, picoquic_path_t * path_x, uint8_t* bytes,
    uint8_t* bytes_max, int* more_data, int* is_pure_ack, int * ret)
{
    uint8_t* bytes0 = bytes;

    if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, picoquic_frame_type_datagram_l)) == NULL ||
        bytes + 16 > bytes_max){
        bytes = bytes0;
        *more_data = 1;
    }
    else {
        /* Compute the length */
        size_t allowed_space = bytes_max - bytes;
        picoquic_datagram_buffer_argument_t datagram_data_context;

        if (allowed_space >= cnx->remote_parameters.max_datagram_frame_size) {
            /* Cap the payload so that type, length and payload stay within the peer limit */
            size_t room = (cnx->remote_parameters.max_datagram_frame_size > 0) ?
                cnx->remote_parameters.max_datagram_frame_size - 1 : 0;
            allowed_space = (room > 0) ? room - picoquic_frames_varint_encode_length(room - 1) : 0;
        }

        datagram_data_context.cnx = cnx;
        datagram_data_context.path_x = path_x;
        datagram_data_context.bytes0 = bytes0;
        datagram_data_context.bytes = bytes;
        datagram_data_context.bytes_max = bytes_max;
        datagram_data_context.allowed_space = allowed_space;
        datagram_data_context.after_data = bytes0;
        datagram_data_context.is_active = 0;
        datagram_data_context.is_old_api = 0;
        datagram_data_context.was_called = 0;

        if ((cnx->callback_fn)(cnx, (cnx->are_path_callbacks_enabled)?path_x->unique_path_id:0, (uint8_t*)&datagram_data_context, allowed_space,
            picoquic_callback_prepare_datagram, cnx->callback_ctx, NULL) != 0) {
            /* something went wrong */
            picoquic_log_app_message(cnx, "Prepare datagram returns error 0x%x", PICOQUIC_TRANSPORT_INTERNAL_ERROR);
            *ret = picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_INTERNAL_ERROR, 0);
            bytes = bytes0; /* CHECK: SHOULD THIS BE NULL ? */
        }
        else {
            bytes = datagram_data_context.after_data;
            if (bytes > bytes0) {
                *is_pure_ack = 0;
            }

            if (datagram_data_context.is_old_api || !datagram_data_context.was_called) {
                *more_data |= cnx->is_datagram_ready;
            }
            else {
                *more_data |= datagram_data_context.is_active;
            }
        }
    }

    return bytes;
}

/* ACK Frequency frames 
 */
const uint8_t* picoquic_skip_ack_frequency_frame(const uint8_t* bytes, const uint8_t* bytes_max)
{
    /* This code assumes that the frame type is already skipped */
    if ((bytes = picoquic_frames_varint_skip(bytes, bytes_max)) != NULL &&
        (bytes = picoquic_frames_varint_skip(bytes, bytes_max)) != NULL &&
        (bytes = picoquic_frames_varint_skip(bytes, bytes_max)) != NULL) {
        bytes = picoquic_frames_varint_skip(bytes, bytes_max);
    }
    return bytes;
}

const uint8_t* picoquic_parse_ack_frequency_frame(const uint8_t* bytes, const uint8_t* bytes_max,
    uint64_t* seq, uint64_t* packets, uint64_t* microsec, uint8_t * ignore_order, uint64_t *reordering_threshold)
{
    *reordering_threshold = 0;
    if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, seq)) != NULL &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, packets)) != NULL &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, microsec)) != NULL &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, reordering_threshold)) != NULL){
        *ignore_order = (*reordering_threshold == 0);
    }
    return bytes;
}

const uint8_t* picoquic_decode_ack_frequency_frame(const uint8_t* bytes, const uint8_t* bytes_max, picoquic_cnx_t * cnx)
{
    uint64_t seq = 0;
    uint64_t packets = 0;
    uint64_t microsec = 0;
    uint8_t ignore_order = 0;
    uint64_t reordering_threshold = 0;

    /* This code assumes that the frame type is already skipped */
    if ((bytes = picoquic_parse_ack_frequency_frame(bytes, bytes_max, &seq, &packets, &microsec, &ignore_order, &reordering_threshold)) != NULL){
        if (cnx->local_parameters.min_ack_delay == 0 ||
            microsec < cnx->local_parameters.min_ack_delay ||
            packets == 0 ||
            ignore_order > 1) {
            picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR,
                picoquic_frame_type_ack_frequency);
            bytes = NULL;
        }
        else {
            int64_t delta = seq - cnx->ack_frequency_sequence_remote;
            if (delta > 0) {
                cnx->ack_frequency_sequence_remote = seq;
                cnx->ack_gap_remote = packets;
                cnx->ack_delay_remote = microsec;
                cnx->ack_ignore_order_remote = (ignore_order) ? 1 : 0;
                cnx->ack_reordering_threshold_remote = reordering_threshold;
                /* Keep track of statistics on ACK parameters */
                if (packets > cnx->max_ack_gap_remote) {
                    cnx->max_ack_gap_remote = packets;
                }
                if (microsec > cnx->max_ack_delay_remote) {
                    cnx->max_ack_delay_remote = microsec;
                }
                else if (microsec < cnx->min_ack_delay_remote) {
                    cnx->min_ack_delay_remote = microsec;
                }
            }
        }
    }
    return bytes;
}

uint8_t* picoquic_format_ack_frequency_frame(picoquic_cnx_t* cnx, uint8_t* bytes, uint8_t* bytes_max, int* more_data)
{
    uint8_t* bytes0 = bytes;
    uint64_t seq = cnx->ack_frequency_sequence_local + 1;
    uint64_t ack_gap;
    uint64_t ack_delay_max;
    uint64_t reordering_threshold = (cnx->ack_ignore_order_local) ? 0 : 1;

    /* Compute the desired value of the ack frequency*/
    picoquic_compute_ack_gap_and_delay(cnx, cnx->path[0]->rtt_min, cnx->remote_parameters.min_ack_delay,
        cnx->path[0]->bandwidth_estimate, 1, &ack_gap, &ack_delay_max);

    /* Only lower the gap if it is at least halved, to avoid sending too many updates */
    if (ack_gap < cnx->ack_gap_local && 2 * ack_gap > cnx->ack_gap_local) {
        ack_gap = cnx->ack_gap_local;
    }

    if (ack_gap == cnx->ack_gap_local &&
        ack_delay_max >= (7*cnx->ack_frequency_delay_local)/8 &&
        ack_delay_max <= (9* cnx->ack_frequency_delay_local) / 8) {
        cnx->is_ack_frequency_updated = 0;
    }
    else {
        if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, picoquic_frame_type_ack_frequency)) != NULL &&
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, seq)) != NULL &&
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, ack_gap)) != NULL &&
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, ack_delay_max)) != NULL &&
            (bytes = picoquic_frames_varint_encode(bytes, bytes_max, reordering_threshold)) != NULL) {
            uint64_t previous_max_ack_delay = picoquic_peer_max_ack_delay(cnx);

            cnx->ack_frequency_sequence_local = seq;
            cnx->ack_gap_local = ack_gap;
            cnx->ack_frequency_delay_local = ack_delay_max;
            if (ack_delay_max > cnx->ack_frequency_delay_max) {
                cnx->ack_frequency_delay_max = ack_delay_max;
            }
            if (ack_delay_max > previous_max_ack_delay) {
                /* The peer may use the larger delay before the next RTT update sets the timers */
                for (int i = 0; i < cnx->nb_paths; i++) {
                    cnx->path[i]->retransmit_timer += ack_delay_max - previous_max_ack_delay;
                }
            }
            cnx->is_ack_frequency_updated = 0;
            if (ack_gap > cnx->max_ack_gap_local) {
                cnx->max_ack_gap_local = ack_gap;
            }
            if (ack_delay_max < cnx->min_ack_delay_local) {
                cnx->min_ack_delay_local = ack_delay_max;
            }
            if (ack_delay_max > cnx->max_ack_delay_local) {
                cnx->max_ack_delay_local = ack_delay_max;
            }
        }
        else {
            bytes = bytes0;
            *more_data = 1;
        }
    }
    return bytes;
}

int picoquic_process_ack_of_ack_frequency_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, size_t bytes_max, size_t* consumed)
{
    int ret = 0;
    uint64_t seq;
    uint64_t packets;
    uint64_t microsec;
    uint8_t ignore_order;
    uint64_t reordering_threshold;
    const uint8_t* bytes_next = picoquic_frames_varint_skip(bytes, bytes + bytes_max);

    if (bytes_next != NULL &&
        (bytes_next = picoquic_parse_ack_frequency_frame(bytes_next, bytes + bytes_max,
            &seq, &packets, &microsec, &ignore_order, &reordering_threshold)) != NULL) {
        *consumed = bytes_next - bytes;
        /* If an older frame is acknowledged, the peer may already use the values of the frames sent after it */
        if (seq == cnx->ack_frequency_sequence_local) {
            cnx->ack_frequency_delay_max = microsec;
        }
    }
    else {
        /* Internal error -- cannot parse the stored packet */
        *consumed = bytes_max;
        ret = -1;
    }

    return ret;
}

/* Immediate ACK frame
 */
const uint8_t* picoquic_skip_immediate_ack_frame(const uint8_t* bytes, const uint8_t* UNUSED(bytes_max))
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(bytes_max);
#endif
    /* This code assumes that the frame type is already skipped */
    return bytes;
}

const uint8_t* picoquic_decode_immediate_ack_frame(const uint8_t* bytes, picoquic_cnx_t * cnx,
    picoquic_path_t * path_x, uint64_t current_time)
{
    /* This code assumes that the frame type is already skipped */
    if (bytes != NULL){
        if (cnx->local_parameters.min_ack_delay == 0) {
            picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION,
                picoquic_frame_type_immediate_ack);
            bytes = NULL;
        }
        else {
            /* set the immediate ACK requested flag */
            cnx->is_immediate_ack_required = 1;
            picoquic_set_ack_needed(cnx, current_time, picoquic_packet_context_application, path_x, 1);
        }
    }
    return bytes;
}

uint8_t* picoquic_format_immediate_ack_frame(uint8_t* bytes, uint8_t* bytes_max, int * more_data)
{
    uint8_t* bytes_0 = bytes;
    if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, picoquic_frame_type_immediate_ack)) == NULL) {
        bytes = bytes_0;
        *more_data = 1;
    }
    return bytes;
}


/* Time stamp frames
 */
const uint8_t* picoquic_decode_time_stamp_frame(const uint8_t* bytes, const uint8_t* bytes_max, picoquic_cnx_t* cnx,
    picoquic_packet_data_t * packet_data)
{
    uint64_t time_stamp = 0;

    /* This code assumes that the frame type is already skipped */
    if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &time_stamp)) != NULL) {
        if (!cnx->is_time_stamp_enabled) {
            picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION,
                picoquic_frame_type_time_stamp);
            bytes = NULL;
        }
        else if (time_stamp > (UINT64_MAX >> cnx->remote_parameters.ack_delay_exponent)) {
            /* Value up to 2^62-1, exponent up to 20: the shift would overflow. */
            picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR,
                picoquic_frame_type_time_stamp);
            bytes = NULL;
        }
        else {
            time_stamp <<= cnx->remote_parameters.ack_delay_exponent;

            if (time_stamp > packet_data->last_time_stamp_received) {
                packet_data->last_time_stamp_received = time_stamp;
            }
        }
    }
    return bytes;
}

uint8_t* picoquic_format_time_stamp_frame(picoquic_cnx_t* cnx, uint8_t* bytes, uint8_t* bytes_max, int* more_data, uint64_t current_time)
{
    uint64_t time_stamp = (current_time - cnx->start_time) >> cnx->local_parameters.ack_delay_exponent;

    return picoquic_format_single_varint_frame(bytes, bytes_max, picoquic_frame_type_time_stamp, time_stamp, more_data);
}

/* Multipath PATH ABANDON frames
 */

/* Shared by every frame that is a type followed by exactly two varint payload fields */
static uint8_t* picoquic_format_dual_varint_frame(uint8_t* bytes, const uint8_t* bytes_max,
    uint64_t frame_type, uint64_t value1, uint64_t value2, int* more_data)
{
    uint8_t* bytes0 = bytes;
    if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, frame_type)) == NULL ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, value1)) == NULL ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, value2)) == NULL) {
        bytes = bytes0;
        *more_data = 1;
    }
    return bytes;
}

/* Same shape, decode side: bytes points past the frame type, already skipped by the caller */
static const uint8_t* picoquic_skip_dual_varint_frame(const uint8_t* bytes, const uint8_t* bytes_max)
{
    if ((bytes = picoquic_frames_varint_skip(bytes, bytes_max)) != NULL) {
        bytes = picoquic_frames_varint_skip(bytes, bytes_max);
    }
    return bytes;
}

static const uint8_t* picoquic_decode_dual_varint_frame(const uint8_t* bytes, const uint8_t* bytes_max,
    uint64_t* value1, uint64_t* value2)
{
    if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, value1)) != NULL) {
        bytes = picoquic_frames_varint_decode(bytes, bytes_max, value2);
    }
    return bytes;
}

const uint8_t* picoquic_skip_path_abandon_frame(const uint8_t* bytes, const uint8_t* bytes_max)
{
    return picoquic_skip_dual_varint_frame(bytes, bytes_max);
}

const uint8_t* picoquic_decode_path_abandon_frame(const uint8_t* bytes, const uint8_t* bytes_max,
    picoquic_cnx_t* cnx, uint64_t current_time)
{
    uint64_t unique_path_id;
    uint64_t reason = 0;

    /* This code assumes that the frame type is already skipped */

    if (!cnx->is_multipath_enabled) {
        /* Frame is unexpected */
        picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION,
            picoquic_frame_type_path_abandon, "multipath not negotiated");
    }
    else if ((bytes = picoquic_decode_dual_varint_frame(bytes, bytes_max, &unique_path_id, &reason)) == NULL) {
        /* Bad frame encoding */
        picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR,
            picoquic_frame_type_path_abandon, "bad abandon frame");
    }
    else if (unique_path_id > cnx->max_path_id_local) {
        /* Invalid path ID */
        picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION,
            picoquic_frame_type_path_abandon, "Path ID over limit");
        bytes = NULL;
    }
    else {
        /* process the abandon frame */
        int path_index = picoquic_find_path_by_unique_id(cnx, unique_path_id);
        if (path_index >= 0) {
            if (!cnx->path[path_index]->path_is_demoted) {
                if (picoquic_is_last_usable_path(cnx, path_index)) {
                    /* The peer is asking us to abandon our only remaining
                     * path. There would be nothing left to carry on the
                     * connection, so close it instead of demoting the path
                     * -- the peer is reachable (it just sent this frame),
                     * so a proper close, with a reason phrase to help
                     * debugging, is possible here. */
                    picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_APPLICATION_ABANDON,
                        picoquic_frame_type_path_abandon, "last path was abandoned by peer");
                }
                else {
                    /* The peer is asking to abandon an existing path */
                    cnx->path[path_index]->path_abandon_received = 1;
                    picoquic_demote_path(cnx, path_index, current_time, 0);
                }
            }
            else if (!cnx->path[path_index]->path_abandon_received) {
                cnx->path[path_index]->path_abandon_received = 1;
            }
            else {
                /* Already abandoned... */
                picoquic_log_app_message(cnx, "Ignore redundant abandon path with ID: %" PRIu64,
                    unique_path_id);
            }
        }
        else {
            /* The path is either not created yet or already deleted. This is not an
             * error because the path ID is valid. We may need to delete the
             * stash of CID, send an Abandon frame, etc. */
            picoquic_local_cnxid_list_t* local_cnxid_list =
                picoquic_find_or_create_local_cnxid_list(cnx, unique_path_id, 0);
            if (local_cnxid_list == NULL) {
                /* Already deleted. Add line in log for debug */
                picoquic_log_app_message(cnx, "Ignore abandon path with deleted ID: %" PRIu64,
                    unique_path_id);
            }
            else {
                if (!local_cnxid_list->is_demoted) {
                    /* Do the demotion work of a local cnxid. */
                    if (picoquic_demote_local_cnxid_list(cnx, unique_path_id, 0) != 0) {
                        /* Sorry, this is a local error */
                        bytes = NULL;
                    }
                }
                /* The path id was demoted. We can clear the list of local ID */
                picoquic_delete_local_cnxid_list(cnx, local_cnxid_list);
            }
        }
    }
    return bytes;
}

uint8_t* picoquic_format_path_abandon_frame(uint8_t* bytes, uint8_t* bytes_max, int* more_data,
    uint64_t path_id, uint64_t reason)
{
    return picoquic_format_dual_varint_frame(bytes, bytes_max, picoquic_frame_type_path_abandon, path_id, reason, more_data);
}

int picoquic_queue_path_abandon_frame(picoquic_cnx_t* cnx,
    uint64_t unique_path_id, uint64_t reason)
{
    int ret = 0;
    uint8_t buffer[512];
    uint8_t* end_bytes;
    int more_data = 0;
    end_bytes = picoquic_format_path_abandon_frame(buffer, buffer + sizeof(buffer), &more_data,
        unique_path_id, reason);
    if (end_bytes == buffer ||
        picoquic_queue_misc_frame(cnx, buffer, end_bytes - buffer, 0,
            picoquic_packet_context_application) != 0) {
        /* Could not format or could not queue. Internal error. */
        ret = -1;
    }
    return ret;
}

/* Repeat a lost PATH_ABANDON until acked, even if the peer abandoned the path too */
int picoquic_path_abandon_frame_needs_repeat(picoquic_cnx_t* cnx, const uint8_t* bytes,
    const uint8_t* bytes_max, int* no_need_to_repeat)
{
    uint64_t unique_path_id = 0;
    uint64_t reason = 0;

    *no_need_to_repeat = 0;
    if (picoquic_decode_dual_varint_frame(bytes, bytes_max, &unique_path_id, &reason) == NULL) {
        /* Malformed frame, do not retransmit */
        *no_need_to_repeat = 1;
    }
    else {
        int path_index = picoquic_find_path_by_unique_id(cnx, unique_path_id);

        if (path_index >= 0 && cnx->path[path_index]->path_abandon_acked) {
            *no_need_to_repeat = 1;
        }
    }
    return 0;
}

int picoquic_process_ack_of_path_abandon_frame(picoquic_cnx_t* cnx, const uint8_t* bytes,
    size_t bytes_max, size_t* consumed)
{
    int ret = 0;
    uint64_t unique_path_id = 0;
    uint64_t reason = 0;
    const uint8_t* bytes_next = picoquic_frames_varint_skip(bytes, bytes + bytes_max);

    if (bytes_next != NULL &&
        (bytes_next = picoquic_decode_dual_varint_frame(bytes_next, bytes + bytes_max, &unique_path_id, &reason)) != NULL) {
        int path_index = picoquic_find_path_by_unique_id(cnx, unique_path_id);

        if (path_index >= 0) {
            cnx->path[path_index]->path_abandon_acked = 1;
        }
        *consumed = bytes_next - bytes;
    }
    else {
        /* Internal error -- cannot parse the stored packet */
        *consumed = bytes_max;
        ret = -1;
    }
    return ret;
}

/* Multipath PATH BACKUP and AVAILABLE frames
*/
uint8_t* picoquic_format_path_available_or_backup_frame(
    uint8_t* bytes, const uint8_t* bytes_max, uint64_t frame_type,
    uint64_t path_id, uint64_t sequence, int* more_data)
{
    return picoquic_format_dual_varint_frame(bytes, bytes_max, frame_type, path_id, sequence, more_data);
}

int picoquic_queue_path_available_or_backup_frame(
    picoquic_cnx_t * cnx, picoquic_path_t * path_x, picoquic_path_status_enum status)
{
    int ret = 0;

    if (path_x->first_tuple->p_remote_cnxid == NULL) {
        ret = -1;
    }
    else {
        /* Buffer sized so the call to format always succeeds */
        uint8_t frame_buffer[256];
        uint64_t frame_type = (status == picoquic_path_status_available) ?
            picoquic_frame_type_path_available : picoquic_frame_type_path_backup;
        uint64_t sequence = cnx->status_sequence_to_send_next++;
        uint64_t path_id = (cnx->is_multipath_enabled)?
            path_x->unique_path_id :
            path_x->first_tuple->p_remote_cnxid->sequence;
        int is_pure_ack = 0;
        int more_data = 0;
        uint8_t* bytes_next = picoquic_format_path_available_or_backup_frame(
            frame_buffer, frame_buffer + sizeof(frame_buffer), frame_type, path_id, sequence, &more_data);
        size_t consumed = bytes_next - frame_buffer;
        ret = picoquic_queue_misc_frame(cnx, frame_buffer, consumed, is_pure_ack,
                picoquic_packet_context_application);
        if (ret == 0) {
            path_x->status_sequence_sent_last = sequence;
        }
    }

    return ret;
}

const uint8_t* picoquic_skip_path_available_or_backup_frame(const uint8_t* bytes, const uint8_t* bytes_max)
{
    return picoquic_skip_dual_varint_frame(bytes, bytes_max);
}

const uint8_t* picoquic_decode_path_available_or_backup_frame(const uint8_t* bytes, const uint8_t* bytes_max,
    uint64_t frame_id64, picoquic_cnx_t* cnx)
{
    uint64_t path_id;
    uint64_t sequence;

    /* This code assumes that the frame type is already skipped */

    if (!cnx->is_multipath_enabled) {
        /* Frame is unexpected */
        picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION,
            frame_id64, "multipath not negotiated");
    }
    else if ((bytes = picoquic_decode_dual_varint_frame(bytes, bytes_max, &path_id, &sequence)) == NULL) {
        /* Bad frame encoding */
        picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR,
            frame_id64, "bad status frame");
    }
    else {
        /* process the status frame */
        int path_number = picoquic_find_path_by_unique_id(cnx, path_id);
        if (path_number < 0) {
            /* Invalid path ID. Just ignore this frame. Add line in log for debug */
            picoquic_log_app_message(cnx, "Ignore path %s frame with invalid ID: %" PRIu64,
                (frame_id64 == picoquic_frame_type_path_available)?"available":"backup", path_id);
        }
        else {
            if (cnx->path[path_number]->status_sequence_to_receive_next > sequence) {
                /* Old frame, ignore. */
            }
            else {
                /* Status will be set to 1 for backup, 0 for available.
                 * Default status is 0.
                 */
                cnx->path[path_number]->status_sequence_to_receive_next = sequence + 1;
                cnx->path[path_number]->path_is_backup = (frame_id64 == picoquic_frame_type_path_available) ? 0:1;
            }
        }
    }
    return bytes;
}

int picoquic_path_available_or_backup_frame_need_repeat(picoquic_cnx_t* cnx, const uint8_t* bytes,
    const uint8_t* bytes_max, int* no_need_to_repeat)
{
    int ret = 0;
    uint64_t path_id = 0;
    uint64_t sequence = 0;

    *no_need_to_repeat = 0;

    if ((bytes = picoquic_decode_dual_varint_frame(bytes, bytes_max, &path_id, &sequence)) == NULL){
        /* Malformed frame, do not retransmit */
        *no_need_to_repeat = 1;
    }
    else {
        /* check whether this is the last frame sent on path */
        int path_number = picoquic_find_path_by_unique_id(cnx, path_id);
        if (path_number < 0 ||
            cnx->path[path_number]->status_sequence_sent_last != sequence ||
            cnx->path[path_number]->path_is_demoted) {
            /* If the path is not there anymore, or is demoted, or
             * this is not the last status, no point repeating the frame. */
            *no_need_to_repeat = 1;
        }
    }
    return ret;
}

/* MAX PATHS frame */
uint8_t* picoquic_format_max_path_id_frame(
    uint8_t* bytes, const uint8_t* bytes_max, uint64_t max_path_id, int * more_data)
{
    return picoquic_format_single_varint_frame(bytes, bytes_max, picoquic_frame_type_max_path_id, max_path_id, more_data);
}

int picoquic_queue_max_path_id_frame(
    picoquic_cnx_t* cnx)
{
    /* Frame buffer sized so the code will always succeed */
    int ret = 0;
    uint8_t frame_buffer[256];
    int is_pure_ack = 0;
    int more_data = 0;
    uint8_t* bytes_next = picoquic_format_max_path_id_frame(
        frame_buffer, frame_buffer + sizeof(frame_buffer), cnx->max_path_id_local, & more_data);
    size_t consumed = bytes_next - frame_buffer;
    ret = picoquic_queue_misc_frame(cnx, frame_buffer, consumed, is_pure_ack,
        picoquic_packet_context_application);
    return ret;
}

const uint8_t* picoquic_decode_max_path_id_frame(const uint8_t* bytes, const uint8_t* bytes_max,
    picoquic_cnx_t* cnx)
{
    uint64_t max_path_id;

    /* This code assumes that the frame type is already skipped */

    if (!cnx->is_multipath_enabled) {
        /* Frame is unexpected */
        picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION,
            picoquic_frame_type_max_path_id, "unique path_id not negotiated");
    }
    else if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &max_path_id)) == NULL) {
        /* Bad frame encoding */
        picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR,
            picoquic_frame_type_max_path_id, "bad max paths frame");
    }
    else {
        /* process the max paths frame */
        if (cnx->max_path_id_remote < max_path_id) {
            cnx->max_path_id_remote = max_path_id;
        }
    }
    return bytes;
}

int picoquic_max_path_id_frame_needs_repeat(picoquic_cnx_t* cnx, const uint8_t* bytes,
    const uint8_t* bytes_max, int* no_need_to_repeat)
{
    int ret = 0;
    uint64_t max_path_id = 0;

    *no_need_to_repeat = 0;

    if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &max_path_id)) == NULL){
        /* Malformed frame, do not retransmit */
        *no_need_to_repeat = 1;
    }
    else {
        /* check whether this is the last frame sent, and whether we already
         * have received an ack */
        if (max_path_id < cnx->max_path_id_local || max_path_id <= cnx->max_path_id_acknowledged){
            *no_need_to_repeat = 1;
        }
    }
    return ret;
}


int picoquic_process_ack_of_max_path_id_frame(picoquic_cnx_t* cnx, const uint8_t* bytes,
    size_t bytes_max, size_t* consumed)
{
    int ret = 0;
    uint64_t max_path_id = 0;

    const uint8_t * bytes_next = picoquic_decode_single_varint_frame(bytes, bytes + bytes_max, &max_path_id);

    if (bytes_next != NULL){
        if (cnx->max_path_id_acknowledged < max_path_id) {
            cnx->max_path_id_acknowledged = max_path_id;
        }
        *consumed = bytes_next - bytes;
    }
    else {
        /* Internal error -- cannot parse the stored packet */
        *consumed = bytes_max;
        ret = -1;
    }

    return ret;
}

/* PATHS BLOCKED frame */
uint8_t* picoquic_format_paths_blocked_frame(
    uint8_t* bytes, const uint8_t* bytes_max, uint64_t max_path_id, int * more_data)
{
    return picoquic_format_single_varint_frame(bytes, bytes_max, picoquic_frame_type_paths_blocked, max_path_id, more_data);
}

int picoquic_queue_paths_blocked_frame(
    picoquic_cnx_t* cnx)
{
    /* Call to format will always succeed */
    int ret = 0;
    uint8_t frame_buffer[256];
    int is_pure_ack = 0;
    int more_data = 0;
    uint8_t* bytes_next = picoquic_format_paths_blocked_frame(
        frame_buffer, frame_buffer + sizeof(frame_buffer), cnx->max_path_id_remote, & more_data);
    size_t consumed = bytes_next - frame_buffer;
    ret = picoquic_queue_misc_frame(cnx, frame_buffer, consumed, is_pure_ack,
        picoquic_packet_context_application);
    return ret;
}

const uint8_t* picoquic_decode_paths_blocked_frame(const uint8_t* bytes, const uint8_t* bytes_max,
    picoquic_cnx_t* cnx)
{
    uint64_t max_path_id;

    /* This code assumes that the frame type is already skipped */

    if (!cnx->is_multipath_enabled) {
        /* Frame is unexpected */
        picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION,
            picoquic_frame_type_paths_blocked, "multipath extension not negotiated");
    }
    else if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &max_path_id)) == NULL) {
        /* Bad frame encoding */
        picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR,
            picoquic_frame_type_paths_blocked, "bad path blocked frame");
    }
    return bytes;
}

int picoquic_paths_blocked_frame_needs_repeat(picoquic_cnx_t* cnx, const uint8_t* bytes,
    const uint8_t* bytes_max, int* no_need_to_repeat)
{
    int ret = 0;
    uint64_t max_path_id = 0;

    *no_need_to_repeat = 0;

    if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &max_path_id)) == NULL) {
        /* Malformed frame, do not retransmit */
        *no_need_to_repeat = 1;
    }
    else {
        /* check whether this is the last frame sent, and whether we already
         * have received an ack */
        if (max_path_id <= cnx->max_path_id_remote || max_path_id <= cnx->paths_blocked_acknowledged) {
            *no_need_to_repeat = 1;
        }
    }
    return ret;
}


int picoquic_process_ack_of_paths_blocked_frame(picoquic_cnx_t* cnx, const uint8_t* bytes,
    size_t bytes_max, size_t* consumed)
{
    int ret = 0;
    uint64_t max_path_id = 0;

    const uint8_t* bytes_next = picoquic_decode_single_varint_frame(bytes, bytes + bytes_max, &max_path_id);

    if (bytes_next != NULL) {
        if (cnx->paths_blocked_acknowledged < max_path_id) {
            cnx->paths_blocked_acknowledged = max_path_id;
        }
        *consumed = bytes_next - bytes;
    }
    else {
        /* Internal error -- cannot parse the stored packet */
        *consumed = bytes_max;
        ret = -1;
    }

    return ret;
}

/* PATH CID BLOCKED frame */
uint8_t* picoquic_format_path_cid_blocked_frame(
    uint8_t* bytes, const uint8_t* bytes_max, uint64_t path_id, uint64_t next_sequence_number, int* more_data)
{
    return picoquic_format_dual_varint_frame(bytes, bytes_max, picoquic_frame_type_path_cid_blocked, path_id, next_sequence_number, more_data);
}

uint64_t picoquic_path_cid_next_sequence_number(picoquic_path_t * path_x)
{
    picoquic_remote_cnxid_stash_t* stash = picoquic_find_or_create_remote_cnxid_stash(path_x->cnx, path_x->unique_path_id, 0);
    uint64_t next_sequence_number = 0;

    if (stash != NULL) {
        picoquic_remote_cnxid_t* remote_cnxid = stash->cnxid_stash_first;

        while (remote_cnxid != NULL) {
            if (remote_cnxid->sequence >= next_sequence_number) {
                next_sequence_number = remote_cnxid->sequence + 1;
            }
            remote_cnxid = remote_cnxid->next;
        }
    }
    return next_sequence_number;
}

int picoquic_queue_path_cid_blocked_frame(
    picoquic_path_t * path_x)
{
    /* Call to format will always succeed */
    int ret = 0;
    uint8_t frame_buffer[256];
    int is_pure_ack = 0;
    int more_data = 0;
    uint64_t next_sequence_number = picoquic_path_cid_next_sequence_number(path_x);
    uint8_t* bytes_next = picoquic_format_path_cid_blocked_frame(
        frame_buffer, frame_buffer + sizeof(frame_buffer), path_x->unique_path_id, 
        next_sequence_number, &more_data);
    size_t consumed = bytes_next - frame_buffer;
    ret = picoquic_queue_misc_frame(path_x->cnx, frame_buffer, consumed, is_pure_ack,
        picoquic_packet_context_application);
    if (ret == 0) {
        path_x->sending_path_cid_blocked_frame = 1;
    }
    return ret;
}

const uint8_t* picoquic_skip_path_cid_blocked_frame(const uint8_t* bytes, const uint8_t* bytes_max)
{
    return picoquic_skip_dual_varint_frame(bytes, bytes_max);
}

const uint8_t* picoquic_decode_path_cid_blocked_frame(const uint8_t* bytes, const uint8_t* bytes_max,
    picoquic_cnx_t* cnx)
{
    uint64_t unique_path_id = 0;
    uint64_t next_sequence_number = 0;

    /* This code assumes that the frame type is already skipped */

    if (!cnx->is_multipath_enabled) {
        /* Frame is unexpected */
        picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION,
            picoquic_frame_type_path_cid_blocked, "multipath extension not negotiated");
    }
    else if ((bytes = picoquic_decode_dual_varint_frame(bytes, bytes_max, &unique_path_id, &next_sequence_number)) == NULL) {
        /* Bad frame encoding */
        picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR,
            picoquic_frame_type_path_cid_blocked, "bad path blocked frame");
    }
    return bytes;
}

int picoquic_path_cid_blocked_frame_needs_repeat(picoquic_cnx_t* cnx, const uint8_t* bytes,
    const uint8_t* bytes_max, int* no_need_to_repeat)
{
    int ret = 0;
    uint64_t unique_path_id = 0;
    uint64_t next_sequence_number = 0;

    *no_need_to_repeat = 0;

    if ((bytes = picoquic_decode_dual_varint_frame(bytes, bytes_max, &unique_path_id, &next_sequence_number)) == NULL) {
        /* Malformed frame, do not retransmit */
        *no_need_to_repeat = 1;
    }
    else {
        /* check whether this is the last frame sent, and whether we already
         * have received an ack */
        int path_index = picoquic_find_path_by_unique_id(cnx, unique_path_id);
        if (path_index < 0) {
            /* The path does not exist any more */
            *no_need_to_repeat = 1;
        }
        else if (!cnx->path[path_index]->sending_path_cid_blocked_frame) {
            /* the blocked frame was already acknowledged */
            *no_need_to_repeat = 1;
        }
        else {
            uint64_t current_next_number = picoquic_path_cid_next_sequence_number(cnx->path[path_index]);

            if (current_next_number > next_sequence_number)
            {
                /* New CID is now available */
                *no_need_to_repeat = 1;
            }
        }
    }
    return ret;
}

int picoquic_process_ack_of_path_cid_blocked_frame(picoquic_cnx_t* cnx, const uint8_t* bytes,
    size_t bytes_max, size_t* consumed)
{
    int ret = 0;
    uint64_t unique_path_id = 0;
    uint64_t next_sequence_number = 0;
    /* The stored frame starts with the frame type */
    const uint8_t* bytes_next = picoquic_frames_varint_skip(bytes, bytes + bytes_max);

    if (bytes_next != NULL) {
        bytes_next = picoquic_decode_dual_varint_frame(bytes_next, bytes + bytes_max, &unique_path_id, &next_sequence_number);
    }

    if (bytes_next != NULL) {
        /* Find the path context for the path ID */
        int path_index = picoquic_find_path_by_unique_id(cnx, unique_path_id);
        if (path_index >= 0) {
            /* path is still valid. Notice that there is no need for repeating this frame. */
            cnx->path[path_index]->sending_path_cid_blocked_frame = 0;
        }
        *consumed = bytes_next - bytes;
    }
    else {
        /* Internal error -- cannot parse the stored packet */
        *consumed = bytes_max;
        ret = -1;
    }

    return ret;
}

/* The observed address frames are used to enable NAT traversal, and other statistics. */

uint8_t* picoquic_format_observed_address_frame(
    uint8_t* bytes, const uint8_t* bytes_max, uint64_t ftype,
    uint64_t sequence_number, uint8_t * addr, uint16_t port, int * more_data)
{
    size_t l_addr = ((ftype & 1) == 0) ? 4 : 16;
    uint8_t* bytes0 = bytes;

    if ((bytes = picoquic_frames_varint_encode(bytes, bytes_max, ftype)) != NULL &&
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, sequence_number)) != NULL &&
        (bytes = picoquic_frames_fixed_copy(bytes, bytes_max, addr, l_addr)) != NULL) {
        bytes = picoquic_frames_uint16_encode(bytes, bytes_max, port);
    }
    else {
        bytes = NULL;
    }
    if (bytes == NULL) {
        *more_data = 1;
        bytes = bytes0;
    }
    return bytes;
}



uint8_t* picoquic_prepare_observed_address_frame(uint8_t* bytes, const uint8_t* bytes_max,
    picoquic_path_t* path_x, picoquic_tuple_t * tuple,
    uint64_t current_time, uint64_t * next_wake_time,
    int * more_data, int* is_pure_ack)
{
    if (!path_x->observed_addr_acked &&
        tuple->nb_observed_repeat < 4 &&
        tuple->peer_addr.ss_family != AF_UNSPEC) {
        int is_needed = 0;

        if (tuple->nb_observed_repeat == 0) {
            is_needed = 1;
            path_x->observed_sequence_sent = path_x->cnx->observed_number++;
        }
        else {
            uint64_t repeat_time = tuple->observed_time + path_x->retransmit_timer;

            if (repeat_time <= current_time) {
                is_needed = 1;
            }
            else if (*next_wake_time > repeat_time) {
                *next_wake_time = repeat_time;
            }
        }

        if (is_needed) {
            uint64_t ftype = 0;
            uint8_t* ip_addr = NULL;
            uint16_t port = 0;

            if (tuple->peer_addr.ss_family == AF_INET6) {
                struct sockaddr_in6* addr = (struct sockaddr_in6*)&tuple->peer_addr;
                ftype = picoquic_frame_type_observed_address_v6;
                ip_addr = (uint8_t*)&addr->sin6_addr;
                port = ntohs(addr->sin6_port);
            }
            else {
                struct sockaddr_in* addr = (struct sockaddr_in*)&tuple->peer_addr;
                ftype = picoquic_frame_type_observed_address_v4;
                ip_addr = (uint8_t*)&addr->sin_addr;
                port = ntohs(addr->sin_port);
            }

            uint8_t *bytes_next = picoquic_format_observed_address_frame(
                bytes, bytes_max, ftype, path_x->observed_sequence_sent,
                ip_addr, port, more_data);
            if (bytes_next > bytes) {
                *is_pure_ack = 0;
                bytes = bytes_next;
                tuple->nb_observed_repeat += 1;
                tuple->observed_time = current_time;
            }
        }
    }

    return bytes;
}

const uint8_t* picoquic_skip_observed_address_frame(const uint8_t* bytes, const uint8_t* bytes_max, uint64_t ftype)
{
    /* This code assumes that the frame type is already skipped */
    if ((bytes = picoquic_frames_varint_skip(bytes, bytes_max)) != NULL) {
        size_t l_addr = ((ftype & 1) == 0) ? 4 : 16;
        size_t l_frame = l_addr + 2;

        bytes = picoquic_frames_fixed_skip(bytes, bytes_max, l_frame);
    }
    return bytes;
}

const uint8_t* picoquic_parse_observed_address_frame(const uint8_t* bytes, const uint8_t* bytes_max,
    uint64_t ftype, uint64_t* sequence, const uint8_t** addr, uint16_t* port)
{
    if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, sequence)) != NULL) {
        size_t l_addr = ((ftype & 1) == 0) ? 4 : 16;

        *addr = bytes;
        if ((bytes = picoquic_frames_fixed_skip(bytes, bytes_max, l_addr)) != NULL) {
            bytes = picoquic_frames_uint16_decode(bytes, bytes_max, port);
        }
    }

    return bytes;
}

const uint8_t* picoquic_decode_observed_address_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, const uint8_t* bytes_max,
    picoquic_path_t * path_x, uint64_t ftype)
{
    const uint8_t* addr = NULL;
    uint16_t port = 0;
    uint64_t sequence = 0;

    /* This code assumes that the frame type is already skipped */

    if (!cnx->is_address_discovery_receiver) {
        /* Frame is unexpected */
        picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION,
            ftype, "address discovery not negotiated as receiver");
        bytes = NULL;
    }
    else if ((bytes = picoquic_parse_observed_address_frame(bytes, bytes_max, ftype, &sequence, &addr, &port)) == NULL) {
        /* Bad frame encoding */
        picoquic_connection_error_ex(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR,
            ftype, "bad observed address frame");
    }
    else if (sequence > path_x->observed_address_received || (path_x->observed_address_received == 0 && path_x->first_tuple->observed_addr.ss_family == AF_UNSPEC)) {
        /* We only update the observed address if this is a new value*/
        path_x->observed_address_received = sequence;
        if ((ftype & 1) == 0) {
            struct sockaddr_in* o_addr = (struct sockaddr_in *)&path_x->first_tuple->observed_addr;
            memset(o_addr, 0, sizeof(struct sockaddr_in));
            o_addr->sin_family = AF_INET;
            memcpy(&o_addr->sin_addr, addr, 4);
            o_addr->sin_port = htons(port);
        }
        else {
            struct sockaddr_in6* o_addr = (struct sockaddr_in6*)&path_x->first_tuple->observed_addr;
            memset(o_addr, 0, sizeof(struct sockaddr_in6));
            o_addr->sin6_family = AF_INET6;
            memcpy(&o_addr->sin6_addr, addr, 16);
            o_addr->sin6_port = htons(port);
        }
        (void)cnx->callback_fn(cnx, path_x->unique_path_id, NULL, 0, picoquic_callback_path_address_observed, cnx->callback_ctx, path_x->app_path_ctx);
    }
    return bytes;
}

int picoquic_process_ack_of_observed_address_frame(picoquic_path_t * path_x, const uint8_t* bytes,
    size_t bytes_max, uint64_t ftype, size_t l_ftype, size_t* consumed)
{
    int ret = 0;
    const uint8_t* bytes_next = picoquic_skip_observed_address_frame(bytes + l_ftype, bytes + bytes_max, ftype);

    if (bytes_next == NULL) {
        ret = -1;
    }
    else {
        /* TODO: tie this to a specific address and port */
        if (path_x != NULL) {
            /* The path may already be gone if it was deleted before this ack was processed; the frame is still consumed either way. */
            path_x->observed_addr_acked = 1;
        }
        *consumed = (bytes_next - bytes);
    }

    return ret;
}


/* BDP frames as defined in https://tools.ietf.org/html/draft-kuhn-quic-0rtt-bdp-09
*/

const uint8_t* picoquic_skip_bdp_frame(const uint8_t* bytes, const uint8_t* bytes_max)
{
    /* This code assumes that the frame type is already skipped */
    if ((bytes = picoquic_frames_varint_skip(bytes, bytes_max)) != NULL && 
        (bytes = picoquic_frames_varint_skip(bytes, bytes_max)) != NULL &&
        (bytes = picoquic_frames_varint_skip(bytes, bytes_max)) != NULL){
        bytes = picoquic_frames_length_data_skip(bytes, bytes_max);
    }
    return bytes;
}

const uint8_t* picoquic_parse_bdp_frame(const uint8_t* bytes, const uint8_t* bytes_max,
    uint64_t* lifetime, uint64_t* recon_bytes_in_flight, uint64_t* recon_min_rtt, 
    uint64_t* saved_ip_length, const uint8_t** saved_ip)
{
    if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, lifetime)) != NULL &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, recon_bytes_in_flight)) != NULL &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, recon_min_rtt)) != NULL &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, saved_ip_length)) != NULL) {
        if (*saved_ip_length != 4 && *saved_ip_length != 16){
            bytes = NULL;
        }
        else {
            *saved_ip = bytes;
            bytes = picoquic_frames_fixed_skip(bytes, bytes_max, *saved_ip_length);
        }
    }
    return bytes;
}

const uint8_t* picoquic_decode_bdp_frame(picoquic_cnx_t* cnx, const uint8_t* bytes, const uint8_t* bytes_max,
    uint64_t current_time, struct sockaddr* UNUSED(addr_from), picoquic_path_t* path_x)
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(addr_from);
#endif
    uint64_t lifetime;
    uint64_t recon_bytes_in_flight;
    uint64_t recon_min_rtt;
    uint64_t saved_ip_length;
    const uint8_t* saved_ip;

    /* This code assumes that the frame type is already skipped */
    if ((bytes = picoquic_parse_bdp_frame(bytes, bytes_max, &lifetime, &recon_bytes_in_flight, &recon_min_rtt, 
        &saved_ip_length, &saved_ip))  != NULL) {
        if (cnx->send_receive_bdp_frame) {
            if (cnx->client_mode) {
                /* The ticket is seeded from path 0, even if a repeated frame arrived on another path */
                picoquic_path_t* path_0 = cnx->path[0];
                path_0->cwin_remote = recon_bytes_in_flight;
                path_0->rtt_min_remote = recon_min_rtt;
                path_0->ip_client_remote_length = (uint8_t)saved_ip_length;
                memcpy(path_0->ip_client_remote, saved_ip, path_0->ip_client_remote_length);
                /* Seed ticket from remote BDP values by preserving the flag is_ticket_seed to allow
                 * to reseed ticket from local BDP values if it is not done yet */
                /* TODO: this has the side effect of storing the local CWIN in the ticket,
                 * even if it is not yet updated. Need to consider side effects. */
                int is_ticket_seed = path_0->is_ticket_seeded;
                picoquic_seed_ticket(cnx, path_0);
                path_0->is_ticket_seeded = is_ticket_seed;
            }
            else if (lifetime > current_time) {
                uint8_t* client_ip;
                uint8_t client_ip_length;
                picoquic_get_ip_addr((struct sockaddr*) & path_x->first_tuple->peer_addr, &client_ip, &client_ip_length);
                /* Store received BDP, but only if the IP address of the client matches the
                 * value found in the ticket */
                if (saved_ip_length > 0 && client_ip_length == saved_ip_length &&
                    memcmp(client_ip, saved_ip, client_ip_length) == 0) {
                    picoquic_seed_bandwidth(
                        cnx, recon_min_rtt, recon_bytes_in_flight, saved_ip, (uint8_t) saved_ip_length);
                }
            }
        } 
 
    }
    else {
        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_FRAME_FORMAT_ERROR,
            picoquic_frame_type_bdp);
    }
    return bytes;
}

uint8_t* picoquic_format_bdp_frame(picoquic_cnx_t* cnx, uint8_t* bytes, uint8_t* bytes_max,
    picoquic_path_t* path_x, int* more_data, int * is_pure_ack)
{
    uint8_t* bytes0 = bytes;
    /* There is no explicit TTL for bdps. We assume they are OK for 24 hours */
    uint64_t lifetime = (uint64_t)(24 * 3600) * ((uint64_t)1000000); 
    uint64_t recon_bytes_in_flight = 0;
    uint64_t recon_min_rtt = 0;
    uint8_t* ip_addr = NULL;
    uint8_t ip_addr_length = 0;

    /* Server sends bdp reflecting current path caracteristics */
    if (!cnx->client_mode) {
        if (path_x->is_ticket_seeded && !path_x->is_bdp_sent) {
            picoquic_issued_ticket_t* server_ticket;
            server_ticket = picoquic_retrieve_issued_ticket(cnx->quic, cnx->issued_ticket_id);
            if (server_ticket != NULL && server_ticket->cwin > 0) {
                recon_bytes_in_flight =  server_ticket->cwin;
                recon_min_rtt = server_ticket->rtt;
                ip_addr = server_ticket->ip_addr;
                ip_addr_length = server_ticket->ip_addr_length;
            }
        }
    }
    else {
        /* Client sends bdp back to the server in every 0-RTT packet, so it survives losses and Retry */
        picoquic_stored_ticket_t* stored_ticket = picoquic_get_stored_ticket(cnx->quic,
            cnx->sni, (uint16_t)strlen(cnx->sni), cnx->alpn, (uint16_t)strlen(cnx->alpn),
            picoquic_supported_versions[cnx->version_index].version, 1, 0);
        if (stored_ticket != NULL) {
            recon_bytes_in_flight = stored_ticket->tp_0rtt[picoquic_tp_0rtt_cwin_remote];
            recon_min_rtt = stored_ticket->tp_0rtt[picoquic_tp_0rtt_rtt_remote];
            /* IP address */
            ip_addr = stored_ticket->ip_addr_client;
            ip_addr_length = stored_ticket->ip_addr_client_length;
        }
    }

    if (recon_bytes_in_flight == 0 ||
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, picoquic_frame_type_bdp)) == NULL || 
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, lifetime)) == NULL || 
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, recon_bytes_in_flight)) == NULL || 
        (bytes = picoquic_frames_varint_encode(bytes, bytes_max, recon_min_rtt)) == NULL ||
        (bytes = picoquic_frames_length_data_encode(bytes, bytes_max, ip_addr_length, ip_addr)) == NULL) {
        if (bytes == 0) {
            /* not enough bytes available for the whole frame */
            bytes = bytes0;
            *more_data = 1;
        }
    }
    else {
        *is_pure_ack = 0;
        path_x->is_bdp_sent = 1;
    }

    return bytes;
}

/*
 * Decoding of the received frames.
 *
 * In some cases, the expected frames are "restricted" to only ACK, STREAM 0 and PADDING.
 */

int picoquic_decode_frames(picoquic_cnx_t* cnx, picoquic_path_t * path_x, const uint8_t* bytes,
    size_t bytes_maxsize,
    picoquic_stream_data_node_t* received_data,
    int epoch,
    struct sockaddr* addr_from,
    struct sockaddr* addr_to,
    uint64_t pn64, int path_is_not_allocated,
    picoquic_local_cnxid_t* l_cid,
    uint64_t current_time)
{
    const uint8_t *bytes_max = bytes + bytes_maxsize;
    int ack_needed = 0;
    int is_path_probing_packet = 1; /* Will be set to zero if non probing frame received */
    picoquic_packet_context_enum pc = picoquic_context_from_epoch(epoch);
    picoquic_packet_data_t packet_data;

    memset(&packet_data, 0, sizeof(packet_data));

    while (bytes != NULL && bytes < bytes_max) {
        uint8_t first_byte = bytes[0];
        int is_path_probing_frame = 0;

        if (PICOQUIC_IN_RANGE(first_byte, picoquic_frame_type_stream_range_min, picoquic_frame_type_stream_range_max)) {
            if (epoch != picoquic_epoch_0rtt && epoch != picoquic_epoch_1rtt) {
                DBG_PRINTF("Data frame (0x%x), when only TLS stream is expected", first_byte);
                picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION, first_byte);
                bytes = NULL;
                break;
            }

            bytes = picoquic_decode_stream_frame(cnx, bytes, bytes_max, received_data, current_time);
            ack_needed = 1;

        }
        else if (first_byte == picoquic_frame_type_ack) {
            if (epoch == picoquic_epoch_0rtt) {
                DBG_PRINTF("Ack frame (0x%x) not expected in 0-RTT packet", first_byte);
                picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION, first_byte);
                bytes = NULL;
                break;
            }
            bytes = picoquic_decode_ack_frame(cnx, bytes, bytes_max, current_time, epoch, 0, 0, &packet_data);
        }
        else if (first_byte == picoquic_frame_type_ack_ecn) {
            if (epoch == picoquic_epoch_0rtt) {
                DBG_PRINTF("Ack-ECN frame (0x%x) not expected in 0-RTT packet", first_byte);
                picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION, first_byte);
                bytes = NULL;
                break;
            }
            bytes = picoquic_decode_ack_frame(cnx, bytes, bytes_max, current_time, epoch, 1, 0, &packet_data);
        }
        else if (epoch != picoquic_epoch_0rtt && epoch != picoquic_epoch_1rtt && first_byte != picoquic_frame_type_padding
            && first_byte != picoquic_frame_type_ping
            && first_byte != picoquic_frame_type_connection_close
            && first_byte != picoquic_frame_type_crypto_hs) {
            picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION, first_byte);
            bytes = NULL;
            break;
        }
        else if (epoch == picoquic_epoch_0rtt && (first_byte == picoquic_frame_type_crypto_hs
            || first_byte == picoquic_frame_type_handshake_done
            || first_byte == picoquic_frame_type_new_token
            || first_byte == picoquic_frame_type_path_response
            || first_byte == picoquic_frame_type_retire_connection_id)) {
            /* From draft-31:
             * Note that it is not possible to send the following frames in 0-RTT
             * packets for various reasons : ACK, CRYPTO, HANDSHAKE_DONE, NEW_TOKEN,
             * PATH_RESPONSE, and RETIRE_CONNECTION_ID.A server MAY treat receipt
             * of these frames in 0 - RTT packets as a connection error of type
             * PROTOCOL_VIOLATION.
             */
            picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION, first_byte);
            bytes = NULL;
            break;
        }
        else {
            switch (first_byte) {
            case picoquic_frame_type_padding:
                is_path_probing_frame = 1;
                bytes = picoquic_skip_0len_frame(bytes, bytes_max);
                break;
            case picoquic_frame_type_reset_stream:
                bytes = picoquic_decode_reset_stream_frame(cnx, bytes, bytes_max);
                ack_needed = 1;
                break;
            case picoquic_frame_type_connection_close:
                bytes = picoquic_decode_connection_close_frame(cnx, bytes, bytes_max);
                ack_needed = 0;
                break;
            case picoquic_frame_type_application_close:
                bytes = picoquic_decode_application_close_frame(cnx, bytes, bytes_max);
                ack_needed = 0;
                break;
            case picoquic_frame_type_max_data:
                bytes = picoquic_decode_max_data_frame(cnx, bytes, bytes_max);
                ack_needed = 1;
                break;
            case picoquic_frame_type_max_stream_data:
                bytes = picoquic_decode_max_stream_data_frame(cnx, bytes, bytes_max);
                ack_needed = 1;
                break;
            case picoquic_frame_type_max_streams_bidir:
            case picoquic_frame_type_max_streams_unidir:
                bytes = picoquic_decode_max_streams_frame(cnx, bytes, bytes_max, first_byte);
                ack_needed = 1;
                break;
            case picoquic_frame_type_ping:
                bytes = picoquic_skip_0len_frame(bytes, bytes_max);
                ack_needed = 1;
                break;
            case picoquic_frame_type_data_blocked:
                bytes = picoquic_decode_blocked_frame(cnx, bytes, bytes_max);
                ack_needed = 1;
                break;
            case picoquic_frame_type_stream_data_blocked:
                bytes = picoquic_decode_stream_blocked_frame(cnx, bytes, bytes_max);
                ack_needed = 1;
                break;
            case picoquic_frame_type_streams_blocked_unidir:
            case picoquic_frame_type_streams_blocked_bidir:
                bytes = picoquic_decode_streams_blocked_frame(cnx, bytes, bytes_max, first_byte);
                ack_needed = 1;
                break;
            case picoquic_frame_type_new_connection_id:
                is_path_probing_frame = 1;
                bytes = picoquic_decode_new_connection_id_frame(cnx, bytes, bytes_max, current_time, 0);
                ack_needed = 1;
                break;
            case picoquic_frame_type_stop_sending:
                bytes = picoquic_decode_stop_sending_frame(cnx, bytes, bytes_max);
                ack_needed = 1;
                break;
            case picoquic_frame_type_path_challenge:
                is_path_probing_frame = 1;
                bytes = picoquic_decode_path_challenge_frame(cnx, bytes, bytes_max, 
                    (path_is_not_allocated)?NULL:path_x, addr_from, addr_to);
                if (!cnx->is_multipath_enabled && !path_is_not_allocated && addr_from != NULL &&
                    picoquic_compare_addr(addr_from, (struct sockaddr*)&path_x->first_tuple->peer_addr) == 0) {
                    /* A challenge on the active path asks for a non-probing packet in return
                     * (RFC 9000, section 9.3.3): the acknowledgement is one. */
                    ack_needed = 1;
                }
                break;
            case picoquic_frame_type_path_response:
                is_path_probing_frame = 1;
                bytes = picoquic_decode_path_response_frame(cnx, bytes, bytes_max,
                    (path_is_not_allocated) ? NULL : path_x, current_time);
                break;
            case picoquic_frame_type_crypto_hs:
                bytes = picoquic_decode_crypto_hs_frame(cnx, bytes, bytes_max, received_data, epoch);
                ack_needed = 1;
                break;
            case picoquic_frame_type_new_token:
                bytes = picoquic_decode_new_token_frame(cnx, bytes, bytes_max, addr_to);
                ack_needed = 1;
                break;
            case picoquic_frame_type_retire_connection_id:
                /* the old code point for ACK frames, but this is taken care of in the ACK tests above */
                bytes = picoquic_decode_retire_connection_id_frame(cnx, bytes, bytes_max, path_x, l_cid, 0, current_time);
                ack_needed = 1;
                break;
            case picoquic_frame_type_handshake_done:
                bytes = picoquic_decode_handshake_done_frame(cnx, bytes, current_time);
                ack_needed = 1;
                break;
            case picoquic_frame_type_datagram:
            case picoquic_frame_type_datagram_l:
                /* Datagram carrying packets are acked, but not repeated */
                ack_needed = 1;
                bytes = picoquic_decode_datagram_frame(cnx, path_x, bytes, bytes_max);
                break;
            case picoquic_frame_type_reset_stream_at:
                bytes = picoquic_decode_reset_stream_at_frame(cnx, bytes, bytes_max);
                ack_needed = 1;
                break;
            default: {
                uint64_t frame_id64;
                const uint8_t* bytes0 = bytes;

                if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &frame_id64)) != NULL) {
                    if (epoch == picoquic_epoch_0rtt &&
                        frame_id64 != picoquic_frame_type_bdp) {
                        /* By default, extension frames should not be used in 0rtt */
                        picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION, first_byte);
                        bytes = NULL;
                    }
                    else {
                        switch (frame_id64) {
                        case picoquic_frame_type_ack_frequency:
                            bytes = picoquic_decode_ack_frequency_frame(bytes, bytes_max, cnx);
                            ack_needed = 1;
                            break;
                        case picoquic_frame_type_immediate_ack:
                            bytes = picoquic_decode_immediate_ack_frame(bytes, cnx, path_x, current_time);
                            ack_needed = 1;
                            break;
                        case picoquic_frame_type_time_stamp:
                            bytes = picoquic_decode_time_stamp_frame(bytes, bytes_max, cnx, &packet_data);
                            break;
                        case picoquic_frame_type_path_ack: {
                            bytes = picoquic_decode_ack_frame(cnx, bytes0, bytes_max, current_time, epoch, 0, 1, &packet_data);
                            break;
                        }
                        case picoquic_frame_type_path_ack_ecn: {
                            bytes = picoquic_decode_ack_frame(cnx, bytes0, bytes_max, current_time, epoch, 1, 1, &packet_data);
                            break;
                        }
                        case picoquic_frame_type_path_abandon:
                            bytes = picoquic_decode_path_abandon_frame(bytes, bytes_max, cnx, current_time);
                            ack_needed = 1;
                            break;
                        case picoquic_frame_type_path_backup:
                        case picoquic_frame_type_path_available:
                            bytes = picoquic_decode_path_available_or_backup_frame(bytes, bytes_max, frame_id64, cnx);
                            ack_needed = 1;
                            break;
                        case picoquic_frame_type_max_path_id:
                            bytes = picoquic_decode_max_path_id_frame(bytes, bytes_max, cnx);
                            ack_needed = 1;
                            break;
                        case picoquic_frame_type_paths_blocked:
                            bytes = picoquic_decode_paths_blocked_frame(bytes, bytes_max, cnx);
                            ack_needed = 1;
                            break;
                        case picoquic_frame_type_path_cid_blocked:
                            bytes = picoquic_decode_path_cid_blocked_frame(bytes, bytes_max, cnx);
                            ack_needed = 1;
                            break;
                        case picoquic_frame_type_path_new_connection_id:
                            is_path_probing_frame = 1;
                            bytes = picoquic_decode_new_connection_id_frame(cnx, bytes0, bytes_max, current_time, 1);
                            ack_needed = 1;
                            break;
                        case picoquic_frame_type_path_retire_connection_id:
                            bytes = picoquic_decode_retire_connection_id_frame(cnx, bytes0, bytes_max, path_x, l_cid, 1, current_time);
                            ack_needed = 1;
                            break;
                        case picoquic_frame_type_bdp:
                            if (cnx->client_mode && epoch != picoquic_epoch_1rtt) {
                                DBG_PRINTF("BDP frame (0x%x) is expected in 1-RTT packet", first_byte);
                                picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION, first_byte);
                                bytes = NULL;
                                break;
                            }
                            if (!cnx->client_mode && epoch != picoquic_epoch_0rtt && epoch != picoquic_epoch_1rtt) {
                                DBG_PRINTF("BDP frame (0x%x) is expected in 0-RTT packet", first_byte);
                                picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION, first_byte);
                                bytes = NULL;
                                break;
                            }
                            if (cnx->client_mode && cnx->local_parameters.enable_bdp_frame == 0) {
                                DBG_PRINTF("BDP frame (0x%x) not expected", first_byte);
                                picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION, 0);
                                bytes = NULL;
                                break;
                            }

                            bytes = picoquic_decode_bdp_frame(cnx, bytes, bytes_max, current_time, addr_from, path_x);
                            ack_needed = 1;
                            break;
                        case picoquic_frame_type_observed_address_v4:
                        case picoquic_frame_type_observed_address_v6:
                            is_path_probing_frame = 1;
                            ack_needed = 1;
                            bytes = picoquic_decode_observed_address_frame(cnx, bytes, bytes_max, path_x, frame_id64);
                            break;
                        default:
                            /* Not implemented yet! */
                            picoquic_connection_error(cnx, PICOQUIC_TRANSPORT_PROTOCOL_VIOLATION, frame_id64);
                            bytes = NULL;
                            break;
                        }
                    }
                }
                break;
            }
            }
        }
        is_path_probing_packet &= is_path_probing_frame;
    }

    if (bytes != NULL) {
        if (cnx->path[0]->is_ssthresh_initialized && !cnx->path[0]->is_ticket_seeded) {
            picoquic_seed_ticket(cnx, cnx->path[0]);
        }

        if (ack_needed) {
            cnx->latest_receive_time = current_time;
            picoquic_set_ack_needed(cnx, current_time, pc, path_x, 0);
        }

        if (epoch == picoquic_epoch_1rtt && !is_path_probing_packet && pn64 > path_x->last_non_path_probing_pn) {
            path_x->last_non_path_probing_pn = pn64;
        }
    }

    return bytes != NULL ? 0 : PICOQUIC_ERROR_DETECTED;
}

/*
* The STREAM skipping function only supports the varint format.
* The old "fixed int" versions are supported by code in the skip_frame function
*/
static const uint8_t* picoquic_skip_stream_frame(const uint8_t* bytes, const uint8_t* bytes_max)
{
    uint8_t  len = bytes[0] & 2;
    uint8_t  off = bytes[0] & 4;

    if ((bytes = picoquic_frames_varint_skip(bytes+1, bytes_max)) != NULL           &&
        (off == 0 || (bytes = picoquic_frames_varint_skip(bytes, bytes_max)) != NULL))
    {
        bytes = (len == 0) ? (uint8_t*)bytes_max : picoquic_frames_length_data_skip(bytes, bytes_max);
    }

    return bytes;
}

/*
 * Crypto HS skipping, very similar to stream frame
 */

static const uint8_t* picoquic_skip_crypto_hs_frame(const uint8_t* bytes, const uint8_t* bytes_max)
{
    if ((bytes = picoquic_frames_varint_skip(bytes+1, bytes_max)) != NULL) {
        bytes = picoquic_frames_length_data_skip(bytes, bytes_max);
    }
    return bytes;
}

/*
 * Closing frames
 */
static const uint8_t* picoquic_skip_connection_close_frame(const uint8_t* bytes, const uint8_t* bytes_max)
{
    bytes = picoquic_frames_varint_skip(bytes + 1, bytes_max);
    if (bytes != NULL &&
        (bytes = picoquic_frames_varint_skip(bytes,  bytes_max)) != NULL) {
        bytes = picoquic_frames_length_data_skip(bytes, bytes_max);
    }
    return bytes;
}

static const uint8_t* picoquic_skip_application_close_frame(const uint8_t* bytes, const uint8_t* bytes_max)
{
    
    bytes = picoquic_frames_varint_skip(bytes + 1, bytes_max);

    if (bytes != NULL) {
        bytes = picoquic_frames_length_data_skip(bytes, bytes_max);
    }
    return bytes;
}


/*
 * The ACK skipping function only supports the varint format.
 * The old "fixed int" versions are supported by code in the skip_frame function
 */
static const uint8_t* picoquic_skip_ack_frame_maybe_ecn(const uint8_t* bytes, const uint8_t* bytes_max, int is_ecn, int has_path)
{
    uint64_t nb_blocks;

    if ((bytes = picoquic_frames_varint_skip(bytes, bytes_max)) != NULL &&
        (bytes = picoquic_frames_varint_skip(bytes, bytes_max)) != NULL) {
        if (has_path) {
            bytes = picoquic_frames_varint_skip(bytes, bytes_max);
        }
        if (bytes != NULL &&
            (bytes = picoquic_frames_varint_skip(bytes, bytes_max)) != NULL &&
            (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &nb_blocks)) != NULL &&
            (bytes = picoquic_frames_varint_skip(bytes, bytes_max)) != NULL)
        {
            while (nb_blocks-- != 0) {
                if ((bytes = picoquic_frames_varint_skip(bytes, bytes_max)) == NULL ||
                    (bytes = picoquic_frames_varint_skip(bytes, bytes_max)) == NULL)
                {
                    break;
                }
            }
        }
    }
   
    if (bytes != NULL && is_ecn) {
        for (int i = 0; bytes != NULL && i < 3; i++) {
            bytes = picoquic_frames_varint_skip(bytes, bytes_max);
        }
    }

    return bytes;
}

static const uint8_t* picoquic_skip_ack_frame(const uint8_t* bytes, const uint8_t* bytes_max) {
    return picoquic_skip_ack_frame_maybe_ecn(bytes, bytes_max, 0, 0);
}

static const uint8_t* picoquic_skip_ack_ecn_frame(const uint8_t* bytes, const uint8_t* bytes_max) {
    return picoquic_skip_ack_frame_maybe_ecn(bytes, bytes_max, 1, 0);
}

/* Lots of simple frames...
 */

static const uint8_t* picoquic_skip_max_stream_data_frame(const uint8_t* bytes, const uint8_t* bytes_max)
{
    if ((bytes = picoquic_frames_varint_skip(bytes+1, bytes_max)) != NULL) {
        bytes = picoquic_frames_varint_skip(bytes, bytes_max);
    }
    return bytes;
}

static const uint8_t* picoquic_skip_stream_blocked_frame(const uint8_t* bytes, const uint8_t* bytes_max)
{
    if ((bytes = picoquic_frames_varint_skip(bytes+1, bytes_max)) != NULL) {
        bytes = picoquic_frames_varint_skip(bytes, bytes_max);
    }
    return bytes;
}


int picoquic_skip_frame(const uint8_t* bytes, size_t bytes_maxsize, size_t* consumed, int* pure_ack)
{
    const uint8_t *bytes_max = bytes + bytes_maxsize;
    uint8_t first_byte = bytes[0];

    *pure_ack = 1;

    if (PICOQUIC_IN_RANGE(first_byte, picoquic_frame_type_stream_range_min, picoquic_frame_type_stream_range_max)) {
        *pure_ack = 0;
        bytes = picoquic_skip_stream_frame(bytes, bytes_max);
    }
    else {
        switch (first_byte) {
        case picoquic_frame_type_ack:
            bytes = picoquic_skip_ack_frame(bytes, bytes_max);
            break;
        case picoquic_frame_type_ack_ecn:
            bytes = picoquic_skip_ack_ecn_frame(bytes, bytes_max);
            break;
        case picoquic_frame_type_padding:
            bytes = picoquic_skip_0len_frame(bytes, bytes_max);
            break;
        case picoquic_frame_type_reset_stream:
            bytes = picoquic_skip_reset_stream_frame(bytes, bytes_max);
            *pure_ack = 0;
            break;
        case picoquic_frame_type_connection_close: {
            bytes = picoquic_skip_connection_close_frame(bytes, bytes_max);
            *pure_ack = 1;
            break;
        }
        case picoquic_frame_type_application_close: {
            bytes = picoquic_skip_application_close_frame(bytes, bytes_max);
            *pure_ack = 1;
            break;
        }
        case picoquic_frame_type_max_data:
            bytes = picoquic_skip_single_varint_frame(bytes, bytes_max);
            *pure_ack = 0;
            break;
        case picoquic_frame_type_max_stream_data:
            bytes = picoquic_skip_max_stream_data_frame(bytes, bytes_max);
            *pure_ack = 0;
            break;
        case picoquic_frame_type_max_streams_bidir:
        case picoquic_frame_type_max_streams_unidir:
            bytes = picoquic_frames_varint_skip(bytes + 1, bytes_max);
            *pure_ack = 0;
            break;
        case picoquic_frame_type_ping:
            bytes = picoquic_skip_0len_frame(bytes, bytes_max);
            *pure_ack = 0;
            break;
        case picoquic_frame_type_data_blocked:
            bytes = picoquic_skip_single_varint_frame(bytes, bytes_max);
            *pure_ack = 0;
            break;
        case picoquic_frame_type_stream_data_blocked:
            bytes = picoquic_skip_stream_blocked_frame(bytes, bytes_max);
            *pure_ack = 0;
            break;
        case picoquic_frame_type_streams_blocked_bidir:
        case picoquic_frame_type_streams_blocked_unidir:
            bytes = picoquic_frames_varint_skip(bytes + 1, bytes_max);
            *pure_ack = 0;
            break;
        case picoquic_frame_type_new_connection_id:
            bytes = picoquic_skip_new_connection_id_frame(bytes, bytes_max, 0);
            *pure_ack = 0;
            break;
        case picoquic_frame_type_stop_sending:
            bytes = picoquic_skip_stop_sending_frame(bytes, bytes_max);
            *pure_ack = 0;
            break;
        case picoquic_frame_type_path_challenge:
            bytes = picoquic_frames_fixed_skip(bytes + 1, bytes_max, challenge_length);
            break;
        case picoquic_frame_type_path_response:
            bytes = picoquic_frames_fixed_skip(bytes + 1, bytes_max, challenge_length);
            break;
        case picoquic_frame_type_crypto_hs:
            bytes = picoquic_skip_crypto_hs_frame(bytes, bytes_max);
            *pure_ack = 0;
            break;
        case picoquic_frame_type_new_token:
            bytes = picoquic_skip_new_token_frame(bytes, bytes_max);
            *pure_ack = 0;
            break;
        case picoquic_frame_type_retire_connection_id:
            bytes = picoquic_skip_retire_connection_id_frame(bytes, bytes_max, 0);
            *pure_ack = 0;
            break;
        case picoquic_frame_type_handshake_done:
            bytes = bytes + 1;
            *pure_ack = 0;
            break;
        case picoquic_frame_type_datagram:
        case picoquic_frame_type_datagram_l:
            bytes = picoquic_skip_datagram_frame(bytes, bytes_max);
            *pure_ack = 0;
            break;
        case picoquic_frame_type_reset_stream_at:
            bytes = picoquic_skip_reset_stream_at_frame(bytes, bytes_max);
            *pure_ack = 0;
            break;
        default: {
            uint64_t frame_id64;
            const uint8_t* bytes_before_type = bytes;
            if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &frame_id64)) != NULL) {
                switch (frame_id64) {
                case picoquic_frame_type_ack_frequency:
                    bytes = picoquic_skip_ack_frequency_frame(bytes, bytes_max);
                    *pure_ack = 0;
                    break;
                case picoquic_frame_type_immediate_ack:
                    bytes = picoquic_skip_immediate_ack_frame(bytes, bytes_max);
                    *pure_ack = 0;
                    break;
                case picoquic_frame_type_time_stamp:
                    bytes = picoquic_frames_varint_skip(bytes, bytes_max);
                    break;
                case picoquic_frame_type_path_ack:
                    bytes = picoquic_skip_ack_frame_maybe_ecn(bytes_before_type, bytes_max, 0, 1);
                    break;
                case picoquic_frame_type_path_ack_ecn:
                    bytes = picoquic_skip_ack_frame_maybe_ecn(bytes_before_type, bytes_max, 1, 1);
                    break;
                case picoquic_frame_type_path_abandon:
                    bytes = picoquic_skip_path_abandon_frame(bytes, bytes_max);
                    *pure_ack = 0;
                    break;
                case picoquic_frame_type_path_backup:
                case picoquic_frame_type_path_available:
                    bytes = picoquic_skip_path_available_or_backup_frame(bytes, bytes_max);
                    *pure_ack = 0;
                    break;
                case picoquic_frame_type_max_path_id:
                    bytes = picoquic_frames_varint_skip(bytes, bytes_max);
                    *pure_ack = 0;
                    break;
                case picoquic_frame_type_paths_blocked:
                    bytes = picoquic_frames_varint_skip(bytes, bytes_max);
                    *pure_ack = 0;
                    break;
                case picoquic_frame_type_path_cid_blocked:
                    bytes = picoquic_skip_path_cid_blocked_frame(bytes, bytes_max);
                    *pure_ack = 0;
                    break;
                case picoquic_frame_type_bdp:
                    bytes = picoquic_skip_bdp_frame(bytes, bytes_max);
                    *pure_ack = 0;
                    break;
                case picoquic_frame_type_path_new_connection_id:
                    bytes = picoquic_skip_new_connection_id_frame(bytes_before_type, bytes_max, 1);
                    *pure_ack = 0;
                    break;
                case picoquic_frame_type_path_retire_connection_id:
                    bytes = picoquic_skip_retire_connection_id_frame(bytes_before_type, bytes_max, 1);
                    *pure_ack = 0;
                    break;
                case picoquic_frame_type_observed_address_v4:
                case picoquic_frame_type_observed_address_v6:
                    bytes = picoquic_skip_observed_address_frame(bytes, bytes_max, frame_id64);
                    *pure_ack = 0;
                    break;
                default:
                    /* Not implemented yet! */
                    bytes = NULL;
                }
            }
            break;
        }
        }
    }

    *consumed = (bytes != NULL) ? bytes_maxsize - (bytes_max - bytes) : bytes_maxsize;

    return bytes == NULL;
}

int picoquic_decode_closing_frames(uint8_t* bytes, size_t bytes_max, int* closing_received)
{
    int ret = 0;
    size_t byte_index = 0;

    *closing_received = 0;
    while (ret == 0 && byte_index < bytes_max) {
        uint8_t first_byte = bytes[byte_index];

        if (first_byte == picoquic_frame_type_connection_close || first_byte == picoquic_frame_type_application_close) {
            *closing_received = 1;
            break;
        } else {
            size_t consumed = 0;
            int pure_ack = 0;

            ret = picoquic_skip_frame(bytes + byte_index,
                bytes_max - byte_index, &consumed, &pure_ack);
            byte_index += consumed;
        }
    }

    return ret;
}
