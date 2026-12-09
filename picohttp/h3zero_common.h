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
#ifndef H3ZERO_COMMON_H

#define H3ZERO_COMMON_H

#include <stdint.h>
#include <stdio.h>
#include "picosplay.h"
#include "picoquic.h"
#include "h3zero.h"

#ifdef __cplusplus
extern "C" {
#endif

    /* Define the per URL callback used to implement POST and other
    * REST-like interactions
    */
    typedef enum {
        picohttp_callback_get, /* Received a get command */
        picohttp_callback_post, /* Received a post command */
        picohttp_callback_connecting, /* Sending out a connect command */
        picohttp_callback_connect, /* Received a connect command */
        picohttp_callback_connect_refused, /* Connection request was refused by peer */
        picohttp_callback_connect_accepted, /* Connection request was accepted by peer */
        picohttp_callback_post_data, /* Data received from peer on stream N */
        picohttp_callback_post_fin, /* All posted data have been received on this stream */
        picohttp_callback_provide_data, /* Stack is ready to send chunk of data on stream N */
        picohttp_callback_post_datagram, /* Datagram received on this context */
        picohttp_callback_provide_datagram, /* Ready to send datagram in this context */
        picohttp_callback_reset, /* Stream has been abandoned by peer. */
        picohttp_callback_stop_sending, /* Peer asking to reset the stream. */
        picohttp_callback_deregister, /* Context has been deregistered */
        picohttp_callback_free, /* Stream context is being deleted: last event, sent at most once. */
        picohttp_callback_drain, /* Peer initiated graceful WebTransport drain. */
        picohttp_callback_app_wakeup /* Wake up time set by the application has expired. */
    } picohttp_call_back_event_t;

    struct st_h3zero_callback_ctx_t;
    struct st_h3zero_stream_ctx_t;
    struct st_picowt_pending_connect_t;

    typedef int (*picohttp_post_data_cb_fn)(
        picoquic_cnx_t* cnx,
        uint8_t* bytes, size_t length,
        picohttp_call_back_event_t fin_or_event,
        struct st_h3zero_stream_ctx_t* stream_ctx,
        void * path_app_ctx);
    typedef int (*picohttp_origin_validator_fn)(
        const uint8_t* origin, size_t origin_length,
        const uint8_t* authority, size_t authority_length,
        void* origin_validator_ctx);

    /* Define the table of special-purpose paths used for POST, REST, or connect queries */
    /* TODO: is there a need for path context? */
    typedef struct st_picohttp_server_path_item_t {
        char const * path;
        size_t path_length;
        picohttp_post_data_cb_fn path_callback;
        void* path_app_ctx;
        /* Expected ":protocol" of extended CONNECT requests, e.g., H3ZERO_WEBTRANSPORT_H3_PROTOCOL.
         * If NULL, only classic CONNECT requests (without ":protocol") are accepted. */
        char const* connect_protocol;
        size_t connect_protocol_length;
        picohttp_origin_validator_fn origin_validator;
        void* origin_validator_ctx;
        int connect_error_status;
    } picohttp_server_path_item_t;

    int h3zero_origin_validator_allow_all(
        const uint8_t* origin, size_t origin_length,
        const uint8_t* authority, size_t authority_length,
        void* origin_validator_ctx);

    /* Return 1 if the CONNECT protocol is web transport, 0 otherwise */
    int h3zero_is_wt_protocol(const uint8_t* protocol, size_t protocol_length);

    /* Define stream context common to http 3 and http 09 callbacks
    */
#define PICOHTTP_SERVER_FRAME_MAX 1024

    typedef enum {
        picohttp_server_stream_status_none = 0,
        picohttp_server_stream_status_header,
        picohttp_server_stream_status_crlf,
        picohttp_server_stream_status_receiving,
        picohttp_server_stream_status_finished
    } picohttp_server_stream_status_t;

    typedef struct st_h3zero_stream_ctx_t {
        /* TODO-POST: identification of URL to process POST or GET? */
        /* TODO-POST: provide content-type */
        picosplay_node_t http_stream_node;
        picoquic_cnx_t* cnx;
        unsigned int is_h3:1;
        unsigned int is_upgraded : 1;
        unsigned int is_bypass : 1;
        union {
            h3zero_data_stream_state_t stream_state; /* h3 only */
            struct {
                picohttp_server_stream_status_t status; 
                int proto; 
                uint8_t* path; 
                size_t path_length;
                size_t command_length;
                int method;
            } hq; /* h09 only */
        } ps; /* Protocol specific state */
        uint64_t stream_id;
        /* Server state file management */
        uint64_t response_length;
        uint64_t echo_length;
        uint64_t echo_sent;
        uint64_t post_received;
        picohttp_post_data_cb_fn path_callback;
        void* path_callback_ctx;
        uint8_t frame[PICOHTTP_SERVER_FRAME_MAX];
        /* Client state management */
        unsigned int is_open : 1; /* The client has initiated this stream */
        unsigned int flow_opened : 1; /* Flow control parameters updated to allow receiving expected data */
        unsigned int is_wt_counted : 1; /* This WT session is counted in nb_wt_connections */
        uint64_t received_length;
        uint64_t post_size;
        uint64_t post_sent;
        //char* f_name;
        //FILE* FC;
        /* File state variables, used by both cclient and server */
        char* file_path;
        FILE* F;
    } h3zero_stream_ctx_t;

    /* Parsing of a data stream. This is implemented as a filter, with a set of states:
    *
    * - Reading frame length: obtaining the length and type of the next frame.
    * - Reading header frame: obtaining the bytes of the data frame.
    *   When all bytes are obtained, the header is parsed and the header
    *   structure is documented. State moves back to initial, with header-read
    *   flag set. Having two frame headers before a data frame is a bug.
    * - Reading data frame: the frame header indicated a data frame of
    *   length N. Treat the following N bytes as data.
    *
    * There may be several data frames in a stream. The application will pick
    * the bytes and treat them as data.
    */
    uint8_t * h3zero_parse_data_stream(uint8_t * bytes, uint8_t * bytes_max,
        h3zero_data_stream_state_t * stream_state, size_t * available_data, uint64_t * error_found);

    void h3zero_delete_data_stream_state(h3zero_data_stream_state_t * stream_state);
    int h3zero_alloc_current_frame(h3zero_data_stream_state_t* stream_state, uint64_t* error_found);
    void h3zero_free_current_frame(h3zero_data_stream_state_t* stream_state);

    void* picohttp_stream_node_value(picosplay_node_t* node);
    void h3zero_init_stream_tree(picosplay_tree_t* h3_stream_tree);

    /* Handling of capsules */
#define h3zero_capsule_type_datagram 0x00

#define H3ZERO_CAPSULE_HEADER_SIZE_MAX 16
    typedef struct st_h3zero_capsule_t {
        uint8_t header_buffer[H3ZERO_CAPSULE_HEADER_SIZE_MAX];
        size_t header_length;
        size_t header_read;
        size_t value_read;
        size_t capsule_buffer_size;
        uint64_t capsule_type;
        size_t capsule_length;
        uint8_t* capsule_buffer;
        unsigned int is_length_known:1;
        unsigned int is_stored;
    } h3zero_capsule_t;

    void h3zero_release_capsule(h3zero_capsule_t* capsule);

    const uint8_t* h3zero_accumulate_capsule(const uint8_t* bytes, const uint8_t* bytes_max, h3zero_capsule_t* capsule);

    /* handling of setting frames */
    uint8_t* h3zero_settings_encode(uint8_t* bytes, const uint8_t* bytes_max, const h3zero_settings_t* settings);
    const uint8_t* h3zero_settings_components_decode(const uint8_t* bytes, const uint8_t* bytes_max, h3zero_settings_t* settings);

    /* Handling of stream prefixes, for applications that use it.
     */
    typedef struct st_h3zero_stream_prefix_t {
        struct st_h3zero_stream_prefix_t* next;
        struct st_h3zero_stream_prefix_t* previous;
        uint64_t prefix;
        unsigned int ready_to_send_datagrams : 1;
        picohttp_post_data_cb_fn function_call;
        void* function_ctx;
    } h3zero_stream_prefix_t;

    typedef struct st_h3zero_stream_prefixes_t {
        struct st_h3zero_stream_prefix_t* first;
        struct st_h3zero_stream_prefix_t* last;
    } h3zero_stream_prefixes_t;

    /* CLIENT DEFINITIONS 
     */
    int h3zero_client_create_stream_request_ex(
        uint8_t* buffer, size_t max_bytes, uint8_t const* path, size_t path_len, const char* range, size_t range_len, uint64_t post_size, const char* host, size_t* consumed);
    int h3zero_client_create_stream_request(
        uint8_t * buffer, size_t max_bytes, uint8_t const * path, size_t path_len, uint64_t post_size, const char * host, size_t * consumed);

    /* Common callback definitions */
    typedef struct st_picohttp_server_parameters_t {
        char const* web_folder;
        picohttp_server_path_item_t* path_table;
        size_t path_table_nb;
    } picohttp_server_parameters_t;

    typedef struct st_h3zero_callback_ctx_t {
        picosplay_tree_t h3_stream_tree;
        picohttp_server_path_item_t * path_table;
        size_t path_table_nb;
        char const* web_folder;
        /* Settings */
        h3zero_settings_t settings;
        /* connection wide tracking of stream prefixes */
        h3zero_stream_prefixes_t stream_prefixes;
        h3zero_stream_ctx_t* pending_wt_connect;
        struct st_picowt_pending_connect_t* pending_wt_connect_data;
        uint64_t last_datagram_prefix;
        /* control stream ID remembered for uniqueness checks. */
        uint64_t remote_control_stream_id;
        /* Number of concurrent WT connections for the connection */
        int nb_wt_connections;
        /* Bytes held in buffers of frames not yet fully received, see H3ZERO_MAX_FRAME_BYTES_HELD */
        uint64_t frame_bytes_held;
        /* Flag  and variables used by clients*/
        unsigned int no_disk : 1;
        unsigned int no_print : 1;
        unsigned int connection_closed : 1;
        unsigned int settings_sent : 1;
        unsigned int remote_control_stream_seen : 1;
        int nb_open_streams;
        int nb_open_files;
        uint32_t nb_client_streams;
    } h3zero_callback_ctx_t;

    void picowt_clear_pending_connect(h3zero_callback_ctx_t* ctx, h3zero_stream_ctx_t* stream_ctx);
    int picowt_process_pending_connect(picoquic_cnx_t* cnx, h3zero_callback_ctx_t* ctx);

    h3zero_callback_ctx_t* h3zero_callback_create_context(picohttp_server_parameters_t* param);
    void h3zero_callback_delete_context(picoquic_cnx_t* cnx, h3zero_callback_ctx_t* ctx);

    int h3zero_protocol_init(picoquic_cnx_t* cnx);

    int h3zero_protocol_init_safe(picoquic_cnx_t* cnx, h3zero_callback_ctx_t* ctx);

    const uint8_t* h3zero_parse_control_stream(const uint8_t* bytes, const uint8_t* bytes_max,
        h3zero_data_stream_state_t* stream_state, h3zero_callback_ctx_t* ctx, uint64_t* error_found,
        void* opt_cnx);

    int h3zero_post_data_or_fin(picoquic_cnx_t* cnx, const uint8_t* bytes, size_t length, picoquic_call_back_event_t fin_or_event, h3zero_stream_ctx_t* stream_ctx);

    void h3zero_delete_stream(picoquic_cnx_t * cnx, h3zero_callback_ctx_t* ctx, h3zero_stream_ctx_t* stream_ctx);
    
    h3zero_stream_ctx_t* h3zero_find_stream(h3zero_callback_ctx_t* ctx, 
        uint64_t stream_id);
    
    h3zero_stream_ctx_t* h3zero_find_or_create_stream(
        picoquic_cnx_t* cnx,
        uint64_t stream_id,
        h3zero_callback_ctx_t* ctx,
        int should_create,
        int is_h3);


    const uint8_t* h3zero_parse_incoming_remote_stream_ex(
        const uint8_t* bytes, const uint8_t* bytes_max,
        h3zero_stream_ctx_t* stream_ctx,
        h3zero_callback_ctx_t* ctx,
        picoquic_cnx_t* opt_cnx, uint64_t* error_found);

    const uint8_t* h3zero_parse_incoming_remote_stream(
        const uint8_t* bytes, const uint8_t* bytes_max,
        h3zero_stream_ctx_t* stream_ctx,
        h3zero_callback_ctx_t* ctx,
        picoquic_cnx_t* opt_cnx);

    /* Reset the stream, or ask the peer to stop sending on it. To be used for HTTP streams
     * instead of picoquic_reset_stream, picoquic_stop_sending or picoquic_discard_stream,
     * which unlink the stream and its context.
     *
     * The stream must have been opened, and stream_ctx must be its context, allocated by
     * h3zero. The context stays linked to the stream, and valid, until the stream closes.
     * h3zero then sends picohttp_callback_free to the path callback and deletes the
     * context: the application must not use stream_ctx after that. The path callback
     * may be called for the stream until then.
     */
    int h3zero_reset_stream(picoquic_cnx_t* cnx, h3zero_stream_ctx_t* stream_ctx, uint64_t local_stream_error);
    int h3zero_stop_sending(picoquic_cnx_t* cnx, h3zero_stream_ctx_t* stream_ctx, uint64_t local_stream_error);

    void h3zero_forget_stream(picoquic_cnx_t* cnx, h3zero_stream_ctx_t* stream_ctx);

    h3zero_content_type_enum h3zero_get_content_type_by_path(const char *path);

    int h3zero_set_datagram_ready(picoquic_cnx_t* cnx, uint64_t stream_id);
    uint8_t* h3zero_provide_datagram_buffer(void* context, size_t length, int ready_to_send);

    int h3zero_callback(picoquic_cnx_t* cnx,
        uint64_t stream_id, uint8_t* bytes, size_t length,
        picoquic_call_back_event_t fin_or_event, void* callback_ctx, void* v_stream_ctx);

    h3zero_stream_prefix_t* h3zero_find_stream_prefix(h3zero_callback_ctx_t* ctx, uint64_t prefix);
    int h3zero_declare_stream_prefix(h3zero_callback_ctx_t* ctx, uint64_t prefix, picohttp_post_data_cb_fn function_call, void* function_ctx);
    void h3zero_delete_stream_prefix(picoquic_cnx_t * cnx, h3zero_callback_ctx_t* ctx, uint64_t prefix);
    void h3zero_delete_all_stream_prefixes(picoquic_cnx_t* cnx, h3zero_callback_ctx_t* ctx);

    int h3zero_prepare_and_send_data(void* context, size_t space, uint64_t send_total_length, uint64_t* sent_length, FILE* F);
    int h3zero_send_capsule(picoquic_cnx_t* cnx, h3zero_stream_ctx_t* control_stream_ctx,
        uint64_t capsule_type, size_t capsule_length, uint8_t* capsule_data, int set_fin);

#ifdef __cplusplus
}
#endif

#endif /* H3ZERO_COMMON_H */
