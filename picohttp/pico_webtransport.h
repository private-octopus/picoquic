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

#ifndef pico_webtransport_H
#define pico_webtransport_H

#include "h3zero_common.h"

#ifdef __cplusplus
extern "C" {
#endif
    /* Capsule types defined for web transport */
#define picowt_capsule_close_webtransport_session 0x2843
#define picowt_capsule_drain_webtransport_session 0x78ae 

    /* Set required transport parameters for web transport  */
    void picowt_set_transport_parameters(picoquic_cnx_t* cnx); 
    void picowt_set_default_transport_parameters(picoquic_quic_t* quic);

    /* Create the control stream for the Web Transport session on the client. */
    h3zero_stream_ctx_t* picowt_set_control_stream(picoquic_cnx_t* cnx, h3zero_callback_ctx_t* h3_ctx);


    /*
    * picowt_prepare_client_cnx:
    * Prepare a QUIC connection and allocate the parameters required for
    * the web transport setup:
    * - p_cnx points to a quic connection context. If *p_cnx is null, a connection context
    *   will be created.
    * - p_h3_ctx points to an HTTP3 connection context. If *p_h3_ctx is null,
    *   an HTTP3 context will be created.
    * - p_control_stream_ctx should be NULL. On successfull return, it will
    *   point to the stream context for the "control stream" of
    *   the web transport connection.
     */
    int picowt_prepare_client_cnx(picoquic_quic_t* quic, struct sockaddr* server_address,
        picoquic_cnx_t** p_cnx, h3zero_callback_ctx_t** p_h3_ctx,
        h3zero_stream_ctx_t** p_stream_ctx,
        uint64_t current_time, const char* sni);

    /* Web transport initiate, client side
     * cnx: an established QUIC connection, set to ALPN=H3.
     * stream_ctx: the stream context returned by picowt_set_control_stream
     * wt_callback: callback function to use in the web transport connection.
     *              this is defined in h3zero_common.h
     * wt_ctx: application level context for that connection.
     */
    int picowt_connect(picoquic_cnx_t* cnx, h3zero_callback_ctx_t* ctx, h3zero_stream_ctx_t* stream_ctx, const char* authority, const char* path, picohttp_post_data_cb_fn wt_callback,
        void* wt_ctx, char const* wt_available_protocols);
    /* Remove a WT session from the count of concurrent sessions, e.g., after the connection was refused. Safe to call more than once. */
    void picowt_uncount_session(h3zero_callback_ctx_t* h3_ctx, h3zero_stream_ctx_t* control_stream_ctx);
    /* Send capsule to close web transport session,
     * and close web transport control stream.
     */
    int picowt_send_close_session_message(picoquic_cnx_t* cnx, h3zero_stream_ctx_t* control_stream_ctx, uint32_t picowt_err, const char* err_msg);
    /* Send drain capsule to tell the peer to finish and then close the session.
     */
    int picowt_send_drain_session_message(picoquic_cnx_t* cnx,
        h3zero_stream_ctx_t* control_stream_ctx);
    /* accumulate data for the web transport capsule in
     * specified context.
     */
    typedef struct st_picowt_capsule_t {
        h3zero_capsule_t h3_capsule;
        uint32_t error_code;
        const uint8_t* error_msg;
        size_t error_msg_len;
    } picowt_capsule_t;

    int picowt_receive_capsule(picoquic_cnx_t* cnx, const uint8_t* bytes, const uint8_t* bytes_max, picowt_capsule_t* capsule);
    void picowt_release_capsule(picowt_capsule_t* capsule);

    void picowt_deregister(picoquic_cnx_t* cnx, h3zero_callback_ctx_t* h3_ctx, h3zero_stream_ctx_t* control_stream_ctx);

    /* Unwind a partially completed accept/connect setup after a fatal error,
     * undoing any stream prefix registration done so far. If a prefix had
     * already been declared for stream_ctx (typically via
     * h3zero_declare_stream_prefix during the application's own context
     * init), this fires the application's deregister callback as a side
     * effect, which is expected to free the application context. Returns 1
     * if the caller must still free its own application context itself, or
     * 0 if the deregister callback already did so -- freeing it again in
     * that case would be a double free. See wt_baton_accept in wt_baton.c
     * for an example of use.
     */
    int picowt_abort_registration(picoquic_cnx_t* cnx, h3zero_callback_ctx_t* h3_ctx, h3zero_stream_ctx_t* stream_ctx);

    /**
    * Create local stream: when a stream is created locally. 
    * Send the stream header. Associate the stream with a per_stream
    * app context.
    */
    h3zero_stream_ctx_t* picowt_create_local_stream(picoquic_cnx_t* cnx, int is_bidir, h3zero_callback_ctx_t* h3_ctx,
        uint64_t control_stream_id);

    /* Reset local stream, after reliable delivery of the web transport stream header.
     * As for h3zero_reset_stream, stream_ctx remains valid until picohttp_callback_free.
     */
    int picowt_reset_stream(picoquic_cnx_t* cnx, h3zero_stream_ctx_t* stream_ctx, uint64_t local_stream_error);

    /* Select the protocol to use for the web transport session, among the ones supported by the peer.
     * This should be called by the server before accepting a web transport session.
     * If the peer provided a "WT_AVAILABLE_PROTOCOLS" header, the code will parse the
     * parameter list and select the first protocol that is also present in the
     * "supported" list provided as argument.
     * 
     * The supported list is a character string with the format "protocol1, protocol2, protocol3",
     * where the protocol names are separated by comma and optional space.
     * The code will select the first protocol in the client list that is also supported
     * by the server, and set it in the stream_ctx of the web transport session.
     * 
     * Return value is 0 if successful, -1 if no common protocol is found, including if the peer did
     * not provide a "WT_AVAILABLE_PROTOCOLS" header, or if another error occured.
     */
    int picowt_select_wt_protocol(h3zero_stream_ctx_t* stream_ctx, char const* supported);

    /* Return 1 if the incoming CONNECT request on this stream carries a web transport
     * ":protocol", 0 otherwise. Web transport servers should call this when processing
     * picohttp_callback_connect, and refuse the session if it returns 0.
     */
    int picowt_is_webtransport_connect(h3zero_stream_ctx_t* stream_ctx);

    /* Get the authority from a WebTransport request.
     * Returns a pointer to the null-terminated authority string, or NULL if not present.
     * The pointer is valid for the lifetime of the stream context.
     */
    const char* picowt_get_authority(h3zero_stream_ctx_t* stream_ctx);

#ifdef __cplusplus
}
#endif
#endif /* PICO_WEBTRANSPORT_H */
