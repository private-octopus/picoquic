/*
* Author: Christian Huitema
* Copyright (c) 2019, Private Octopus, Inc.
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

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include "picoquic.h"
#include "picoquic_internal.h"
#include "picoquic_utils.h"
#include "picoquic_unified_log.h"
#include "picoquic_qlog_fns.h"
#ifdef _WINDOWS
#pragma warning(disable:4204)
#endif
#include "picoquic_picotls.h"

#define QLOG_DECLARE_CONTEXT(ctx, cnx) qlog_fns_context_t * ctx = (qlog_fns_context_t*)cnx->qlog_ctx

/* Helper: write a binary string parameter */
const uint8_t* qlog_frame_hex_string(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max, uint64_t l);
/* Log the frames of a packet */
void qlog_frames(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max, int skip_padding, uint8_t ack_delay_exponent);

void qlog_fns_trim_path_contexts(qlog_fns_context_t* ctx, picoquic_cnx_t* cnx, qlog_fns_path_context_t* protected)
{
    qlog_fns_path_context_t* path_ctx = ctx->first_path_ctx;
    qlog_fns_path_context_t* prev_ctx = NULL;

    while (path_ctx != NULL && path_ctx != protected) {
        int found = 0;
        for (int i = 0; i < cnx->nb_paths; i++) {
            if (cnx->path[i] != NULL && cnx->path[i]->unique_path_id == path_ctx->unique_path_id) {
                found = 1;
                break;
            }
        }
        if (!found) {
            qlog_fns_path_context_t* next_ctx = path_ctx->next;
            if (prev_ctx != NULL) {
                prev_ctx->next = next_ctx;
            }
            else {
                ctx->first_path_ctx = next_ctx;
            }
            free(path_ctx);
            path_ctx = next_ctx;
        }
        else {
            prev_ctx = path_ctx;
            path_ctx = path_ctx->next;
        }   
    }
}

void qlog_fns_delete_path_contexts(qlog_fns_context_t* ctx)
{
    qlog_fns_path_context_t* path_ctx = ctx->first_path_ctx;

    while (path_ctx != NULL) {
        qlog_fns_path_context_t* next = path_ctx->next;
        free(path_ctx);
        path_ctx = next;
    }
    ctx->first_path_ctx = NULL;
}

qlog_fns_path_context_t* qlog_fns_get_path_context(qlog_fns_context_t* ctx, picoquic_cnx_t * cnx, uint64_t unique_path_id)
{
    int nb_ctx = 0;
    qlog_fns_path_context_t* path_ctx = ctx->first_path_ctx;
    qlog_fns_path_context_t* path_ctx_prev = NULL;

    while (path_ctx != NULL) {
        if (path_ctx->unique_path_id == unique_path_id) {
            return path_ctx;
        }
        path_ctx_prev = path_ctx;
        path_ctx = path_ctx->next;
        nb_ctx++;
    }
    path_ctx = (qlog_fns_path_context_t*)malloc(sizeof(qlog_fns_path_context_t));
    if (path_ctx != NULL) {
        memset(path_ctx, 0, sizeof(qlog_fns_path_context_t));
        path_ctx->unique_path_id = unique_path_id;
        path_ctx->pacing_packet_time = 1;
        path_ctx->smoothed_rtt = PICOQUIC_INITIAL_RTT;
        if (path_ctx_prev != NULL) {
            path_ctx_prev->next = path_ctx;
        }
        else {
            ctx->first_path_ctx = path_ctx;
        }
        nb_ctx++;
    }

    if (cnx == NULL) {
        if (nb_ctx > QLOG_FNS_MAX_PATH_CONTEXTS) {
            /* No connection to trim the list: delete the oldest context */
            qlog_fns_path_context_t* oldest_ctx = ctx->first_path_ctx;
            ctx->first_path_ctx = oldest_ctx->next;
            free(oldest_ctx);
        }
    }
    else if (nb_ctx > cnx->nb_paths) {
        /* Too many paths, try to trim the list */
        qlog_fns_trim_path_contexts(ctx, cnx, path_ctx);
    }

    return path_ctx;
}

/* Helper: log an IP address & port */
static void qlog_fns_log_addr(FILE* f, const struct sockaddr* addr_peer)
{
    if (addr_peer->sa_family == AF_INET) {
        struct sockaddr_in* s4 = (struct sockaddr_in*)addr_peer;
        uint8_t* addr = (uint8_t*)&s4->sin_addr;

        fprintf(f, "\"ip\": \"%d.%d.%d.%d\", \"port\": %d",
            addr[0], addr[1], addr[2], addr[3],
            ntohs(s4->sin_port));
    }
    else {
        struct sockaddr_in6* s6 = (struct sockaddr_in6*)addr_peer;
        uint8_t* addr = (uint8_t*)&s6->sin6_addr;

        fprintf(f, "\"ip\": \"");
        for (int i = 0; i < 8; i++) {
            if (i != 0) {
                fprintf(f, ":");
            }

            if (addr[2 * i] != 0) {
                fprintf(f, "%x%02x", addr[2 * i], addr[(2 * i) + 1]);
            }
            else {
                fprintf(f, "%x", addr[(2 * i) + 1]);
            }
        }
        fprintf(f, "\", \"port\": %d", ntohs(s6->sin6_port));
    }
}

/* Shared by qlog_fns.c and the older qlog.c: write bytes as JSON-escaped content, unquoted, from unsigned input so no byte renders as more than \u00XX. */
void qlog_fns_char_content(FILE* f, const uint8_t* s, uint64_t l)
{
    uint64_t x;

    for (x = 0; x < l; x++) {
        uint8_t c = s[x];
        if (c == '"' || c == '\\') {
            fprintf(f, "\\%c", c);
        }
        else if (c >= ' ' && c < 127) {
            fprintf(f, "%c", c);
        }
        else {
            fprintf(f, "\\u%04x", c);
        }
    }
}

/* Helper: write a character string defined by pointer and length, processed for compatibility with JSON. */
void qlog_fns_chars(FILE* f, const uint8_t * s, uint64_t l)
{
    fprintf(f, "\"");
    qlog_fns_char_content(f, s, l);
    fprintf(f, "\"");
}


/* Write the text and the digits with one call to fwrite. If the text is too
 * long for the buffer, write it first with fputs. fprintf costs much more
 * than the conversion itself. */
static void qlog_fns_text_digits(FILE* f, const char* text, int is_negative, uint64_t magnitude)
{
    char buffer[128];
    char digits[20];
    size_t nb_digits = 0;
    size_t length = strlen(text);

    do {
        digits[nb_digits++] = (char)('0' + (magnitude % 10));
        magnitude /= 10;
    } while (magnitude != 0);

    if (length > sizeof(buffer) - 1 - nb_digits) {
        (void)fputs(text, f);
        length = 0;
    }
    else {
        memcpy(buffer, text, length);
    }
    if (is_negative) {
        buffer[length++] = '-';
    }
    while (nb_digits > 0) {
        buffer[length++] = digits[--nb_digits];
    }
    (void)fwrite(buffer, 1, length, f);
}

void qlog_fns_text_uint(FILE* f, const char* text, uint64_t value)
{
    qlog_fns_text_digits(f, text, 0, value);
}

void qlog_fns_text_int(FILE* f, const char* text, int64_t value)
{
    if (value < 0) {
        qlog_fns_text_digits(f, text, 1, ((uint64_t)0) - (uint64_t)value);
    }
    else {
        qlog_fns_text_digits(f, text, 0, (uint64_t)value);
    }
}

void qlog_fns_timestamp(FILE* f, const char* text, int64_t t_stamp)
{
    int64_t micros = t_stamp % 1000;
    char buf[5];
    qlog_fns_text_int(f, text, t_stamp / 1000);
    buf[0] = '.';
    for (int i = 0; i < 3; i++) {
        buf[3 - i] = (char)('0' + (micros % 10));
        micros /= 10;
    }
    buf[4] = 0;
    fputs(buf, f);
}

/* Helper: write the tuple ID of a path context, the hash of its addresses */
static void qlog_fns_tuple_id(FILE* f, const qlog_fns_path_context_t* path_ctx)
{
    fprintf(f, "\"%08x\"", path_ctx->tuple_hash);
}

/* Helper: write the event header, with a tuple field if tuple_ctx is not NULL */
static void qlog_fns_event_header(qlog_fns_context_t* ctx, uint64_t path_id,
    uint64_t current_time, char const* event_class, char const* event_name, const qlog_fns_path_context_t* tuple_ctx)
{
    int64_t delta_time = (current_time < ctx->start_time) ? 0 : (current_time - ctx->start_time);
    FILE* f = ctx->f_txtlog;

    if (ctx->event_count != 0) {
        fputs(",\n", f);
    }
    else {
        fputc('\n', f);
    }
    /* expecting the new format, e.g.:
    * {
    *     "time": 1553986553.572,
    *     "name": "quic:packet_received",
    *     "data": { ... }
    * },
    */
    qlog_fns_timestamp(f, "{\"time\":", delta_time);
    fputs(",\"name\":\"", f);
    fputs(event_class, f);
    fputc(':', f);
    fputs(event_name, f);
    fputc('"', f);
    if (ctx->trace_flow_id) {
        qlog_fns_text_int(f, ",\"path_id\":", (int64_t)path_id);
    }
    if (tuple_ctx != NULL) {
        fputs(",\"tuple\":", f);
        qlog_fns_tuple_id(f, tuple_ctx);
    }
    fputs(",\"data\":{", f);
    ctx->event_count++;
}

void qlog_fns_event_start(qlog_fns_context_t* ctx, picoquic_path_t* path_x, uint64_t unique_path_id,
     uint64_t current_time, char const * event_class, char const* event_name)
{
    qlog_fns_event_header(ctx, (path_x != NULL) ? path_x->unique_path_id : unique_path_id,
        current_time, event_class, event_name, NULL);
}

/* Helper: write the end of an event */
void qlog_fns_event_end(FILE*f)
{
    (void)fputs("}}", f);
}



/* helper: write a packet header */
void qlog_fns_packet_header(FILE* f, uint64_t ptype, uint64_t sequence_number,
    const uint8_t * dcid, size_t dcid_length)
{
    char const* ptype_name = picoquic_packet_type_name(ptype);

    fprintf(f, "\n    \"header\": {");
    if (strcmp(ptype_name, "unknown") == 0) {
        fprintf(f, "\n        \"packet_type_bytes\" : %" PRIu64, ptype);
    }
    else {
        fprintf(f, "\n        \"packet_type\" : \"%s\"", ptype_name);
    }
    if (ptype == picoquic_packet_initial ||
        ptype == picoquic_packet_handshake ||
        ptype == picoquic_packet_0rtt_protected ||
        ptype == picoquic_packet_1rtt_protected) {
        fprintf(f, ",\n        \"packet_number\" : %" PRIu64, sequence_number);
    }
    if (dcid_length > 0) {
        fprintf(f, ",\n        \"dcid\" : ");
        (void)qlog_frame_hex_string(f, dcid, dcid + dcid_length, dcid_length);
    }
    fprintf(f, "}");
}


/* Write an info message event. */
void qlog_fns_info_message(qlog_fns_context_t* ctx, uint64_t current_time, const uint8_t* message, size_t message_len)
{
    FILE* f = ctx->f_txtlog;

    qlog_fns_event_start(ctx, NULL, 0, current_time,
        "loglevel", "info");
    fprintf(f, " \"message\": \"");
    qlog_fns_char_content(f, message, message_len);
    fputc('"', f);
    qlog_fns_event_end(f);
}


/* Log an event relating to a specific connection */
void qlog_fns_app_message(picoquic_cnx_t* cnx, void * log_ctx, const char* fmt, va_list vargs)
{
    qlog_fns_context_t* ctx = (qlog_fns_context_t*)log_ctx;
    uint64_t current_time = picoquic_get_quic_time(cnx->quic);
    char message_text[2048];
    size_t message_len;

#ifdef _WINDOWS
    size_t written = vsnprintf_s(message_text, sizeof(message_text),
        _TRUNCATE, fmt, vargs);

    message_len = (written < 0) ? sizeof(message_text) : written;
#else
    size_t written = vsnprintf(message_text, sizeof(message_text), fmt, vargs);
    if (written < 0 || written >= sizeof(message_text)) {
        message_len = sizeof(message_text) - 1;
    }
    else {
        message_len = written;
    }
#endif
    qlog_fns_info_message(ctx, current_time, (uint8_t*)message_text, message_len);
}

/* Helper: write one half of a tuple as a TupleEndpointInfo */
static void qlog_fns_tuple_endpoint(FILE* f, char const* name, const struct sockaddr* addr)
{
    fprintf(f, ", \"%s\": {\"%s\": {", name, (addr->sa_family == AF_INET6) ? "address_v6" : "address_v4");
    qlog_fns_log_addr(f, addr);
    (void)fputs("}}", f);
}

/* Helper: add an address to an FNV-1a hash */
static uint32_t qlog_fns_addr_hash(uint32_t h, const struct sockaddr_storage* addr)
{
    const uint8_t* bytes = NULL;
    size_t length = 0;
    uint16_t port = 0;

    if (addr->ss_family == AF_INET) {
        const struct sockaddr_in* s4 = (const struct sockaddr_in*)addr;
        bytes = (const uint8_t*)&s4->sin_addr;
        length = 4;
        port = s4->sin_port;
    }
    else if (addr->ss_family == AF_INET6) {
        const struct sockaddr_in6* s6 = (const struct sockaddr_in6*)addr;
        bytes = (const uint8_t*)&s6->sin6_addr;
        length = 16;
        port = s6->sin6_port;
    }
    h = (h ^ (uint8_t)length) * 16777619u;
    for (size_t i = 0; i < length; i++) {
        h = (h ^ bytes[i]) * 16777619u;
    }
    h = (h ^ (uint8_t)(port >> 8)) * 16777619u;
    h = (h ^ (uint8_t)port) * 16777619u;
    return h;
}

/* Write a tuple_assigned event for the addresses of a path. */
static void qlog_fns_tuple_assigned(qlog_fns_context_t* ctx, const qlog_fns_path_context_t* path_ctx, uint64_t current_time)
{
    FILE* f = ctx->f_txtlog;

    qlog_fns_event_start(ctx, NULL, path_ctx->unique_path_id, current_time, "quic", "tuple_assigned");
    (void)fputs(" \"tuple_id\": ", f);
    qlog_fns_tuple_id(f, path_ctx);
    if (path_ctx->addr_peer.ss_family != 0) {
        qlog_fns_tuple_endpoint(f, "tuple_remote", (const struct sockaddr*)&path_ctx->addr_peer);
    }
    if (path_ctx->addr_local.ss_family != 0) {
        qlog_fns_tuple_endpoint(f, "tuple_local", (const struct sockaddr*)&path_ctx->addr_local);
    }
    qlog_fns_event_end(f);
}

/* Log arrival or departure of an UDP datagram on a connection. If the addresses
 * of the path changed, write a tuple_assigned event first. */
void qlog_fns_pdu(picoquic_cnx_t* cnx, void* log_ctx, int receiving, uint64_t current_time,
    const struct sockaddr* addr_peer, const struct sockaddr* addr_local, size_t packet_length,
    uint64_t unique_path_id, unsigned char ecn)
{
    qlog_fns_context_t* ctx = (qlog_fns_context_t*)log_ctx;
    FILE* f = ctx->f_txtlog;
    int log_ecn = 0;
    qlog_fns_path_context_t* path_ctx = qlog_fns_get_path_context(ctx, cnx, unique_path_id);

    if (path_ctx != NULL) {
        int is_changed = 0;

        if (addr_peer->sa_family != 0 &&
            picoquic_compare_addr(addr_peer, (struct sockaddr*)&path_ctx->addr_peer) != 0) {
            picoquic_store_addr(&path_ctx->addr_peer, addr_peer);
            is_changed = 1;
        }
        if (addr_local->sa_family != 0 &&
            picoquic_compare_addr(addr_local, (struct sockaddr*)&path_ctx->addr_local) != 0) {
            picoquic_store_addr(&path_ctx->addr_local, addr_local);
            is_changed = 1;
        }
        if (is_changed) {
            path_ctx->tuple_hash = qlog_fns_addr_hash(qlog_fns_addr_hash(2166136261u, &path_ctx->addr_peer), &path_ctx->addr_local);
            qlog_fns_tuple_assigned(ctx, path_ctx, current_time);
        }
    }

    if (path_ctx != NULL && path_ctx->addr_peer.ss_family == 0 && path_ctx->addr_local.ss_family == 0) {
        /* No tuple_assigned was written for this path. */
        path_ctx = NULL;
    }
    qlog_fns_event_header(ctx, unique_path_id, current_time, "quic",
        (receiving == 0) ? "udp_datagrams_sent" : "udp_datagrams_received", path_ctx);

    qlog_fns_text_uint(f, " \"raw\": [{\"length\": ", (uint64_t)packet_length);
    (void)fputs("}]", f);

    if (ecn != 0xff) {
        if (receiving) {
            log_ecn = (ecn != ctx->ecn_received);
            ctx->ecn_received = ecn;
        }
        else {
            log_ecn = (ecn != ctx->ecn_sent);
            ctx->ecn_sent = ecn;
        }
        if (log_ecn) {
            char const* ecn_strings[4] = { "Not-ECT", "ECT(1)", "ECT(0)", "CE" };
            char const* ecn_s = ecn_strings[ecn & 3];
            fprintf(f, ", \"ecn\" : [\"%s\"]", ecn_s);
        }
    }

    qlog_fns_event_end(f);
}

/* Log a decrypted packet - receiving = 1 if arrival, = 0 if sending */
void qlog_fns_packet_start(qlog_fns_context_t* ctx,
    picoquic_path_t * path_x, uint64_t unique_path_id, int receiving, uint64_t current_time,
    const struct st_picoquic_packet_header_t* ph, uint64_t byte_length)
{
    FILE* f = ctx->f_txtlog;

    /* ACK frames are encoded with the exponent of their sender */
    ctx->ack_delay_exponent = (receiving) ? ctx->ack_delay_exponent_remote : ctx->ack_delay_exponent_local;
    if (ph->ptype == picoquic_packet_1rtt_protected && receiving == 0) {
        if (ctx->spin_bit_sent && (ctx->spin_bit_sent_last != ph->spin)) {
            qlog_fns_event_start(ctx, path_x, unique_path_id, current_time, "quic", "spin_bit_updated");
            fprintf(f, " \"state\": %s", (ph->spin) ? "true" : "false");
            qlog_fns_event_end(f);
        }
        ctx->spin_bit_sent = 1;
        ctx->spin_bit_sent_last = ph->spin;
    }

    qlog_fns_event_start(ctx, path_x, unique_path_id, current_time, "quic", (receiving == 0) ? "packet_sent" : "packet_received");

    (void)fputs(" \"header\": { \"packet_type\": \"", f);
    (void)fputs(picoquic_packet_type_name(ph->ptype), f);
    (void)fputc('"', f);

    if (ph->ptype != picoquic_packet_version_negotiation &&
        ph->ptype != picoquic_packet_retry) {
        qlog_fns_text_uint(f, ", \"packet_number\": ", ph->pn64);
    }

    if (ph->ptype != picoquic_packet_1rtt_protected) {
        if (ctx->version_number != ph->vn) {
            fprintf(f, ", \"version\": \"%08x\"", ph->vn);
            ctx->version_number = ph->vn;
        }
    }

    if (ph->ptype != picoquic_packet_1rtt_protected && ph->srce_cnx_id.id_len > 0) {
        char scid_name[2 * PICOQUIC_CONNECTION_ID_MAX_SIZE + 1];
        picoquic_print_connection_id_hexa(scid_name, sizeof(scid_name), &ph->srce_cnx_id);
        fprintf(f, ", \"scid\": \"%s\"", scid_name);
    }

    if (ph->dest_cnx_id.id_len > 0) {
        char dcid_name[2 * PICOQUIC_CONNECTION_ID_MAX_SIZE + 1];
        picoquic_print_connection_id_hexa(dcid_name, sizeof(dcid_name), &ph->dest_cnx_id);
        (void)fputs(", \"dcid\": \"", f);
        (void)fputs(dcid_name, f);
        (void)fputs("\"", f);
    }

    if (ph->ptype == picoquic_packet_initial && ph->token_length > 0) {
        fprintf(f, ", \"token\": {\"raw\": {\"data\": ");
        qlog_frame_hex_string(f, ph->token_bytes, ph->token_bytes + ph->token_length, ph->token_length);
        fprintf(f, "}}");
    }

    if (ph->ptype == picoquic_packet_1rtt_protected) {
        int need_key_phase = 0;

        if (receiving == 0) {
            need_key_phase = !ctx->key_phase_sent || (ctx->key_phase_sent_last != ph->key_phase);
            ctx->key_phase_sent = 1;
            ctx->key_phase_sent_last = ph->key_phase;
        }
        else {
            need_key_phase = !ctx->key_phase_received || (ctx->key_phase_received_last != ph->key_phase);
            ctx->key_phase_received_last = ph->key_phase;
            ctx->key_phase_received = 1;
        }
        if (need_key_phase) {
            fprintf(f, ", \"key_phase\": %d", ph->key_phase);
        }
    }

    if (ph->quic_bit_is_zero) {
        fprintf(f, ", \"quic_bit\": 0");
    }

    ctx->packet_type = ph->ptype;
    ctx->packet_length = byte_length;

    /* The token of a retry packet goes in the header, so qlog_fns_packet_end() closes that header */
    if (ph->ptype != picoquic_packet_retry) {
        qlog_fns_text_uint(f, " }, \"raw\": {\"length\": ", byte_length);
        if (ph->ptype != picoquic_packet_1rtt_protected &&
            ph->ptype != picoquic_packet_version_negotiation &&
            ph->ptype != picoquic_packet_error) {
            qlog_fns_text_uint(f, ", \"payload_length\": ", (uint64_t)ph->payload_length);
        }
        (void)fputc('}', f);

        if (ph->ptype != picoquic_packet_version_negotiation) {
            fprintf(f, ", \"frames\": [");
        }
    }
}

/* Close the header of a retry packet, or the frame list if the packet has one, then close the packet event. */
void qlog_fns_packet_end(qlog_fns_context_t* ctx)
{
    FILE* f = ctx->f_txtlog;

    if (ctx->packet_type == picoquic_packet_retry) {
        qlog_fns_text_uint(f, " }, \"raw\": {\"length\": ", ctx->packet_length);
        (void)fputc('}', f);
    }
    else if (ctx->packet_type != picoquic_packet_version_negotiation) {
        fputc(']', f);
    }
    qlog_fns_event_end(f);
    ctx->packet_count++;
}

/* Write the versions that a version negotiation packet proposes. */
void qlog_fns_proposed_versions(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max)
{
    int nb_versions = 0;

    fprintf(f, ",\n    \"supported_versions\": [");
    while (bytes != NULL && bytes < bytes_max) {
        if (nb_versions > 0) {
            fprintf(f, ", ");
        }
        bytes = qlog_frame_hex_string(f, bytes, bytes_max, 4);
        nb_versions++;
    }
    fprintf(f, "]");
}

/* Write the token of a retry packet in its header.
 * The packet ends with a 16-byte integrity tag, which is not part of the token. */
void qlog_fns_retry_token(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max)
{
    size_t tag_length = 16;
    size_t length = (bytes < bytes_max) ? (size_t)(bytes_max - bytes) : 0;

    if (length > tag_length) {
        fprintf(f, ", \"token\": {\"raw\": {\"data\": ");
        (void)qlog_frame_hex_string(f, bytes, bytes_max, length - tag_length);
        fprintf(f, "}}");
    }
}

void qlog_fns_packet(picoquic_cnx_t* UNUSED(cnx), void* log_ctx, picoquic_path_t* path_x, int receiving, uint64_t current_time,
    struct st_picoquic_packet_header_t* ph, const uint8_t* bytes, size_t byte_length)
{
    qlog_fns_context_t* ctx = (qlog_fns_context_t*)log_ctx;
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(cnx);
#endif

    qlog_fns_packet_start(ctx, path_x, 0, receiving, current_time, ph, byte_length);

    if (ctx->packet_type != picoquic_packet_version_negotiation &&
        ctx->packet_type != picoquic_packet_retry) {
        /* packet contains frames, print them */
        const uint8_t* bytes_max = bytes + byte_length;
        bytes += ph->offset;
        if (bytes + ph->payload_length < bytes_max) {
            bytes_max = bytes + ph->payload_length;
        }
        qlog_frames(ctx->f_txtlog, bytes, bytes_max, ctx->packet_type == picoquic_packet_initial, ctx->ack_delay_exponent);
    }
    else if (ctx->packet_type == picoquic_packet_version_negotiation) {
        qlog_fns_proposed_versions(ctx->f_txtlog, bytes + ph->offset, bytes + byte_length);
    }
    else {
        qlog_fns_retry_token(ctx->f_txtlog, bytes + ph->offset, bytes + byte_length);
    }
    qlog_fns_packet_end(ctx);
}

/* Write a packet_dropped event. */
void qlog_fns_packet_dropped_event(qlog_fns_context_t* ctx, picoquic_path_t* path_x, uint64_t unique_path_id,
    uint64_t current_time, uint64_t ptype, uint64_t packet_size, uint64_t err)
{
    FILE* f = ctx->f_txtlog;

    qlog_fns_event_start(ctx, path_x, unique_path_id, current_time, "quic", "packet_dropped");
    if (err != PICOQUIC_ERROR_PADDING_PACKET) {
        fprintf(f, "\n    \"header\": { \"packet_type\" : \"%s\"},", picoquic_packet_type_name(ptype));
    }
    fprintf(f, "\n    \"raw\": { \"length\" : %" PRIu64 "}", packet_size);
    fprintf(f, ",\n    \"trigger\": \"%s\"", picoquic_error_name(err));
    qlog_fns_event_end(f);
}

/* Report that a packet was dropped due to some error */
void qlog_fns_dropped_packet(picoquic_cnx_t* UNUSED(cnx), void* log_ctx, picoquic_path_t* path_x, struct st_picoquic_packet_header_t* ph, size_t packet_size, int err, uint64_t current_time)
{
    qlog_fns_context_t* ctx = (qlog_fns_context_t*)log_ctx;
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(cnx);
#endif

    qlog_fns_packet_dropped_event(ctx, path_x, 0, current_time, ph->ptype, packet_size, (uint64_t)err);
}

/* Write a packet_buffered event. */
void qlog_fns_packet_buffered_event(qlog_fns_context_t* ctx, picoquic_path_t* path_x, uint64_t unique_path_id,
    uint64_t current_time, uint64_t ptype, const uint8_t* trigger, size_t trigger_length)
{
    FILE* f = ctx->f_txtlog;

    qlog_fns_event_start(ctx, path_x, unique_path_id, current_time, "quic", "packet_buffered");
    fprintf(f, "\n    \"header\": { \"packet_type\" : \"%s\"}", picoquic_packet_type_name(ptype));
    fprintf(f, ",\n    \"trigger\": ");
    qlog_fns_chars(f, trigger, trigger_length);
    qlog_fns_event_end(f);
}

/* Report that packet was buffered waiting for decryption */
void qlog_fns_buffered_packet(picoquic_cnx_t* UNUSED(cnx), void* log_ctx, picoquic_path_t* path_x, picoquic_packet_type_enum ptype, uint64_t current_time)
{
    qlog_fns_context_t* ctx = (qlog_fns_context_t*)log_ctx;
    static const char trigger[] = "keys_unavailable";
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(cnx);
#endif

    qlog_fns_packet_buffered_event(ctx, path_x, 0, current_time, ptype,
        (const uint8_t*)trigger, sizeof(trigger) - 1);
}

/* Log that a packet was formatted, ready to be sent. */
void qlog_fns_outgoing_packet(picoquic_cnx_t* cnx, void* log_ctx, picoquic_path_t* path_x,
    uint8_t* bytes, uint64_t sequence_number, size_t pn_length, size_t length,
    uint8_t* send_buffer, size_t send_length, uint64_t current_time)
{
    picoquic_cnx_t* pcnx = cnx;
    picoquic_packet_header ph;
    size_t checksum_length = 16;
    struct sockaddr_in default_addr;

    memset(&default_addr, 0, sizeof(struct sockaddr_in));
    default_addr.sin_family = AF_INET;

    picoquic_parse_packet_header((cnx == NULL) ? NULL : cnx->quic, send_buffer, send_length,
        ((cnx == NULL || cnx->path[0] == NULL) ? (struct sockaddr*)&default_addr :
            (struct sockaddr*)&cnx->path[0]->first_tuple->local_addr), &ph, &pcnx, 0);

    if (cnx != NULL) {
        picoquic_epoch_enum epoch = (ph.ptype == picoquic_packet_1rtt_protected) ? picoquic_epoch_1rtt :
            ((ph.ptype == picoquic_packet_0rtt_protected) ? picoquic_epoch_0rtt :
                ((ph.ptype == picoquic_packet_handshake) ? picoquic_epoch_handshake : picoquic_epoch_initial));
        if (cnx->crypto_context[epoch].aead_encrypt != NULL) {
            checksum_length = picoquic_get_checksum_length(cnx, epoch);
        }
    }

    ph.pn64 = sequence_number;
    ph.pn = (uint32_t)ph.pn64;
    if (ph.ptype != picoquic_packet_retry) {
        if (ph.pn_offset != 0) {
            ph.offset = ph.pn_offset + pn_length;
            ph.payload_length -= pn_length;
        }
    }
    if (ph.ptype != picoquic_packet_version_negotiation) {
        if (ph.payload_length > checksum_length) {
            ph.payload_length -= (uint16_t)checksum_length;
        }
        else {
            ph.payload_length = 0;
        }
    }

    qlog_fns_packet(cnx, log_ctx, path_x, 0, current_time,
        &ph, bytes, length);
}

/* Write the data of a packet_lost event, and close the event. */
void qlog_fns_packet_lost_event(qlog_fns_context_t* ctx, picoquic_path_t * path_x, uint64_t path_id,
    uint64_t current_time, uint64_t ptype, uint64_t sequence_number,
    const uint8_t* trigger, size_t trigger_length, const uint8_t* dcid, size_t dcid_length,
    int has_packet_size, uint64_t packet_size)
{
    FILE* f = ctx->f_txtlog;
    qlog_fns_event_start(ctx, path_x, path_id, current_time, "quic", "packet_lost");
    qlog_fns_packet_header(f, ptype, sequence_number, dcid, dcid_length);
    if (trigger_length > 0) {
        fprintf(f, ",\n    \"trigger\": ");
        qlog_fns_chars(f, trigger, trigger_length);
    }
    if (has_packet_size) {
        fprintf(f, ",\n    \"raw\": { \"length\" : %" PRIu64 "}", packet_size);
    }
    qlog_fns_event_end(f);
}

/* Log packet lost events */
void qlog_fns_packet_lost(picoquic_cnx_t* UNUSED(cnx), void* log_ctx, picoquic_path_t* path_x,
    picoquic_packet_type_enum ptype, uint64_t sequence_number, char const* trigger,
    picoquic_connection_id_t* dcid, size_t packet_size,
    uint64_t current_time){
    qlog_fns_context_t* ctx = (qlog_fns_context_t*)log_ctx;
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(cnx);
#endif

    qlog_fns_packet_lost_event(ctx, path_x, 0, current_time, ptype, sequence_number,
        (const uint8_t*)trigger, (trigger == NULL) ? 0 : strlen(trigger),
        (dcid == NULL) ? NULL : dcid->id, (dcid == NULL) ? 0 : dcid->id_len, 1, packet_size);
}

/* Write the ALPN event: the SNI, the proposed ALPN list and the selected ALPN. */
void qlog_fns_alpn_update(qlog_fns_context_t* ctx, uint64_t current_time, int UNUSED(is_local),
    uint8_t const* sni, size_t sni_len, uint8_t const* alpn, size_t alpn_len,
    const ptls_iovec_t* alpn_list, size_t alpn_count)
{
    FILE* f = ctx->f_txtlog;
    int need_comma = 0;
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(is_local);
#endif

    if (sni_len > 0) {
        uint8_t sni_text[256];
        memcpy(sni_text, "sni: ", 5);
        if (sni_len > 250) {
            sni_len = 250;
        }
        memcpy(sni_text + 5, sni, sni_len);
        sni_text[sni_len + 5] = 0;
        qlog_fns_info_message(ctx, current_time, sni_text, sni_len + 5);
    }

    qlog_fns_event_start(ctx, NULL, 0, current_time, "quic", 
        "alpn_information");
    if (alpn_count > 0) {
        if (need_comma) {
            fputs(",", f);
        }
        fprintf(f, "\n    \"client_alpns\": [");

        for (size_t i = 0; i < alpn_count; i++) {
            if (i != 0) {
                fprintf(f, ", ");
            }
            fprintf(f, "\n        {\"string_value\": ");
            qlog_fns_chars(f, alpn_list[i].base, alpn_list[i].len);
            fputc('}', f);
        }
        fprintf(f, "]");
        need_comma = 1;
    }

    if (alpn_len > 0) {
        if (need_comma) {
            fputc(',', f);
        }
        fprintf(f, "\n    \"chosen_alpn\":{\"string_value\": ");
        qlog_fns_chars(f, alpn, alpn_len);
        fputc('}', f);
        need_comma = 1;
    }

    qlog_fns_event_end(f);
}

/* log negotiated ALPN */
void qlog_fns_negotiated_alpn(picoquic_cnx_t* cnx, void* log_ctx, int is_local,
    uint8_t const* sni, size_t sni_len, uint8_t const* alpn, size_t alpn_len,
    const ptls_iovec_t* alpn_list, size_t alpn_count)
{
    qlog_fns_alpn_update((qlog_fns_context_t*)log_ctx, picoquic_get_quic_time(cnx->quic), is_local,
        sni, sni_len, alpn, alpn_len, alpn_list, alpn_count);
}

/* log transport extension -- either formatted by the loacl peer (is_local=1) or received from remote peer */

void qlog_fns_vint_transport_extension(FILE* f, char const* ext_name, const uint8_t * bytes, uint64_t len)
{
    uint64_t val;
    const uint8_t* end_bytes = picoquic_frames_varint_decode(bytes, bytes + len, &val);

    if (end_bytes == NULL || end_bytes != bytes + len) {
        fprintf(f, "\"%s\" : \"invalid\"", ext_name);
    }
    else {
        fprintf(f, "\"%s\" : %" PRIu64, ext_name, val);
    }
}

void qlog_fns_boolean_transport_extension(FILE* f, char const* ext_name, const uint8_t* bytes, uint64_t len)
{
    fprintf(f, "\"%s\" : ", ext_name);
    if (len != 0) {
        (void)qlog_frame_hex_string(f, bytes, bytes + len, len);
    }
    else {
        fprintf(f, "true");
    }
}

void qlog_fns_preferred_address(FILE* f, const uint8_t* bytes, uint64_t len)
{
    uint16_t port4 = 0;
    uint16_t port6 = 0;
    uint64_t cid_len;
    const uint8_t* end_bytes = bytes + len;

    fprintf(f, "{");
    if (len < 4) {
        bytes = NULL;
    } else {
        fprintf(f, "\"address_v4\": {\"ip\": \"%d.%d.%d.%d\"", bytes[0], bytes[1], bytes[2], bytes[3]);
        bytes += 4;
        if ((bytes = picoquic_frames_uint16_decode(bytes, end_bytes, &port4)) != NULL) {
            fprintf(f, ", \"port\": %d", port4);
        }
        fprintf(f, "}");
    }
    if (bytes != NULL && end_bytes - bytes < 16) {
        bytes = NULL;
    }
    if (bytes != NULL) {
        fprintf(f, ", \"address_v6\": {\"ip\": \"");
        for (int i = 0; i < 8; i++) {
            uint16_t chunk = 0;
            bytes = picoquic_frames_uint16_decode(bytes, end_bytes, &chunk);
            fprintf(f, "%s%x", (i == 0) ? "" : ":", chunk);
        }
        fprintf(f, "\"");
        if ((bytes = picoquic_frames_uint16_decode(bytes, end_bytes, &port6)) != NULL) {
            fprintf(f, ", \"port\": %d", port6);
        }
        fprintf(f, "}");
    }
    if (bytes != NULL) {
        fprintf(f, ", \"connection_id\": ");
        if ((bytes = picoquic_frames_varint_decode(bytes, end_bytes, &cid_len)) == NULL ||
            cid_len > PICOQUIC_CONNECTION_ID_MAX_SIZE ||
            bytes + cid_len > end_bytes) {
            fprintf(f, "\"invalid\"");
        }
        else {
            bytes = qlog_frame_hex_string(f, bytes, end_bytes, cid_len);
        }
    }
    if (bytes != NULL) {
        fprintf(f, ", \"stateless_reset_token\": ");
        bytes = qlog_frame_hex_string(f, bytes, end_bytes, 16);
    }
    if (bytes != NULL && bytes < end_bytes) {
        fprintf(f, ", \"extra_bytes\": ");
        bytes = qlog_frame_hex_string(f, bytes, end_bytes, end_bytes - bytes);
    }
    fprintf(f, "}");
}

void qlog_fns_tp_version_negotiation(FILE* f, const uint8_t* bytes, uint64_t len)
{
    const uint8_t* end_bytes = bytes + len;
    fprintf(f, "{");
    if ((len & 3) != 0 || len == 0) {
        fprintf(f, "\"bad_length\": \"%" PRIu64 "\"", len);
    }
    else {
        fprintf(f, "\"chosen\": ");
        bytes = qlog_frame_hex_string(f, bytes, end_bytes, 4);
        if (bytes < end_bytes) {
            int is_first = 1;
            fprintf(f, ", \"others\": [");
            do {
                fprintf(f, "%s", (is_first) ? "" : ",");
                is_first = 0;
                bytes = qlog_frame_hex_string(f, bytes, end_bytes, 4);
            } while (bytes != NULL && bytes < end_bytes);
            fprintf(f, "]");
        }
    }
    fprintf(f, "}");
}

void qlog_fns_transport_extensions(FILE* f, uint8_t* tp, size_t tp_length)
{
    const uint8_t* bytes = tp;
    const uint8_t* bytes_max = bytes + tp_length;


    while (bytes != NULL && bytes < bytes_max) {
        uint64_t extension_type = UINT64_MAX;
        uint64_t extension_length = 0;
        const uint8_t* current_bytes = bytes;

        fprintf(f, ",\n    ");
        /* Read type and length */
        if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max,&extension_type)) == NULL ||
            (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &extension_length)) == NULL ||
            extension_length > (uint64_t)(bytes_max - bytes)) {
            /* Write a meaningful error report */
            uint64_t l = (uint64_t)(bytes_max - current_bytes);
            fprintf(f, "\"Parameter_coding_error\": ");
            (void)qlog_frame_hex_string(f, current_bytes, bytes_max, l);
            break;
        }
        else {
            switch ((picoquic_tp_enum)extension_type) {
            case picoquic_tp_initial_max_stream_data_bidi_local:
            case picoquic_tp_initial_max_stream_data_bidi_remote:
            case picoquic_tp_initial_max_stream_data_uni:
            case picoquic_tp_initial_max_data:
            case picoquic_tp_initial_max_streams_bidi:
            case picoquic_tp_idle_timeout:
            case picoquic_tp_max_packet_size:
            case picoquic_tp_ack_delay_exponent:
            case picoquic_tp_initial_max_streams_uni:
            case picoquic_tp_max_ack_delay:
            case picoquic_tp_active_connection_id_limit:
            case picoquic_tp_max_datagram_frame_size:
            case picoquic_tp_enable_loss_bit:
            case picoquic_tp_min_ack_delay:
            case picoquic_tp_enable_bdp_frame:
            case picoquic_tp_initial_max_path_id:
            case picoquic_tp_address_discovery:
            case picoquic_tp_enable_time_stamp:
                qlog_fns_vint_transport_extension(f, picoquic_tp_name(extension_type), bytes, extension_length);
                break;
            case picoquic_tp_stateless_reset_token:
            case picoquic_tp_original_connection_id:
            case picoquic_tp_retry_connection_id:
            case picoquic_tp_handshake_connection_id:
                fprintf(f, "\"%s\": ", picoquic_tp_name(extension_type));
                (void) qlog_frame_hex_string(f, bytes, bytes_max, extension_length);
                break;
            case picoquic_tp_server_preferred_address:
                fprintf(f, "\"%s\": ", picoquic_tp_name(extension_type));
                qlog_fns_preferred_address(f, bytes, extension_length);
                break;
            case picoquic_tp_disable_migration:
            case picoquic_tp_grease_quic_bit:
            case picoquic_tp_is_scone_supported:
            case picoquic_tp_reset_stream_at_old:
            case picoquic_tp_reset_stream_at:
                qlog_fns_boolean_transport_extension(f, picoquic_tp_name((picoquic_tp_enum)extension_type), bytes, extension_length);
                break;
            case picoquic_tp_version_negotiation:
                fprintf(f, "\"%s\": ", picoquic_tp_name(extension_type));
                qlog_fns_tp_version_negotiation(f, bytes, extension_length);
                break;
            default:
                /* dump unknown extensions */
                fprintf(f, "\"%" PRIx64 "\": ", extension_type);
                (void)qlog_frame_hex_string(f, bytes, bytes_max, extension_length);
                break;
            }
            bytes += extension_length;
        }
    }
}

/* Find the ack_delay_exponent in the transport parameters, to decode the ACK delays */
static void qlog_fns_set_ack_delay_exponent(qlog_fns_context_t* ctx, int is_local, const uint8_t* params, size_t param_length)
{
    const uint8_t* bytes = params;
    const uint8_t* bytes_max = params + param_length;
    uint64_t extension_type = 0;
    uint64_t extension_length = 0;
    uint64_t exponent = 0;

    while (bytes != NULL && bytes < bytes_max &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &extension_type)) != NULL &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &extension_length)) != NULL &&
        extension_length <= (uint64_t)(bytes_max - bytes)) {
        if (extension_type == picoquic_tp_ack_delay_exponent &&
            picoquic_frames_varint_decode(bytes, bytes + extension_length, &exponent) != NULL &&
            exponent <= 20) {
            if (is_local) {
                ctx->ack_delay_exponent_local = (uint8_t)exponent;
            }
            else {
                ctx->ack_delay_exponent_remote = (uint8_t)exponent;
            }
        }
        bytes += extension_length;
    }
}

/* Write the transport parameters event. */
void qlog_fns_param_update(qlog_fns_context_t* ctx, uint64_t current_time, int is_local,
    uint8_t* params, size_t param_length)
{
    FILE* f = ctx->f_txtlog;
    qlog_fns_event_start(ctx, NULL, 0, current_time, "quic", "parameters_set");
    fprintf(f, "\n    \"initiator\": \"%s\"", (is_local) ? "local" : "remote");

    if (param_length > 0) {
        qlog_fns_transport_extensions(f, params, param_length);
        qlog_fns_set_ack_delay_exponent(ctx, is_local, params, param_length);
    }

    qlog_fns_event_end(f);
}

void qlog_fns_transport_extension(picoquic_cnx_t* cnx, void* log_ctx, int is_local,
    size_t param_length, uint8_t* params)
{
    qlog_fns_param_update((qlog_fns_context_t*)log_ctx, picoquic_get_quic_time(cnx->quic), is_local,
        params, param_length);
}

/* log TLS ticket */
void qlog_fns_tls_ticket(picoquic_cnx_t* UNUSED(cnx), void * UNUSED(log_ctx),
    uint8_t* UNUSED(ticket), uint16_t UNUSED(ticket_length))
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(cnx);
    UNREFERENCED_PARAMETER(log_ctx);
    UNREFERENCED_PARAMETER(ticket);
    UNREFERENCED_PARAMETER(ticket_length);
#endif
}

/* log congestion control parameters
* The congestion control is per path. 
* We get an event per path id. If multipath is not enabled, only path[0] is logged.
*
* cc holds the current values of the path, and the context of the path holds
* the stored values. Write the values that changed.
*/
void qlog_fns_cc_update(qlog_fns_context_t* ctx, picoquic_cnx_t* cnx, uint64_t unique_path_id,
    uint64_t current_time, const qlog_fns_path_context_t* cc, uint64_t send_mtu)
{
    FILE* f = ctx->f_txtlog;
    qlog_fns_path_context_t* path_ctx = qlog_fns_get_path_context(ctx, cnx, unique_path_id);

    if (path_ctx != NULL) {
        if (cc->cc_state != path_ctx->cc_state) {
            qlog_fns_event_start(ctx, NULL, unique_path_id, current_time, "quic", "congestion_state_updated");
            fprintf(f, "\"old\": \"%" PRIu64 "\",\"new\": \"%" PRIu64 "\",\"cc_param\": %" PRIu64,
                path_ctx->cc_state, cc->cc_state, cc->cc_param);
            qlog_fns_event_end(f);
            path_ctx->cc_state = cc->cc_state;
            path_ctx->cc_param = cc->cc_param;
        }
        else {
            path_ctx->cc_param = cc->cc_param;
        }

        if (cc->cwin != path_ctx->cwin ||
            cc->rtt_sample != path_ctx->rtt_sample ||
#if 1
            /* Bug compatibility with first implementation */
#else
            cc->smoothed_rtt != path_ctx->smoothed_rtt ||
#endif
            cc->rtt_min != path_ctx->rtt_min ||
            cc->bytes_in_transit != path_ctx->bytes_in_transit ||
            cc->pacing_packet_time != path_ctx->pacing_packet_time
#if 1
            /* Bug compatibility with first implementation */
#else
            ||
            cc->last_bw_estimate_path_limited != path_ctx->last_bw_estimate_path_limited
#endif
            ) {
            /* Something changed. Report the event. */
            char* comma = "";

            qlog_fns_event_start(ctx, NULL, unique_path_id, current_time, "quic", "recovery_metrics_updated");

            if (cc->cwin != path_ctx->cwin) {
                (void)fputs(comma, f);
                qlog_fns_text_uint(f, "\"congestion_window\": ", cc->cwin);
                path_ctx->cwin = cc->cwin;
                comma = ",";
            }

            if (cc->pacing_packet_time != path_ctx->pacing_packet_time && cc->pacing_packet_time > 0) {
                double bps = ((double)send_mtu * 8) * 1000000.0 / cc->pacing_packet_time;
                uint64_t bits_per_second = (uint64_t)bps;
                (void)fputs(comma, f);
                qlog_fns_text_uint(f, "\"pacing_rate\": ", bits_per_second);
                path_ctx->pacing_packet_time = cc->pacing_packet_time;
                comma = ",";
            }

            if (cc->bytes_in_transit != path_ctx->bytes_in_transit) {
                (void)fputs(comma, f);
                qlog_fns_text_uint(f, "\"bytes_in_flight\": ", cc->bytes_in_transit);
                path_ctx->bytes_in_transit = cc->bytes_in_transit;
                comma = ",";
            }

            if (cc->smoothed_rtt != path_ctx->smoothed_rtt) {
                (void)fputs(comma, f);
                qlog_fns_timestamp(f, "\"smoothed_rtt\": ", (int64_t)cc->smoothed_rtt);
                path_ctx->smoothed_rtt = cc->smoothed_rtt;
                comma = ",";
            }

            if (cc->rtt_min != path_ctx->rtt_min) {
                (void)fputs(comma, f);
                qlog_fns_timestamp(f, "\"min_rtt\": ", (int64_t)cc->rtt_min);
                path_ctx->rtt_min = cc->rtt_min;
                comma = ",";
            }

            if (cc->rtt_sample != path_ctx->rtt_sample) {
                (void)fputs(comma, f);
                qlog_fns_timestamp(f, "\"latest_rtt\": ", (int64_t)cc->rtt_sample);
                path_ctx->rtt_sample = cc->rtt_sample;
                comma = ",";
            }

            if (cc->last_bw_estimate_path_limited != path_ctx->last_bw_estimate_path_limited) {
                (void)fputs(comma, f);
                qlog_fns_text_uint(f, "\"app_limited\": ", cc->last_bw_estimate_path_limited);
                path_ctx->last_bw_estimate_path_limited = cc->last_bw_estimate_path_limited;
                /* comma = ","; (not useful since last block of function) */
            }

            qlog_fns_event_end(f);
        }
    }
}

void qlog_fns_cc_dump(picoquic_cnx_t* cnx, void* log_ctx, picoquic_path_t* path_x, uint64_t current_time)
{
    qlog_fns_context_t* ctx = (qlog_fns_context_t*)log_ctx;
    qlog_fns_path_context_t cc = { 0 };

    if (path_x->cnx->congestion_alg != NULL &&
        path_x->congestion_alg_state != NULL) {
        path_x->cnx->congestion_alg->alg_observe(path_x, &cc.cc_state, &cc.cc_param);
    }
    cc.cwin = path_x->cwin;
    cc.rtt_sample = path_x->rtt_sample;
    cc.smoothed_rtt = path_x->smoothed_rtt;
    cc.rtt_min = path_x->rtt_min;
    cc.bytes_in_transit = path_x->bytes_in_transit;
    cc.pacing_packet_time = path_x->pacing.packet_time_microsec;
    cc.last_bw_estimate_path_limited = path_x->last_bw_estimate_path_limited;

    qlog_fns_cc_update(ctx, cnx, path_x->unique_path_id, current_time, &cc, path_x->send_mtu);
}

/* Utility: get the start time in ISO format with microsecond precision */
char* qlog_fns_get_iso_time(uint64_t current_time, char* buffer, size_t buffer_size)
{
    char buff[20];
    time_t seconds = (time_t)(current_time / 1000000);
    uint64_t microseconds = current_time % 1000000;
#ifdef _WINDOWS
    struct tm tm;
    gmtime_s(&tm, &seconds);
#else
    struct tm tm;
    gmtime_r(&seconds, &tm);
#endif
    strftime(buff, 20, "%Y-%m-%dT%H:%M:%S", &tm);
    picoquic_sprintf(buffer, buffer_size, NULL, "%s.%06" PRIu64 "Z", buff, microseconds);
    return buffer;
}

/* log the start of a connection */
int qlog_fns_set_file_name(picoquic_cnx_t* cnx, char* log_filename, size_t length,
    char * cid_name, size_t cid_name_size, char const * dir_name)
{
    int ret = 0;
    int sprintf_ret = -1;

    if (picoquic_print_connection_id_hexa(cid_name, cid_name_size, &cnx->initial_cnxid) != 0) {
        ret = -1;
    }
    else
    {
        /* TODO: align with file name structure suggested in draft. */
        if (cnx->quic->use_unique_log_names) {
            sprintf_ret = picoquic_sprintf(log_filename, length, NULL, "%s%s%s.%x.%s.qlog",
                dir_name, PICOQUIC_FILE_SEPARATOR, cid_name, cnx->log_unique,
                (cnx->client_mode) ? "client" : "server");
        }
        else {
            sprintf_ret = picoquic_sprintf(log_filename, length, NULL, "%s%s%s.%s.qlog",
                dir_name, PICOQUIC_FILE_SEPARATOR, cid_name,
                (cnx->client_mode) ? "client" : "server");
        }

        if (sprintf_ret != 0) {
            ret = -1;
        }
    }
    return ret;
}

/* Write the header of the qlog file, up to the start of the list of events. */
void qlog_fns_trace_header(FILE* f, char const* cid_name, const char* mode, uint64_t start_time)
{
    char time_buf[64];

    fprintf(f, "{\n\"file_schema\":\"urn:ietf:params:qlog:file:contained\",");
    fprintf(f, "\"serialization_format\":\"application/qlog+json\",");
    fprintf(f, "\"title\":\"picoquic-%s qlog\",", mode);
    fprintf(f, "\"description\":\"picoquic-%s qlog id=%s\",", mode, cid_name);
    fprintf(f, "\"traces\":[\n{");
    fprintf(f, "\"title\":\"picoquic-%s qlog\",", mode);
    fprintf(f, "\"description\":\"picoquic-%s qlog id=%s\",", mode, cid_name);
    fprintf(f, "\"common_fields\":{\"odcid\":\"%s\",\"time_format\":\"relative_to_epoch\",\"reference_time\":{\"clock_type\":\"system\",\"epoch\":\"%s\"}},",
        cid_name, qlog_fns_get_iso_time(start_time, time_buf, sizeof(time_buf)));
    fprintf(f, "\"vantage_point\":{\"name\":\"backend-67\",\"type\":\"%s\"},", mode);
    fprintf(f, "\"event_schemas\":[\"urn:ietf:params:qlog:events:quic-14\",");
    fprintf(f, "\"urn:ietf:params:qlog:events:loglevel\" ],");
    fprintf(f, "\"events\":[");
}

void qlog_fns_start_connection_log(picoquic_cnx_t* cnx, void* log_ctx, char const* cid_name)
{
    qlog_fns_context_t* ctx = (qlog_fns_context_t*)log_ctx;
    FILE* f = ctx->f_txtlog;
    int client_mode = cnx->client_mode;
    char* mode = (client_mode) ? "client" : "server";
    qlog_fns_trace_header(f, cid_name, mode, ctx->start_time);
    ctx->state = 1;
}

void qlog_fns_new_connection(picoquic_cnx_t* cnx, void* log_param, void** log_ctx)
{
    qlog_fns_context_t* ctx = NULL;
    char log_filename[512];
    char cid_name[2 * PICOQUIC_CONNECTION_ID_MAX_SIZE + 1];

    /* Verify that we have enough resource */
    if (log_param == NULL ||
        *log_ctx != NULL ||
        cnx->quic->current_number_of_open_logs >= cnx->quic->max_simultaneous_logs ||
        (ctx = (qlog_fns_context_t*)malloc(sizeof(qlog_fns_context_t))) == NULL) {
        return;
    }
    /* Initialize */
    memset(ctx, 0, sizeof(qlog_fns_context_t));
    ctx->ack_delay_exponent_local = 3;
    ctx->ack_delay_exponent_remote = 3;
    ctx->start_time = cnx->start_time;
    ctx->trace_flow_id = cnx->local_parameters.initial_max_path_id > 0;
    /* Try to create the log. */
    if (qlog_fns_set_file_name(cnx, log_filename, sizeof(log_filename),
        cid_name, sizeof(cid_name), (char const *) log_param) != 0 ||
        (ctx->f_txtlog = picoquic_file_open(log_filename, "w")) == NULL) {
        free(ctx);
        return;
    }
    /* Log the connection creation event */
    *log_ctx = ctx;
    cnx->quic->current_number_of_open_logs++;
    qlog_fns_start_connection_log(cnx, ctx, cid_name);
}

/* Write the end of the list of events and the end of the qlog file. */
void qlog_fns_trace_end(FILE* f)
{
    fprintf(f, "]}]}\n");
}

/* log the end of a connection */
void qlog_fns_close_connection(picoquic_cnx_t* cnx, void* log_ctx)
{
    qlog_fns_context_t* ctx = (qlog_fns_context_t*)log_ctx;
    FILE* f = ctx->f_txtlog;
    qlog_fns_trace_end(f);
    picoquic_file_close(f);
    ctx->f_txtlog = NULL;
    /* free the context */
    qlog_fns_delete_path_contexts(ctx);
    if (cnx->quic->current_number_of_open_logs > 0) {
        cnx->quic->current_number_of_open_logs--;
    }
    free(ctx);
}

static void qlog_fns_flush(picoquic_cnx_t* cnx, void* log_ctx)
{
    if (cnx != NULL && log_ctx != NULL) {
        qlog_fns_context_t* ctx = (qlog_fns_context_t*)log_ctx;
        fflush(ctx->f_txtlog);
    }
}


/* close resource allocated for logging in QUIC context */
void qlog_fns_quic_close(picoquic_quic_t* UNUSED(quic), void* log_param)
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(quic);
#endif
    /* Log_param points to the declaration of the qlog directory */
    free(log_param);
}

picoquic_unified_logging_t qlog_fns = {
    /* Per context log function */
    NULL,
    NULL,
    qlog_fns_quic_close,
    /* Per connection functions */
    qlog_fns_app_message,
    qlog_fns_pdu,
    qlog_fns_packet,
    qlog_fns_dropped_packet,
    qlog_fns_buffered_packet,
    qlog_fns_outgoing_packet,
    qlog_fns_packet_lost,
    qlog_fns_negotiated_alpn,
    qlog_fns_transport_extension,
    qlog_fns_tls_ticket,
    qlog_fns_new_connection,
    qlog_fns_close_connection,
    qlog_fns_cc_dump,
    qlog_fns_flush
};

int picoquic_set_qlog(picoquic_quic_t* quic, char const* qlog_dir)
{
    int ret = 0;
    char* dup_dir = picoquic_string_duplicate(qlog_dir);
    if (dup_dir == NULL) {
        ret = -1;
    } 
    else {
        void* params = picoquic_get_log_params(quic, &qlog_fns);
        if (params != NULL) {
            free(dup_dir);
            ret = -1;
        }
        else if ((ret = picoquic_register_log_functions(quic, &qlog_fns, dup_dir)) != 0) {
            free(dup_dir);
        }
    }
    return ret;
}
