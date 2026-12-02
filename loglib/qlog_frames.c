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
#include "picoquic.h"
#include "picoquic_internal.h"
#include "picoquic_utils.h"
#include "picoquic_qlog_fns.h"

/* Helper: Write a JSON key-value pair for an integer */
static void qlog_json_uint(FILE* f, const char* key, uint64_t value) {
    (void)fputc('"', f);
    (void)fputs(key, f);
    qlog_fns_text_uint(f, "\": ", value);
}

/* Helper: Write a JSON key-value pair for a string */
static void qlog_json_str(FILE* f, const char* key, const char* value) {
    fprintf(f, "\"%s\": \"%s\"", key, value);
}

static void qlog_json_boolean(FILE* f, const char* key, int value) {
    fprintf(f, "\"%s\": %s", key, (value == 0) ? "false" : "true");
}

/* Helper: write a binary string parameter */
const uint8_t * qlog_frame_hex_string(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max, uint64_t l)
{
    int error_found = (l > (uint64_t)(bytes_max - bytes));

    fprintf(f, "\"");
    if (error_found) {
        fprintf(f, "... coding error!");
        bytes = NULL;
    }
    else {
        /* Convert in a local buffer: a call to fprintf for each byte costs
         * much more than the conversion itself. */
        static const char hex_digits[] = "0123456789abcdef";
        char hex_buffer[256];
        size_t hex_length = 0;

        for (uint64_t x = 0; x < l; x++) {
            if (hex_length + 2 > sizeof(hex_buffer)) {
                (void)fwrite(hex_buffer, 1, hex_length, f);
                hex_length = 0;
            }
            hex_buffer[hex_length++] = hex_digits[bytes[x] >> 4];
            hex_buffer[hex_length++] = hex_digits[bytes[x] & 0x0f];
        }
        if (hex_length > 0) {
            (void)fwrite(hex_buffer, 1, hex_length, f);
        }
        bytes += l;
    }

    fprintf(f, "\"");
    return bytes;
}


/* QLOG for frames with one parameter */
const uint8_t* qlog_frame_one_param(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max, char const * p_name)
{
    uint64_t param_value;
    if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &param_value)) != NULL) {
        fprintf(f, ", ");
        qlog_json_uint(f, p_name, param_value);
    }
    return bytes;
}

/* QLOG for frames with two parameters */
const uint8_t* qlog_frame_two_params(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max, char const* p_name1, char const* p_name2)
{
    uint64_t param_value1;
    uint64_t param_value2;
    if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &param_value1)) != NULL &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &param_value2)) != NULL) {
        fprintf(f, ", ");
        qlog_json_uint(f, p_name1, param_value1);
        fprintf(f, ", ");
        qlog_json_uint(f, p_name2, param_value2);
    }
    return bytes;
}

/* Write the fields of a STREAM frame. sample points to the first
 * sample_length bytes of the stream data. */
static void qlog_frame_stream_fields(FILE* f, uint64_t stream_id, uint64_t offset, uint64_t length,
    int fin, int has_length, const uint8_t* sample, size_t sample_length)
{
    fprintf(f, ", ");
    qlog_json_uint(f, "stream_id", stream_id);
    fprintf(f, ", ");
    qlog_json_uint(f, "offset", offset);
    fprintf(f, ", ");
    qlog_json_boolean(f, "fin", fin);
    if (!has_length) {
        fprintf(f, ", \"has_length\": false");
    }
    fprintf(f, ", \"raw\": {");
    qlog_json_uint(f, "length", length);
    if (sample_length > 0) {
        fprintf(f, ", \"data\": ");
        qlog_frame_hex_string(f, sample, sample + sample_length, sample_length);
    }
    fprintf(f, "}");
}

const uint8_t* qlog_frame_stream(FILE* f, const uint8_t* first_byte, const uint8_t* bytes_max)
{
    uint64_t stream_id;
    size_t data_length;
    uint64_t offset;
    size_t consumed;
    const uint8_t* bytes = first_byte;
    int fin;
    int ret = picoquic_parse_stream_header(
        first_byte, bytes_max - first_byte, &stream_id, &offset, &data_length, &fin, &consumed);
    if (ret != 0) {
        bytes = NULL;
    }
    else {
        size_t extra_bytes = 8;
        bytes += consumed;
        if (extra_bytes > data_length) {
            extra_bytes = data_length;
        }
        qlog_frame_stream_fields(f, stream_id, offset, data_length, fin, (*first_byte & 2) != 0, bytes, extra_bytes);
        bytes += data_length;
    }
    return bytes;
}

const uint8_t* qlog_frame_ack(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max, int has_path_id, int has_ecn,
    uint8_t ack_delay_exponent)
{
    uint64_t path_id = 0;
    uint64_t num_block;
    uint64_t largest;
    uint64_t ack_delay;
    size_t   consumed;

    if (picoquic_parse_ack_header(bytes, bytes_max - bytes, &num_block,
        (has_path_id) ? &path_id : NULL,
        &largest, &ack_delay, &consumed,
        ack_delay_exponent) != 0) {
        bytes = NULL;
    }
    else {
        bytes += consumed;
        /* write the header part */
        if (has_path_id) {
            qlog_fns_text_uint(f, ", \"path_id\": ", path_id);
        }
        qlog_fns_timestamp(f, ", \"ack_delay\": ", (int64_t)ack_delay);
        fprintf(f, ", \"acked_ranges\": [");
        for (uint64_t i = 0; i <= num_block; i++) {
            uint64_t skip = 0;
            int64_t start_range;
            int64_t end_range;
            uint64_t range = 0;

            if ((i != 0 &&
                (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &skip)) == NULL) ||
                (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &range)) == NULL ||
                largest < skip + range) {
                /* error in encoding of range */
                fprintf(f, "%s[-1, -1]", (i != 0) ? ", " : "");
                break;
            }
            else {
                if (i != 0) {
                    /* Skip the gap */
                    skip++;
                    largest -= skip;
                    fprintf(f, ", ");
                }
                start_range = largest - range;
                end_range = (int64_t)largest;
                qlog_fns_text_int(f, "[", start_range);
                qlog_fns_text_int(f, ", ", end_range);
                (void)fputc(']', f);
                largest -= range + 1;
            }
        }
        fprintf(f, "]");

        if (has_ecn && bytes != NULL) {
            char const* ecn_name[3] = { "ect0", "ect1", "ce" };
            for (int ecnx = 0; ecnx < 3; ecnx++) {
                uint64_t ecn_v = 0;
                if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &ecn_v)) != NULL) {
                    (void)fputs(", \"", f);
                    (void)fputs(ecn_name[ecnx], f);
                    qlog_fns_text_uint(f, "\": ", ecn_v);
                }
                else {
                    break;
                }
            }
        }
    }
    return bytes;
}

/* Write the error of a frame: the mapped name, the TLS alert for a crypto error,
 * and the code if the name is unknown. */
static void qlog_frame_error(FILE* f, uint64_t error_code, int app_error)
{
    char const* name = "unknown";

    if (!app_error && error_code >= PICOQUIC_TRANSPORT_CRYPTO_ERROR(0) &&
        error_code <= PICOQUIC_TRANSPORT_CRYPTO_ERROR(0xff)) {
        fprintf(f, "\"error\": \"crypto_error_0x%03" PRIx64 "\"", error_code);
    }
    else {
        if (!app_error) {
            int is_internal = (error_code >= PICOQUIC_ERROR_CLASS && error_code < PICOQUIC_ERROR_CLASS + 0x100);
            name = picoquic_error_name((is_internal) ? PICOQUIC_TRANSPORT_INTERNAL_ERROR : error_code);
        }
        qlog_json_str(f, "error", name);
        if (strcmp(name, "unknown") == 0) {
            fprintf(f, ", ");
            qlog_json_uint(f, "error_code", error_code);
        }
    }
}

const uint8_t* qlog_frame_reset(FILE * f, const uint8_t * bytes, const uint8_t * bytes_max, int is_at)
{
    uint64_t stream_id;
    uint64_t error_code;
    uint64_t final_size = 0;
    uint64_t reliable_size = 0;

    if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &stream_id)) != NULL &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &error_code)) != NULL &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &final_size)) != NULL &&
        (is_at == 0 || (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &reliable_size)) != NULL)
        ) {
        fprintf(f, ", ");
        qlog_json_uint(f, "stream_id", stream_id);
        fprintf(f, ", ");
        qlog_frame_error(f, error_code, 1);
        fprintf(f, ", ");
        qlog_json_uint(f, "final_size", final_size);
        if (is_at) {
            fprintf(f, ", ");
            qlog_json_uint(f, "reliable_size", reliable_size);
        }
    }
    return bytes;
}

const uint8_t* qlog_frame_connection_close(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max, int app_error)
{
    uint64_t error_code;
    uint64_t trigger_frame_type = 0;
    uint64_t reason_length = 0;

    if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &error_code)) != NULL &&
        (app_error || (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &trigger_frame_type)) != NULL) &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &reason_length)) != NULL) {
        fprintf(f, ", \"error_space\": \"%s\", ",
            (app_error) ? "application" : "transport");
        qlog_frame_error(f, error_code, app_error);
        if (!app_error && trigger_frame_type != 0) {
            /* Document the offending frame type */
            char const* trigger_frame_type_name = picoquic_frame_name(trigger_frame_type); 
            if (strcmp(trigger_frame_type_name, "unknown") == 0) {
                fprintf(f, ", \"trigger_frame_type\": \"%"PRIx64"\"", trigger_frame_type);
            }
            else {
                fprintf(f, ", \"trigger_frame_type\": \"%s\"", trigger_frame_type_name);
            }
        }
        if (reason_length > 0){
            if ((size_t)(bytes_max - bytes) >= reason_length) {
                fprintf(f, ", \"reason\": \"");
                qlog_fns_char_content(f, bytes, reason_length);
                fprintf(f, "\"");
                bytes += reason_length;
            }
            else {
                /* error in encoding of reason phrase */
                fprintf(f, ", \"reason\": \"encoding error\"");
                bytes = NULL;
            }
        }
    }
    return bytes;
}

const uint8_t* qlog_frame_stop_sending(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max)
{
    uint64_t stream_id;
    uint64_t error_code;

    if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &stream_id)) != NULL &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &error_code)) != NULL) {
        fprintf(f, ", ");
        qlog_json_uint(f, "stream_id", stream_id);
        fprintf(f, ", ");
        qlog_frame_error(f, error_code, 1);
    }
    return bytes;
}

const uint8_t* qlog_frame_path_abandon(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max)
{
    uint64_t path_id;
    uint64_t error_code;

    if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &path_id)) != NULL &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &error_code)) != NULL) {
        fprintf(f, ", ");
        qlog_json_uint(f, "path_id", path_id);
        fprintf(f, ", ");
        qlog_frame_error(f, error_code, 0);
    }
    return bytes;
}

const uint8_t* qlog_frame_max_streams(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max, int is_bidir, int is_blocked)
{
    uint64_t max_streams;
    fprintf(f, ", ");
    if (is_bidir){
        qlog_json_str(f, "stream_type", "bidirectional");
    }
    else {
        qlog_json_str(f, "stream_type", "unidirectional");
    }
    if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &max_streams)) != NULL) {
        fprintf(f, ", ");
        qlog_json_uint(f, (is_blocked)?"limit":"maximum", max_streams);
    }
    return bytes;
}

const uint8_t* picoquic_frame_new_connection_id(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max, int has_path_id)
{
    uint64_t path_id = 0;
    uint64_t sequence_number;
    uint64_t retire_prior_to;
    uint8_t cid_length;

    if (has_path_id) {
        if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &path_id)) == NULL) {
            return NULL;
        }
        fprintf(f, ", ");
        qlog_json_uint(f, "path_id", path_id);
    }
    if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &sequence_number)) == NULL ||
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &retire_prior_to)) == NULL ||
        (bytes = picoquic_frames_uint8_decode(bytes, bytes_max, &cid_length)) == NULL) {
        return NULL;
    }
    fprintf(f, ", ");
    qlog_json_uint(f, "sequence_number", sequence_number);
    fprintf(f, ", ");
    qlog_json_uint(f, "retire_prior_to", retire_prior_to);
    fprintf(f, ", ");
    fprintf(f, "\"connection_id\": ");
    bytes = qlog_frame_hex_string(f, bytes, bytes_max, cid_length);
    if (bytes != NULL) {
        fprintf(f, ", \"stateless_reset_token\": ");
        bytes = qlog_frame_hex_string(f, bytes, bytes_max, 16);
    }
    return bytes;
}

const uint8_t* qlog_frame_crypto_hs(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max)
{
    uint64_t offset;
    uint64_t length;

    if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &offset)) != NULL &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &length)) != NULL) {
        fprintf(f, ", ");
        qlog_json_uint(f, "offset", offset);
        fprintf(f, ", \"raw\": {");
        qlog_json_uint(f, "length", length);
        fprintf(f, "}");
        if (length <= (uint64_t)(bytes_max - bytes)) {
            bytes += length;
        }
        else {
            bytes = NULL;
        }
    }
    return bytes;
}

const uint8_t* qlog_frame_new_token(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max)
{
    uint64_t token_length;

    if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &token_length)) != NULL) {
        fprintf(f, ", \"token\": {\"raw\": {\"data\": ");
        bytes = qlog_frame_hex_string(f, bytes, bytes_max, token_length);
        fprintf(f, "}}");
    }
    return bytes;
}

const uint8_t* qlog_frame_path_challenge_response(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max)
{
    if (bytes + 8 > bytes_max) {
        bytes = NULL;
    }
    else {
        fprintf(f, ", \"data\": ");
        bytes = qlog_frame_hex_string(f, bytes, bytes_max, 8);
    }
    return bytes;
}


const uint8_t* qlog_frame_datagram(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max, int has_length)
{

    if (has_length) {
        uint64_t length;
        if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &length)) == NULL ||
            length > (uint64_t)(bytes_max - bytes)) {
            return NULL;
        }
        fprintf(f, ", \"raw\": {");
        qlog_json_uint(f, "length", length);
        fprintf(f, "}");
        bytes += length;
    }
    else {
        bytes = bytes_max;
    }
    return bytes;
}

const uint8_t* qlog_frame_ack_frequency(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max)
{
    uint64_t sequence_number;
    uint64_t packet_tolerance;
    uint64_t max_ack_delay;
    uint64_t reordering_threshold;
    if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &sequence_number)) == NULL ||
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &packet_tolerance)) == NULL ||
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &max_ack_delay)) == NULL ||
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &reordering_threshold)) == NULL) {
        return NULL;
    }
    fprintf(f, ", ");
    qlog_json_uint(f, "sequence_number", sequence_number);
    fprintf(f, ", ");
    qlog_json_uint(f, "packet_tolerance", packet_tolerance);
    fprintf(f, ", ");
    qlog_fns_timestamp(f, "\"max_ack_delay\": ", (int64_t)max_ack_delay);
    fprintf(f, ", ");
    qlog_json_uint(f, "reordering_threshold", reordering_threshold);
    return bytes;
}

void qlog_frame_ip_address(FILE* f, const uint8_t* addr, uint64_t addr_length)
{
    fprintf(f, "\"");
    if (addr_length == 4) {
        /* IPv4 address */
        for (int x = 0; x < 4; x++) {
            if (x != 0) {
                fprintf(f, ".");
            }
            fprintf(f, "%d", addr[x]);
        }
    }
    else if (addr_length == 16) {
        /* IPv6 address */
        for (int x = 0; x < 8; x++) {
            uint16_t w = 0;
            for (int y = 0; y < 2; y++) {
                w <<= 8;
                w += addr[x * 2 + y];
            }
            if (x != 0) {
                fprintf(f, ":");
            }
            fprintf(f, "%x", w);
        }
    }
    else {
        fprintf(f, "invalid address length %" PRIu64, addr_length);
    }
    fprintf(f, "\"");
}

const uint8_t* qlog_frame_bdp(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max)
{
    uint64_t lifetime;
    uint64_t recon_bytes_in_flight;
    uint64_t recon_min_rtt;
    uint64_t saved_ip_length;
    const uint8_t* saved_ip;

    if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &lifetime)) == NULL ||
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &recon_bytes_in_flight)) == NULL ||
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &recon_min_rtt)) == NULL ||
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &saved_ip_length)) == NULL ||
        (saved_ip_length != 4 && saved_ip_length != 16) ||
        (bytes + saved_ip_length > bytes_max)) {
        return NULL;
    }
    saved_ip = bytes;
    bytes += saved_ip_length;

    fprintf(f, ", ");
    qlog_json_uint(f, "lifetime", lifetime);
    fprintf(f, ", ");
    qlog_json_uint(f, "recon_bytes_in_flight", recon_bytes_in_flight);
    fprintf(f, ", ");
    qlog_json_uint(f, "recon_min_rtt", recon_min_rtt);
    fprintf(f, ", ");
    fprintf(f, "\"saved_ip\": ");
    qlog_frame_ip_address(f, saved_ip, saved_ip_length);

    return bytes;
}

const uint8_t* qlog_frame_observed_address(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max, picoquic_frame_type_enum_t ftype)
{
    uint64_t sequence;
    const uint8_t* addr;
    uint16_t port;

    if ((bytes = picoquic_parse_observed_address_frame(bytes, bytes_max, ftype,
        &sequence, &addr, &port)) != NULL) {
        uint64_t addr_length = (ftype & 1) == 0 ? 4 : 16;
        fprintf(f, ", ");
        qlog_json_uint(f, "sequence", sequence);
        fprintf(f, ", ");
        fprintf(f, "\"address\": ");
        qlog_frame_ip_address(f, addr, addr_length);
        fprintf(f, ", ");
        qlog_json_uint(f, "port", port);
    }
    return bytes;
}

/* Write the fields of one frame, after its frame type. first_byte points to
 * the frame type, and bytes to the first byte after the frame type. Return the
 * pointer where the caller continues to parse, or NULL to stop. */
static const uint8_t* qlog_frame_body(FILE* f, const uint8_t* first_byte, const uint8_t* bytes,
    const uint8_t* bytes_max, uint64_t frame_id, uint8_t ack_delay_exponent)
{
    if (PICOQUIC_IN_RANGE(frame_id, picoquic_frame_type_stream_range_min, picoquic_frame_type_stream_range_max)) {
        bytes = qlog_frame_stream(f, first_byte, bytes_max);
    }
    else {
        switch (frame_id) {
        case picoquic_frame_type_padding:
            while (bytes < bytes_max && *bytes == picoquic_frame_type_padding) {
                bytes++;
            }
            break;
        case picoquic_frame_type_ping:
            break;
        case picoquic_frame_type_ack:
            bytes = qlog_frame_ack(f, first_byte, bytes_max, 0, 0, ack_delay_exponent);
            break;
        case picoquic_frame_type_ack_ecn:
            bytes = qlog_frame_ack(f, first_byte, bytes_max, 0, 1, ack_delay_exponent);
            break;
        case picoquic_frame_type_path_ack:
            bytes = qlog_frame_ack(f, first_byte, bytes_max, 1, 0, ack_delay_exponent);
            break;
        case picoquic_frame_type_path_ack_ecn:
            bytes = qlog_frame_ack(f, first_byte, bytes_max, 1, 1, ack_delay_exponent);
            break;
        case picoquic_frame_type_reset_stream:
            bytes = qlog_frame_reset(f, bytes, bytes_max, 0);
            break;
        case picoquic_frame_type_reset_stream_at:
            bytes = qlog_frame_reset(f, bytes, bytes_max, 1);
            break;
        case picoquic_frame_type_connection_close:
            bytes = qlog_frame_connection_close(f, bytes, bytes_max, 0);
            break;
        case picoquic_frame_type_application_close:
            bytes = qlog_frame_connection_close(f, bytes, bytes_max, 1);
            break;
        case picoquic_frame_type_max_data:
            bytes = qlog_frame_one_param(f, bytes, bytes_max, "maximum");
            break;
        case picoquic_frame_type_max_stream_data:
            bytes = qlog_frame_two_params(f, bytes, bytes_max, "stream_id", "maximum");
            break;
        case picoquic_frame_type_max_streams_bidir:
            bytes = qlog_frame_max_streams(f, bytes, bytes_max, 1, 0);
            break;
        case picoquic_frame_type_max_streams_unidir:
            bytes = qlog_frame_max_streams(f, bytes, bytes_max, 0, 0);
            break;
        case picoquic_frame_type_data_blocked:
            bytes = qlog_frame_one_param(f, bytes, bytes_max, "limit");
            break;
        case picoquic_frame_type_stream_data_blocked:
            bytes = qlog_frame_two_params(f, bytes, bytes_max, "stream_id", "limit");
            break;
        case picoquic_frame_type_streams_blocked_bidir:
            bytes = qlog_frame_max_streams(f, bytes, bytes_max, 1, 1);
            break;
        case picoquic_frame_type_streams_blocked_unidir:
            bytes = qlog_frame_max_streams(f, bytes, bytes_max, 0, 1);
            break;
        case picoquic_frame_type_new_connection_id:
            bytes = picoquic_frame_new_connection_id(f, bytes, bytes_max, 0);
            break;
        case picoquic_frame_type_path_new_connection_id:
            bytes = picoquic_frame_new_connection_id(f, bytes, bytes_max, 1);
            break;
        case picoquic_frame_type_stop_sending:
            bytes = qlog_frame_stop_sending(f, bytes, bytes_max);
            break;
        case picoquic_frame_type_path_challenge:
            bytes = qlog_frame_path_challenge_response(f, bytes, bytes_max);
            break;
        case picoquic_frame_type_path_response:
            bytes = qlog_frame_path_challenge_response(f, bytes, bytes_max);
            break;
        case picoquic_frame_type_crypto_hs:
            bytes = qlog_frame_crypto_hs(f, bytes, bytes_max);
            break;
        case picoquic_frame_type_new_token:
            bytes = qlog_frame_new_token(f, bytes, bytes_max);
            break;
        case picoquic_frame_type_retire_connection_id:
            bytes = qlog_frame_one_param(f, bytes, bytes_max, "sequence_number");
            break;
        case picoquic_frame_type_path_retire_connection_id:
            bytes = qlog_frame_two_params(f, bytes, bytes_max, "path_id", "sequence_number");
            break;
        case picoquic_frame_type_handshake_done:
            break;
        case picoquic_frame_type_datagram:
            bytes = qlog_frame_datagram(f, bytes, bytes_max, 0);
            break;
        case picoquic_frame_type_datagram_l:
            bytes = qlog_frame_datagram(f, bytes, bytes_max, 1);
            break;
        case picoquic_frame_type_ack_frequency:
            bytes = qlog_frame_ack_frequency(f, bytes, bytes_max);
            break;
        case picoquic_frame_type_immediate_ack:
            break;
        case picoquic_frame_type_time_stamp:
            bytes = qlog_frame_one_param(f, bytes, bytes_max, "time_stamp");
            break;
        case picoquic_frame_type_path_abandon:
            bytes = qlog_frame_path_abandon(f, bytes, bytes_max);
            break;
        case picoquic_frame_type_path_backup:
            bytes = qlog_frame_two_params(f, bytes, bytes_max, "path_id", "sequence");
            break;
        case picoquic_frame_type_path_available:
            bytes = qlog_frame_two_params(f, bytes, bytes_max, "path_id", "sequence");
            break;
        case picoquic_frame_type_bdp:
            bytes = qlog_frame_bdp(f, bytes, bytes_max);
            break;
        case picoquic_frame_type_max_path_id:
            bytes = qlog_frame_one_param(f, bytes, bytes_max, "max_path_id");
            break;
        case picoquic_frame_type_paths_blocked:
            bytes = qlog_frame_one_param(f, bytes, bytes_max, "max_path_id");
            break;
        case picoquic_frame_type_path_cid_blocked:
            bytes = qlog_frame_two_params(f, bytes, bytes_max, "path_id", "next_sequence_number");
            break;
        case picoquic_frame_type_observed_address_v4:
        case picoquic_frame_type_observed_address_v6:
            bytes = qlog_frame_observed_address(f, bytes, bytes_max, frame_id);
            break;
        default:
            fprintf(f, ", ");
            qlog_json_uint(f, "frame_type_bytes", frame_id);
        }
    }
    return bytes;
}

void qlog_frames(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max, int skip_padding, uint8_t ack_delay_exponent)
{
    int ret = 0;
    char const* comma_if_needed = "";

    while (ret == 0 && bytes != NULL && bytes < bytes_max) {
        const uint8_t* first_byte = bytes;
        uint64_t frame_id;
        if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &frame_id)) == NULL) {
            break;
        }
        /* For compatibility with the old version, do not log padding */
        if (frame_id == picoquic_frame_type_padding && skip_padding) {
            while (bytes < bytes_max && *bytes == picoquic_frame_type_padding) {
                bytes++;
            }
            continue;
        }
        /* Open the logging line for the frame */
        fprintf(f, "%s{ \n    \"frame_type\": \"%s\"", comma_if_needed, picoquic_frame_name(frame_id));
        comma_if_needed = ", ";

        bytes = qlog_frame_body(f, first_byte, bytes, bytes_max, frame_id, ack_delay_exponent);
        fprintf(f, "}");
    };
}

/* Write the fields of a STREAM frame record of a binary log. bytes points to
 * the first byte after the frame type. The log stores the frame header and the
 * first bytes of the data, normally at most 8. If the frame has no length
 * field, the log adds one at the end of the header and keeps the frame type.
 * If the header does not decode, write no fields. */
static void qlog_binlog_frame_stream(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max, uint64_t frame_id)
{
    uint64_t stream_id;
    uint64_t offset = 0;
    uint64_t length;

    if ((bytes = picoquic_frames_varint_decode(bytes, bytes_max, &stream_id)) != NULL &&
        ((frame_id & 4) == 0 || (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &offset)) != NULL) &&
        (bytes = picoquic_frames_varint_decode(bytes, bytes_max, &length)) != NULL) {
        size_t sample_length = (size_t)(bytes_max - bytes);
        if (sample_length > length) {
            sample_length = (size_t)length;
        }
        qlog_frame_stream_fields(f, stream_id, offset, length, (int)(frame_id & 1), (frame_id & 2) != 0,
            bytes, sample_length);
    }
}

/* Write the length of a DATAGRAM frame record of a binary log, for a frame
 * with a length field. The log stores only the frame type and the length. */
static void qlog_binlog_frame_datagram(FILE* f, const uint8_t* bytes, const uint8_t* bytes_max)
{
    uint64_t length;

    if (picoquic_frames_varint_decode(bytes, bytes_max, &length) != NULL) {
        fprintf(f, ", \"raw\": {");
        qlog_json_uint(f, "length", length);
        fprintf(f, "}");
    }
}

/* Write one frame record of a binary log. The record holds one frame, so the
 * function does not try to decode another frame from the record. If the
 * record is empty or its frame type does not decode, the function writes
 * nothing. Otherwise it writes a comma if frame_count is not 0, writes the
 * frame, and increments frame_count.
 * The log does not store all the data of STREAM, CRYPTO and DATAGRAM frames.
 * STREAM records, and DATAGRAM records with a length field, have their own
 * parsers. CRYPTO records use the common code, which writes the offset and the
 * length before it checks the data. */
void qlog_binlog_frame(FILE* f, const uint8_t* record, const uint8_t* record_end, int* frame_count,
    uint8_t ack_delay_exponent)
{
    uint64_t frame_id;
    const uint8_t* bytes = picoquic_frames_varint_decode(record, record_end, &frame_id);

    if (bytes != NULL) {
        fprintf(f, "%s{ \n    \"frame_type\": \"%s\"", (*frame_count != 0) ? ", " : "", picoquic_frame_name(frame_id));
        if (PICOQUIC_IN_RANGE(frame_id, picoquic_frame_type_stream_range_min, picoquic_frame_type_stream_range_max)) {
            qlog_binlog_frame_stream(f, bytes, record_end, frame_id);
        }
        else if (frame_id == picoquic_frame_type_datagram_l) {
            qlog_binlog_frame_datagram(f, bytes, record_end);
        }
        else {
            (void)qlog_frame_body(f, record, bytes, record_end, frame_id, ack_delay_exponent);
        }
        fprintf(f, "}");
        (*frame_count)++;
    }
}
