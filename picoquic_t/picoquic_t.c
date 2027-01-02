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
#ifdef _WINDOWS
#include "getopt.h"
#endif
#if defined(_WINDOWS) && defined(_WINDOWS64)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dbghelp.h>
#pragma comment(lib, "dbghelp.lib")
#endif
#include "picoquic.h"
#include "picoquic_utils.h"
#include "picoquictest.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#if defined(_WINDOWS) && defined(_WINDOWS64)
/* Temporary diagnostic: on an unhandled exception (e.g. access violation),
 * print a symbolized stack trace before the process dies. This is much
 * faster than reaching for an external debugger when a test crashes. */
static LONG WINAPI picoquic_t_crash_handler(EXCEPTION_POINTERS* ex)
{
    HANDLE process = GetCurrentProcess();
    HANDLE thread = GetCurrentThread();
    CONTEXT context_record = *ex->ContextRecord;
    STACKFRAME64 frame = { 0 };
    DWORD machine_type = IMAGE_FILE_MACHINE_AMD64;

    fprintf(stderr, "\n*** CRASH: exception code 0x%08lx at address %p ***\n",
        ex->ExceptionRecord->ExceptionCode, ex->ExceptionRecord->ExceptionAddress);

    SymSetOptions(SYMOPT_LOAD_LINES | SYMOPT_UNDNAME);
    SymInitialize(process, NULL, TRUE);

    frame.AddrPC.Offset = context_record.Rip;
    frame.AddrPC.Mode = AddrModeFlat;
    frame.AddrFrame.Offset = context_record.Rbp;
    frame.AddrFrame.Mode = AddrModeFlat;
    frame.AddrStack.Offset = context_record.Rsp;
    frame.AddrStack.Mode = AddrModeFlat;

    for (int i = 0; i < 32; i++) {
        if (!StackWalk64(machine_type, process, thread, &frame, &context_record,
            NULL, SymFunctionTableAccess64, SymGetModuleBase64, NULL)) {
            break;
        }
        if (frame.AddrPC.Offset == 0) {
            break;
        }

        char symbol_buffer[sizeof(SYMBOL_INFO) + 256] = { 0 };
        SYMBOL_INFO* symbol = (SYMBOL_INFO*)symbol_buffer;
        DWORD64 displacement64 = 0;
        DWORD displacement32 = 0;
        IMAGEHLP_LINE64 line = { 0 };

        symbol->SizeOfStruct = sizeof(SYMBOL_INFO);
        symbol->MaxNameLen = 255;
        line.SizeOfStruct = sizeof(IMAGEHLP_LINE64);

        if (SymFromAddr(process, frame.AddrPC.Offset, &displacement64, symbol)) {
            if (SymGetLineFromAddr64(process, frame.AddrPC.Offset, &displacement32, &line)) {
                fprintf(stderr, "  #%d %s + 0x%llx  (%s:%lu)\n", i, symbol->Name,
                    (unsigned long long)displacement64, line.FileName, line.LineNumber);
            }
            else {
                fprintf(stderr, "  #%d %s + 0x%llx  (no line info)\n", i, symbol->Name,
                    (unsigned long long)displacement64);
            }
        }
        else {
            fprintf(stderr, "  #%d 0x%p  (no symbol)\n", i, (void*)frame.AddrPC.Offset);
        }
    }
    fflush(stderr);

    return EXCEPTION_EXECUTE_HANDLER;
}
#endif

void picoquic_tls_api_unload(void);

typedef struct st_picoquic_test_def_t {
    char const* test_name;
    int (*test_fn)(void);
} picoquic_test_def_t;

typedef enum {
    test_not_run = 0,
    test_excluded,
    test_success,
    test_failed
} test_status_t;

static const picoquic_test_def_t test_table[] = {
    { "connection_id_print", util_connection_id_print_test },
    { "connection_id_parse", util_connection_id_parse_test },
    { "connection_id_decode", util_connection_id_decode_test },
    { "error_name", error_name_test },
    { "util_sprintf", util_sprintf_test },
    { "util_debug_print", util_debug_print_test },
    { "util_debug_pop_stream", util_debug_pop_stream_test },
    { "util_addr_text", util_addr_text_test },
    { "util_uint8_to_str", util_uint8_to_str_test },
    { "util_memcmp", util_memcmp_test },
    { "threading", util_threading_test },
    { "wait_thread", util_wait_thread_test },
    { "is_path_sane", util_is_path_sane_test },
    { "set_addr_port", util_set_addr_port_test },
    { "picohash", picohash_test },
    { "picohash_embedded", picohash_embedded_test },
    { "picohash_bytes", picohash_bytes_test },
    { "siphash", siphash_test },
    { "picolog_basic", picolog_basic_test },
    { "logger_textlog_malformed_frame", logger_textlog_malformed_frame_test },
    { "perflog_param_name", perflog_param_name_test },
    { "perflog_file_is_empty", perflog_file_is_empty_test },
    { "perflog_multi_cnx", perflog_multi_cnx_test },
    { "bytestream", bytestream_test },
    { "sockloop_basic", sockloop_basic_test },
    { "af_xdp_l3", af_xdp_l3_test },
    { "sockloop_time_check_stop", sockloop_time_check_stop_test },
    { "sockloop_eio", sockloop_eio_test },
    { "sockloop_errsock", sockloop_errsock_test },
    { "sockloop_ipv4", sockloop_ipv4_test },
    { "sockloop_send_err", sockloop_send_err_test },
    { "sockloop_bind_addr", sockloop_bind_addr_test },
    { "sockloop_migration", sockloop_migration_test },
    { "sockloop_nat", sockloop_nat_test },
    { "sockloop_send_source", sockloop_send_source_test },
    { "sockloop_delete_thread_allocated_param", sockloop_delete_thread_allocated_param_test },
    { "sockloop_server_set_context", sockloop_server_set_context_test },
    { "sockloop_start_server_threads", sockloop_start_server_threads_test },
    { "sockloop_system_call_duration", sockloop_system_call_duration_test },
    { "sockloop_thread", sockloop_thread_test },
    { "sockloop_thread_name", sockloop_thread_name_test },
    { "sockloop_thread_null_callback", sockloop_thread_null_callback_test },
    { "sockloop_qmux", sockloop_qmux_test },
    { "sockloop_qmux_badp", sockloop_qmux_badp_test },
    { "sockloop_qmux_win_recv", sockloop_qmux_win_recv_test },
    { "sockloop_qmux_win_accept", sockloop_qmux_win_accept_test },
    { "sockloop_qmux_win_reset", sockloop_qmux_win_reset_test },
    { "sockloop_qmux_cnx_sockets_limit", sockloop_qmux_cnx_sockets_limit_test },
    { "sockloop_qmux_close", sockloop_qmux_close_test },
    { "sockloop_qmux_send_reset", sockloop_qmux_send_reset_test },
    { "sockloop_eintr", sockloop_eintr_test },
    { "sockloop_recv_coalesced", sockloop_recv_coalesced_test },
    { "sockloop_short_wait", sockloop_short_wait_test },
    { "splay", splay_test },
    { "rbtree", rbtree_test },
    { "create_cnx", create_cnx_test },
    { "create_quic", create_quic_test },
    { "stateless_packet_queue_limit", stateless_packet_queue_limit_test },
    { "cnx_deleted_callback", cnx_deleted_callback_test },
    { "parseheader", parseheadertest },
    { "incoming_initial", incoming_initial_test },
    { "header_length", header_length_test },
    { "pn2pn64", pn2pn64test },
    { "intformat", intformattest },
    { "varint", varint_test },
    { "sqrt_for_test", sqrt_for_test_test },
    { "ack_sack", sacktest },
    { "ack_stress", sack_stress_test },
    { "frames_skip", skip_frame_test },
    { "frames_parse", parse_frame_test },
    { "frames_repeat", frames_repeat_test },
    { "frames_ackack_error", frames_ackack_error_test },
    { "crypto_hs_is_last", crypto_hs_is_last_test },
    { "observed_address_ack_after_path_deleted", observed_address_ack_after_path_deleted_test },
    { "frames_ackof_error", frames_ackof_error_test },
    { "reset_stream_at_needs_repeat", reset_stream_at_needs_repeat_test },
    { "process_ack_of_reset_stream_at", process_ack_of_reset_stream_at_test },
    { "stop_sending_needs_repeat", stop_sending_needs_repeat_test },
    { "ack_frequency_needs_repeat", ack_frequency_needs_repeat_test },
    { "stream_invalid_id", stream_invalid_id_test },
    { "stream_never_called_apis", stream_never_called_apis_test },
    { "queue_multipath_blocked_frames", queue_multipath_blocked_frames_test },
    { "skip_immediate_ack_frame", skip_immediate_ack_frame_test },
    { "quicctx_never_called_apis", quicctx_never_called_apis_test },
    { "frames_format", frames_format_test },
    { "flow_control_check_stream_offset", flow_control_check_stream_offset_test },
    { "signal_stream_reset", signal_stream_reset_test },
    { "stream_fin_after_reset", stream_fin_after_reset_test },
    { "stream_reset_below_received", stream_reset_below_received_test },
    { "stream_fin_below_received", stream_fin_below_received_test },
#ifdef PICOQUIC_WITH_DIRECT_RECEIVE
    { "stream_fin_after_reset_direct", stream_fin_after_reset_direct_test },
#endif
    { "null_callback_setters", null_callback_setters_test },
    { "logger", logger_test },
    { "binlog", binlog_test },
    { "binlog_compare_mismatch", binlog_compare_mismatch_test },
    { "unified_log_multi_backend", unified_log_multi_backend_test },
    { "qlog_frames", qlog_frames_test },
    { "qlog_ack_delay_exponent", qlog_ack_delay_exponent_test },
    { "app_message_overflow", app_message_overflow_test },
    { "TlsStreamFrame", TlsStreamFrameTest },
    { "StreamZeroFrame", StreamZeroFrameTest },
    { "stream_splay", stream_splay_test },
    { "stream_output", stream_output_test },
    { "stream_retransmit_copy", test_copy_for_retransmit },
    { "dataqueue_copy", dataqueue_copy_test },
    { "dataqueue_packet", dataqueue_packet_test },
    { "dataqueue_dead_stream", dataqueue_dead_stream_test },
    { "dataqueue_priority", dataqueue_priority_test },
    { "dataqueue_order", dataqueue_order_test },
    { "dataqueue_declined", dataqueue_declined_test },
    { "stateless_blowback", test_stateless_blowback },
    { "ack_send", sendacktest },
    { "ack_loop", sendack_loop_test },
    { "ack_range", ackrange_test },
    { "ack_disorder", ack_disorder_test },
    { "ack_horizon", ack_horizon_test },
    { "sack_list_unbounded_growth", sack_list_unbounded_growth_test },
    { "sack_list_stream_bytes_unbounded", sack_list_stream_bytes_unbounded_test },
    { "sack_list_horizon_backward", sack_list_horizon_backward_test },
    { "ack_loss_since_sent", ack_loss_since_sent_test },
    { "ack_delay_per_path", ack_delay_per_path_test },
    { "rtt_ack_delay", rtt_ack_delay_test },
    { "ackfrq_idle_pto", ackfrq_idle_pto_test },
    { "ackfrq_pto", ackfrq_pto_test },
    { "ack_old_packets_loss", ack_old_packets_loss_test },
    { "persistent_congestion", persistent_congestion_test },
    { "ack_only_loss", ack_only_loss_test },
    { "rack_ack_delay", rack_ack_delay_test },
    { "ack_probe", ack_probe_test },
    { "ack_ecn_reset", ack_ecn_reset_test },
    { "ack_ecn_path", ack_ecn_path_test },
    { "ack_ecn_coalesced", ack_ecn_coalesced_test },
    { "ack_of_ack", ack_of_ack_test },
    { "ackfrq_basic", ackfrq_basic_test },
    { "ackfrq_short", ackfrq_short_test },
    { "ackfrq_min_delay", ackfrq_min_delay_test },
    { "ackfrq_gap", ackfrq_gap_test },
    { "ackfrq_unilateral", ackfrq_unilateral_test },
    { "sim_link", sim_link_test },
    { "clear_text_aead", cleartext_aead_test },
    { "pn_ctr", pn_ctr_test },
    { "cleartext_pn_enc", cleartext_pn_enc_test },
    { "cid_for_lb", cid_for_lb_test },
    { "cid_for_lb_cli", cid_for_lb_cli_test },
    { "retry_protection_vector", retry_protection_vector_test },
    { "retry_protection_v2", retry_protection_v2_test },
    { "draft17_vector", draft17_vector_test },
    { "dtn_basic", dtn_basic_test },
    { "dtn_data", dtn_data_test },
    { "dtn_silence", dtn_silence_test },
    { "dtn_twenty", dtn_twenty_test },
    { "pn_enc_1rtt", pn_enc_1rtt_test },
    { "not_decrypted_stash", not_decrypted_stash_test },
    { "new_cnxid_stash", cnxid_stash_test },
    { "new_cnxid", new_cnxid_test },
    { "pacing", pacing_test },
    { "pacing_repeat", pacing_repeat_test },
    { "packet_names", packet_names_test },
#if 0
    /* The TLS API connect test is only useful when debugging issues step by step */
    { "tls_api_connect", tls_api_connect_test },
#endif
    { "tls_api", tls_api_test },
    { "tls_api_certificate_compression_disabled", tls_api_certificate_compression_disabled_test },
    { "tls_handshake_pool_exhausted", tls_handshake_pool_exhausted_test },
    { "tls_api_inject_hs_ack", tls_api_inject_hs_ack_test },
    { "tls_exporter", tls_exporter_test },
    { "null_sni", null_sni_test },
    { "silence_test", tls_api_silence_test },
    { "code_version", code_version_test },
    { "version_negotiation", tls_api_version_negotiation_test },
    { "version_invariant", tls_api_version_invariant_test },
    { "version_negotiation_spoof", test_version_negotiation_spoof },
    { "wrong_source_addr_initial", wrong_source_addr_initial_test },
    { "wrong_source_addr_vn", wrong_source_addr_vn_test },
    { "wrong_source_addr_retry", wrong_source_addr_retry_test },
    { "retry_token_length", retry_token_length_test },
    { "stored_token_length", stored_token_length_test },
    { "send_buffer_bounds", send_buffer_bounds_test },
    { "first_loss", tls_api_client_first_loss_test },
    { "second_loss", tls_api_client_second_loss_test },
    { "SH_loss", tls_api_server_first_loss_test },
    { "client_losses", tls_api_client_losses_test },
    { "server_losses", tls_api_server_losses_test },
    { "many_losses", tls_api_many_losses },
    { "initial_ping", initial_ping_test },
    { "initial_ping_ack", initial_ping_ack_test },
    { "datagram", datagram_test },
    { "datagram_rt", datagram_rt_test },
    { "datagram_rt_skip", datagram_rt_skip_test },
    { "datagram_rtnew_skip", datagram_rtnew_skip_test },
    { "datagram_loss", datagram_loss_test },
    { "datagram_lost_error", datagram_lost_error_test },
    { "datagram_acked_error", datagram_acked_error_test },
    { "datagram_size", datagram_size_test },
    { "datagram_small", datagram_small_test },
    { "datagram_small_new", datagram_small_new_test },
    { "datagram_small_packet", datagram_small_packet_test },
    { "datagram_too_long_test", datagram_too_long_test },
    { "datagram_unnegotiated_zero", datagram_unnegotiated_zero_test },
    { "datagram_send_limit", datagram_send_limit_test },
    { "datagram_ready_fit", datagram_ready_fit_test },
    { "datagram_wifi", datagram_wifi_test },
    { "datagram_app_limited_bbr", datagram_app_limited_bbr_test },
    { "ddos_amplification", ddos_amplification_test },
    { "ddos_amplification_0rtt", ddos_amplification_0rtt_test },
    { "ddos_amplification_8k", ddos_amplification_8k_test },
    { "blackhole", blackhole_test },
    { "no_ack_frequency", no_ack_frequency_test },
    { "immediate_ack", immediate_ack_test },
    { "connection_drop", connection_drop_test },
    { "vn_tp", vn_tp_test },
    { "vn_compat", vn_compat_test },
    { "vn_upgrade", vn_upgrade_test },
    { "transport_param_default", transport_param_default_test },
    { "stream_rank", stream_rank_test },
    { "stream_id_limit", stream_id_limit_test },
    { "provide_stream_buffer", provide_stream_buffer_test },
    { "transport_param", transport_param_test },
    { "tls_api_sni", tls_api_sni_test },
    { "tls_api_alpn", tls_api_alpn_test },
    { "tls_x25519", tls_x25519_test },
    { "tls_x25519mlkem", tls_x25519mlkem_test },
    { "tls_api_dispose_certificate_verifier", tls_api_dispose_certificate_verifier_test },
    { "tls_api_remove_ticket", tls_api_remove_ticket_test },
    { "tls_api_null_arg_checks", tls_api_null_arg_checks_test },
    { "tls_api_server_decrypt_short_token", tls_api_server_decrypt_short_token_test },
    { "tls_api_set_key_exchange_no_master", tls_api_set_key_exchange_no_master_test },
    { "tls_api_set_key_log_file_twice", tls_api_set_key_log_file_twice_test },
    { "tls_api_verify_retry_protection_short", tls_api_verify_retry_protection_short_test },
    { "tls_api_wrong_alpn", tls_api_wrong_alpn_test },
    { "tls_api_oneway_stream", tls_api_oneway_stream_test },
    { "tls_api_q_and_r_stream", tls_api_q_and_r_stream_test },
    { "tls_api_q2_and_r2_stream", tls_api_q2_and_r2_stream_test },
    { "implicit_ack", implicit_ack_test },
    { "stateless_reset", stateless_reset_test },
    { "stateless_reset_bad", stateless_reset_bad_test },
    { "stateless_reset_client", stateless_reset_client_test },
    { "stateless_reset_handshake", stateless_reset_handshake_test },
    { "immediate_close", immediate_close_test },
    { "tls_api_very_long_stream", tls_api_very_long_stream_test },
    { "tls_api_very_long_max", tls_api_very_long_max_test },
    { "tls_api_very_long_with_err", tls_api_very_long_with_err_test },
    { "tls_api_very_long_congestion", tls_api_very_long_congestion_test },
    { "many_short_loss", many_short_loss_test },
    { "retry", tls_api_retry_test },
    { "retry_large", tls_api_retry_large_test},
    { "retry_short_cid", tls_api_retry_short_cid_test},
    { "retry_short_cid_token", tls_api_retry_short_cid_token_test},
    { "retry_token", tls_retry_token_test },
    { "retry_token_valid", tls_retry_token_valid_test },
    { "retry_token_bad_rcid", tls_retry_token_bad_rcid_test },
    { "two_connections", tls_api_two_connections_test },
    { "multiple_versions", tls_api_multiple_versions_test },
    { "keep_alive", keep_alive_test },
    { "keep_alive_idle", keep_alive_idle_test },
    { "keep_alive_probe", keep_alive_probe_test },
    { "integrity_limit", integrity_limit_test },
    { "excess_repeat", excess_repeat_test },
    { "netperf_basic", netperf_basic_test },
    { "netperf_bbr", netperf_bbr_test },
    { "nat_attack", nat_attack_test },
    { "sockets", socket_test },
    { "socket_ecn", socket_ecn_test },
    { "socket_ecn_mark", socket_ecn_mark_test },
    { "socket_cloexec", socket_cloexec_test },
    { "ticket_store", ticket_store_test },
    { "ticket_store_save_wrappers", ticket_store_save_wrappers_test },
    { "ticket_store_too_short", ticket_store_too_short_test },
    { "ticket_store_load_padded_record", ticket_store_load_padded_record_test },
    { "ticket_seed", ticket_seed_test },
    { "ticket_seed_from_bdp_frame", ticket_seed_from_bdp_frame_test },
    { "token_store", token_store_test },
    { "token_store_format_zero_ip", token_store_format_zero_ip_test },
    { "token_store_serialize_too_small", token_store_serialize_too_small_test },
    { "token_store_deserialize_short", token_store_deserialize_short_test },
    { "token_store_store_invalid_params", token_store_store_invalid_params_test },
    { "token_store_load_oversized_record", token_store_load_oversized_record_test },
    { "token_store_load_record_size_overflow", token_store_load_record_size_overflow_test },
    { "token_store_load_truncated", token_store_load_truncated_test },
    { "token_store_load_padded_record", token_store_load_padded_record_test },
    { "token_reuse_api", token_reuse_api_test },
    { "token_reuse_cap", token_reuse_cap_test },
    { "session_resume", session_resume_test },
    { "ticket_key_rotation", ticket_key_rotation_test },
    { "zero_rtt", zero_rtt_test },
    { "zero_rtt_loss", zero_rtt_loss_test },
    { "stop_sending", stop_sending_test },
    { "stop_sending_loss", stop_sending_loss_test },
    { "discard_stream", discard_stream_test },
    { "unidir", unidir_test },
    { "mtu_discovery", mtu_discovery_test },
    { "mtu_blocked", mtu_blocked_test },
    { "mtu_delayed", mtu_delayed_test },
    { "mtu_required", mtu_required_test },
    { "mtu_max", mtu_max_test },
    { "mtu_drop_bbr", mtu_drop_bbr_test },
    { "mtu_drop_cubic", mtu_drop_cubic_test },
    { "mtu_drop_dcubic", mtu_drop_dcubic_test },
    { "mtu_drop_fast", mtu_drop_fast_test },
    { "mtu_drop_newreno", mtu_drop_newreno_test },
    { "mtu_drop_bbr1", mtu_drop_bbr1_test },
    { "red_bbr", red_bbr_test },
    { "red_cubic", red_cubic_test },
    { "red_dcubic", red_dcubic_test },
    { "red_fast", red_fast_test },
    { "red_newreno", red_newreno_test },
    { "multi_segment", multi_segment_test },
    { "pacing_bbr", pacing_bbr_test },
    { "pacing_cubic", pacing_cubic_test },
    { "pacing_dcubic", pacing_dcubic_test },
    { "pacing_fast", pacing_fast_test },
    { "pacing_newreno", pacing_newreno_test },
    { "heavy_loss", heavy_loss_test },
    { "heavy_loss_inter", heavy_loss_inter_test },
    { "heavy_loss_total", heavy_loss_total_test },
    { "spurious_retransmit", spurious_retransmit_test },
    { "tls_zero_share", tls_zero_share_test },
    { "transport_param_log", transport_param_log_test },
    { "set_verify_certificate_callback_test", set_verify_certificate_callback_test },
    { "client_cert_verification_policy", client_cert_verification_policy_test },
    { "verifier_refresh", tls_verifier_refresh_test },
    { "sign_cert_unsupported_key", tls_sign_cert_unsupported_key_test },
    { "cert_rollover_inflight", cert_rollover_inflight_test },
    { "cert_rollover_active_connection", cert_rollover_active_connection_test },
    { "virtual_time" , virtual_time_test },
    { "different_params", tls_different_params_test },
    { "quant_params", tls_quant_params_test },
    { "set_certificate_and_key", set_certificate_and_key_test },
    { "request_client_authentication", request_client_authentication_test },
    { "bad_client_certificate", bad_client_certificate_test },
    { "nat_rebinding", nat_rebinding_test },
    { "nat_rebinding_loss", nat_rebinding_loss_test },
    { "nat_rebinding_zero", nat_rebinding_zero_test },
    { "nat_rebinding_latency", nat_rebinding_latency_test },
    { "nat_rebinding_fast", fast_nat_rebinding_test},
    { "path_challenge_ack", path_challenge_ack_test },
    { "spinbit", spinbit_test },
    { "spinbit_bad", spinbit_bad_test },
    { "spinbit_null", spinbit_null_test },
    { "spinbit_randclient", spinbit_randclient_test },
    { "spinbit_random", spinbit_random_test },
    { "loss_bit", loss_bit_test},
    { "client_error", client_error_test },
    { "client_only", client_only_test },
    { "packet_enc_dec", packet_enc_dec_test},
    { "pn_vector", cleartext_pn_vector_test },
    { "zero_rtt_spurious", zero_rtt_spurious_test },
    { "zero_rtt_bad_param", zero_rtt_bad_param_test },
    { "zero_rtt_retry", zero_rtt_retry_test },
    { "zero_rtt_no_coal", zero_rtt_no_coal_test },
    { "zero_rtt_many_losses", zero_rtt_many_losses_test },
    { "zero_rtt_long", zero_rtt_long_test },
    { "zero_rtt_delay", zero_rtt_delay_test },
#if 0
    { "zero_rtt_ech", zero_rtt_ech_test },
#endif
    { "zero_rtt_refused", zero_rtt_refused_test },
    { "random_tester", random_tester_test},
    { "random_gauss", random_gauss_test},
    { "random_public_tester", random_public_tester_test},
    { "cnxid_transmit", transmit_cnxid_test },
    { "cnxid_transmit_disable", transmit_cnxid_disable_test },
    { "cnxid_transmit_r_before", transmit_cnxid_retire_before_test },
    { "cnxid_transmit_r_disable", transmit_cnxid_retire_disable_test },
    { "cnxid_transmit_r_early", transmit_cnxid_retire_early_test },
    { "probe_api", probe_api_test },
    { "memlog", memlog_test },
    { "migration" , migration_test },
    { "migration_probe_padding", migration_probe_padding_test },
    { "gso_batch_size", gso_batch_size_test },
    { "migration_tuple_local_cid", migration_tuple_local_cid_test },
    { "retire_path0_local_cid", retire_path0_local_cid_test },
    { "retire_cid_before_ready", retire_cid_before_ready_test },
    { "probe_same_tuple", probe_same_tuple_test },
    { "migration_long", migration_test_long },
    { "migration_with_loss", migration_test_loss },
    { "migration_zero", migration_zero_test },
    { "migration_fail", migration_fail_test },
    { "preferred_address", preferred_address_test},
    { "preferred_address_dis_mig", preferred_address_dis_mig_test },
    { "preferred_address_zero", preferred_address_zero_test },
    { "cnxid_renewal",  cnxid_renewal_test },
    { "retired_cnxid_late_packet", retired_cnxid_late_packet_test },
    { "retired_cnxid_cap", retired_cnxid_cap_test },
    { "retired_cnxid_arrival_kept", retired_cnxid_arrival_kept_test },
    { "retired_cnxid_not_reused", retired_cnxid_not_reused_test },
    { "retired_cnxid_path_deleted", retired_cnxid_path_deleted_test },
    { "retired_cnxid_nat_rebinding", retired_cnxid_nat_rebinding_test },
    { "retired_cnxid_no_renew", retired_cnxid_no_renew_test },
    { "retired_cnxid_scone", retired_cnxid_scone_test },
    { "retired_cnxid_bound", retired_cnxid_bound_test },
    { "retired_cnxid_new_cid_no_repeat", retired_cnxid_new_cid_no_repeat_test },
    { "retired_cnxid_expired_count", retired_cnxid_expired_count_test },
    { "retired_cnxid_repeat_new_cid", retired_cnxid_repeat_new_cid_test },
    { "retired_cnxid_late_new_cid", retired_cnxid_late_new_cid_test },
    { "retire_cnxid", retire_cnxid_test },
    { "not_before_cnxid", not_before_cnxid_test },
    { "server_busy", server_busy_test },
    { "initial_close", initial_close_test },
    { "initial_server_close", initial_server_close_test },
    { "new_rotated_key", new_rotated_key_test },
    { "key_rotation", key_rotation_test },
    { "key_rotation_server", key_rotation_auto_server },
    { "key_rotation_client", key_rotation_auto_client },
    { "false_migration", false_migration_test },
    { "nat_handshake", nat_handshake_test },
    { "key_rotation_vector", key_rotation_vector_test },
    { "key_rotation_stress", key_rotation_stress_test },
    { "keylog_test", keylog_test },
    { "short_initial_cid", short_initial_cid_test },
    { "stream_id_max", stream_id_max_test },
    { "padding_test", padding_test },
    { "padding_null", padding_null_test },
    { "padding_zero_min", padding_zero_min_test },
    { "packet_trace", packet_trace_test },
    { "log_packet_limit", log_packet_limit_test },
    { "qlog_auto", qlog_auto_test },
    { "qlog_error", qlog_error_test },
    { "qlog_fns_trim_path_contexts", qlog_fns_trim_path_contexts_test },
    { "qlog_quic_fallback", qlog_quic_fallback_test },
    { "qlog_max_simultaneous_logs", qlog_max_simultaneous_logs_test },
    { "qlog_trace", qlog_trace_test },
    { "qlog_trace_ecn", qlog_trace_ecn_test },
    { "qlog_trace_parallel", qlog_trace_parallel_test },
    { "qlog_fns", qlog_fns_test },
    { "qlog_fns_ecn", qlog_fns_ecn_test },
    { "qmux_send", qmux_send_test },
    { "qmux_send_buffer_limit", qmux_send_buffer_limit_test },
    { "qmux_receive", qmux_receive_test },
    { "qmux_send_tp", qmux_send_tp_test },
    { "qmux_receive_tp", qmux_receive_tp_test },
    { "qmux_receive_app_close", qmux_receive_app_close_test },
    { "qmux_receive_cnx_close", qmux_receive_cnx_close_test },
    { "qmux_receive_errors", qmux_receive_errors_test },
    { "qmux_receive_prohibited_frames", qmux_receive_prohibited_frames_test },
    { "qmux_receive_allowed_frames", qmux_receive_allowed_frames_test },
    { "qmux_receive_extension_tp_ignore", qmux_receive_extension_tp_ignore_test },
    { "qmux_receive_record_errors", qmux_receive_record_errors_test },
    { "qmux_datagram", qmux_datagram_test },
    { "qmux_datagram_ack_error", qmux_datagram_ack_error_test },
    { "qmux_auto_ack_qx", qmux_auto_ack_qx_test },
    { "qmux_key_rotation", qmux_key_rotation_test },
    { "qmux_receive_stream_order", qmux_receive_stream_order_test },
    { "qmux_receive_stream_order_edges", qmux_receive_stream_order_edges_test },
    { "qmux_receive_empty_record", qmux_receive_empty_record_test },
    { "qmux_receive_split_record", qmux_receive_split_record_test },
    { "qmux_receive_qx_ping", qmux_receive_qx_ping_test },
    { "qmux_receive_qx_ping_order", qmux_receive_qx_ping_order_test },
    { "qmux_send_qx_ping_r", qmux_send_qx_ping_r_test },
    { "qmux_send_qx_ping_r_append", qmux_send_qx_ping_r_append_test },
    { "qmux_send_cnx_close", qmux_send_cnx_close_test },
    { "qmux_loop", qmux_loop_test },
    { "qmux_loop_delay", qmux_loop_delay_test },
    { "qmux_loop_idle", qmux_loop_idle_test },
    { "qmux_socket_accept", qmux_socket_accept_test },
    { "qmux_socket_close_on_receive", qmux_socket_close_on_receive_test },
    { "qmux_loop_tls", qmux_loop_tls_test },
    { "qmux_tls_client_alpn_required", qmux_tls_client_alpn_required_test },
    { "qmux_tls_handshake_idle_timeout", qmux_tls_handshake_idle_timeout_test },
    { "qmux_tls_handshake_idle_timeout_loop", qmux_tls_handshake_idle_timeout_loop_test },
    { "qmux_wake_tree", qmux_wake_tree_test },
    { "qmux_loop_tls_close", qmux_loop_tls_close_test },
    { "qmux_skip_qx_ping_frame", qmux_skip_qx_ping_frame_test },
    { "qmux_parse_qx_ping_frame", qmux_parse_qx_ping_frame_test },
    { "qmux_decode_qx_ping_frame", qmux_decode_qx_ping_frame_test },
    { "qmux_format_qx_ping_frame", qmux_format_qx_ping_frame_test },
    { "qmux_format_qmux_tp_frame_too_small", qmux_format_qmux_tp_frame_too_small_test },
    { "qmux_decode_qmux_tp_frame_too_long", qmux_decode_qmux_tp_frame_too_long_test },
    { "quicctx_context_from_epoch", quicctx_context_from_epoch_test },
    { "quicctx_adjust_max_connections", quicctx_adjust_max_connections_test },
    { "quicctx_set_default_address_discovery_mode", quicctx_set_default_address_discovery_mode_test },
    { "quicctx_is_local_cid", quicctx_is_local_cid_test },
    { "quicctx_get_path_addr", quicctx_get_path_addr_test },
    { "quicctx_set_stream_path_affinity", quicctx_set_stream_path_affinity_test },
    { "quicctx_verify_proposed_tuple_family_mismatch", quicctx_verify_proposed_tuple_family_mismatch_test },
    { "quicctx_probe_new_tuple_family_mismatch", quicctx_probe_new_tuple_family_mismatch_test },
    { "quicctx_remember_issued_ticket_oversized_addr", quicctx_remember_issued_ticket_oversized_addr_test },
    { "quicctx_check_new_path_allowed_limit", quicctx_check_new_path_allowed_limit_test },
    { "perflog", perflog_test },
    { "nat_rebinding_stress", rebinding_stress_test },
    { "nat_rebinding_stress_dead_tuple", rebinding_stress_dead_tuple_test },
    { "nat_rebinding_stress_cid_exhaustion", rebinding_stress_cid_exhaustion_test },
    { "random_padding", random_padding_test },
    { "ec00_zero", ec00_zero_test },
    { "ec2f_second_flight", ec2f_second_flight_nack_test },
    { "eccf_corrupted_fuzz", eccf_corrupted_file_fuzz_test },
    { "eca1_amplification_loss", eca1_amplification_loss_test },
    { "ecf1_final_loss", ecf1_final_loss_test },
    { "ecdc_double_close", ecdc_double_close_test },
    { "ec5c_silly_cid", ec5c_silly_cid_test },
    { "ec9a_preemptive_amok", ec9a_preemptive_amok_test },
    { "ec2b_packet_too_big", ec2b_packet_too_big_test },
    { "error_reason", error_reason_test },
    { "idle_server", idle_server_test },
    { "idle_timeout", idle_timeout_test },
    { "reset_ack_max", reset_ack_max_test },
    { "reset_ack_reset", reset_ack_reset_test },
    { "reset_extra_max", reset_extra_max_test },
    { "reset_extra_reset", reset_extra_reset_test },
    { "reset_extra_stop", reset_extra_stop_test },
    { "reset_need_max", reset_need_max_test },
    { "reset_need_reset", reset_need_reset_test },
    { "reset_need_stop", reset_need_stop_test },
    { "reset_at_end", reset_at_end_test },
    { "reset_after_fin_received", reset_after_fin_received_test },
    { "reset_stream_credit", reset_stream_credit_test },
    { "reset_data_credit", reset_data_credit_test },
    { "max_data_gap_reset", max_data_gap_reset_test },
    { "max_data_gap_decay", max_data_gap_decay_test },
    { "max_data_gap_stalled", max_data_gap_stalled_test },
    { "max_data_gap_tiny", max_data_gap_tiny_test },
    { "max_data_gap_grant", max_data_gap_grant_test },
    { "max_data_gap_late", max_data_gap_late_test },
    { "max_data_gap_cap", max_data_gap_cap_test },
    { "reset_deleted", reset_deleted_test },
    { "reset_loop_test", reset_loop_test },
    { "reset_stream_at_basic", reset_stream_at_basic_test },
    { "reset_stream_at_limit_test", reset_stream_at_limit_test },
    { "reset_stream_at_loss", reset_stream_at_loss_test },
    { "reset_stream_at_early", reset_stream_at_early_test },
    { "reset_stream_at_fin", reset_stream_at_fin_test },
    { "reset_stream_at_fin_order", reset_stream_at_fin_order_test },
#ifdef PICOQUIC_WITH_DIRECT_RECEIVE
    { "reset_fin_direct_receive", reset_fin_direct_receive_test },
#endif
    { "stream_data_nodes", stream_data_nodes_test },
    { "stream_data_nodes_attack", stream_data_nodes_attack_test },
    { "stream_data_nodes_window", stream_data_nodes_window_test },
    { "stream_data_nodes_limit", stream_data_nodes_limit_test },
#ifdef PICOQUIC_WITH_DIRECT_RECEIVE
    { "direct_receive_duplicate", direct_receive_duplicate_test },
#endif
#ifdef PICOQUIC_WITH_DIRECT_RECEIVE
    { "direct_receive_flow_control", direct_receive_flow_control_test },
#endif
    { "stream_state_local_reuse", stream_state_local_reuse_test },
    { "add_to_stream_fin_only_wakes_cnx", add_to_stream_fin_only_wakes_cnx_test },
    { "initial_pto", initial_pto_test },
    { "initial_pto_srv", initial_pto_srv_test },
    { "initial_cid_entropy", initial_cid_entropy_test },
    { "ready_to_send", ready_to_send_test },
    { "ready_to_skip", ready_to_skip_test },
    { "ready_to_zfin", ready_to_zfin_test },
    { "ready_to_zero", ready_to_zero_test },
    { "crypto_hs_offset", crypto_hs_offset_test },
    { "cubic", cubic_test },
    { "cubic_jitter", cubic_jitter_test },
    { "c4", c4_test },
    { "c4_jitter", c4_jitter_test },
    { "fastcc", fastcc_test },
    { "fastcc_jitter", fastcc_jitter_test },
    { "flow_control", flow_control_test },
    { "flow_control_open_max", flow_control_open_max_test },
    { "stream_uni_blocked", stream_uni_blocked_test },
    { "stream_blocked_reset", stream_blocked_reset_test },
    { "stream_uni_reactivate", stream_uni_reactivate_test },
    { "bbr", bbr_test },
    { "bbr_jitter", bbr_jitter_test },
    { "bbr_long", bbr_long_test },
    { "c4_long", c4_long_test },
    { "bbr_performance", bbr_performance_test },
    { "bbr_slow_long", bbr_slow_long_test },
    { "bbr_one_second", bbr_one_second_test },
    { "bbr_gbps", gbps_performance_test },
    { "bbr_asym100", bbr_asym100_test },
    { "bbr_asym100_nodelay", bbr_asym100_nodelay_test },
    { "bbr_extension", bbr_extension_test },
    { "bbr_asym400", bbr_asym400_test },
    { "cc_lost_feedback_ack_only", cc_lost_feedback_ack_only_test },
    { "cc_reset_gate", cc_reset_gate_test },
    { "cc_persistent_congestion", cc_persistent_congestion_test },
    { "fastcc_timeout", fastcc_timeout_test },
    { "prague_restore_loss", prague_restore_loss_test },
    { "bbr1_rto_recovery", bbr1_rto_recovery_test },
    { "bbr_rto_undo", bbr_rto_undo_test },
    { "bbr_probe_rtt", bbr_probe_rtt_test },
    { "bbr1", bbr1_test },
    { "bbr1_long", bbr1_long_test },
    { "l4s_reno", l4s_reno_test },
    { "l4s_prague", l4s_prague_test },
    { "l4s_prague_updown", l4s_prague_updown_test },
    { "l4s_prague_shallow", l4s_prague_shallow_test },
    { "l4s_prague_long_rtt", l4s_prague_long_rtt_test },
    { "l4s_bbr", l4s_bbr_test },
    { "l4s_bbr1", l4s_bbr1_test },
    { "l4s_c4", l4s_c4_test },
    { "l4s_bbr_updown", l4s_bbr_updown_test },
    { "long_rtt", long_rtt_test },
    { "high_latency_basic", high_latency_basic_test },
    { "high_latency_bbr", high_latency_bbr_test },
    { "high_latency_cubic", high_latency_cubic_test },
    { "high_latency_probeRTT", high_latency_probeRTT_test },
    { "satellite_basic", satellite_basic_test },
    { "satellite_seeded", satellite_seeded_test },
    { "satellite_c4_overseeded", satellite_c4_overseeded_test },
    { "satellite_c4_underseeded", satellite_c4_underseeded_test },
    { "c4_underseeded", c4_underseeded_test },
    { "satellite_seeded_bbr1", satellite_seeded_bbr1_test },
    { "satellite_loss", satellite_loss_test },
    { "satellite_loss_fc", satellite_loss_fc_test},
    { "satellite_jitter", satellite_jitter_test },
    { "satellite_medium", satellite_medium_test },
    { "satellite_preemptive", satellite_preemptive_test },
    { "satellite_preemptive_fc", satellite_preemptive_fc_test },
    { "satellite_small", satellite_small_test },
    { "satellite_small_up", satellite_small_up_test },
    { "satellite_bbr1", satellite_bbr1_test },
    { "satellite_cubic", satellite_cubic_test },
    { "satellite_cubic_seeded", satellite_cubic_seeded_test },
    { "satellite_cubic_loss", satellite_cubic_loss_test },
    { "satellite_dcubic_seeded", satellite_dcubic_seeded_test },
    { "satellite_prague_seeded", satellite_prague_seeded_test },
    { "bdp_basic", bdp_basic_test },
    { "bdp_delay", bdp_delay_test },
    { "bdp_ip", bdp_ip_test },
    { "bdp_rtt", bdp_rtt_test },
    { "bdp_reno", bdp_reno_test },
#if 0
    { "bdp_cubic", bdp_cubic_test },
#endif
    { "bdp_bbr1", bdp_bbr1_test },
    { "bdp_retry", bdp_retry_test },
    { "bdp_zero_rtt_loss", bdp_zero_rtt_loss_test },
    { "bdp_short", bdp_short_test },
    { "bdp_short_hi", bdp_short_hi_test },
    { "bdp_short_lo", bdp_short_lo_test },
    { "bdp_client_frame_each", bdp_client_frame_each_test },
    { "bdp_client_frame_path", bdp_client_frame_path_test },
    { "cid_length", cid_length_test },
    { "optimistic_ack", optimistic_ack_test },
    { "optimistic_hole", optimistic_hole_test },
    { "bad_coalesce", bad_coalesce_test },
    { "bad_cnxid", bad_cnxid_test },
    { "document_addresses", document_addresses_test },
    { "migration_disabled", migration_disabled_test },
    { "large_client_hello", large_client_hello_test },
    { "limited_reno", limited_reno_test },
    { "limited_cubic", limited_cubic_test },
    { "limited_bbr", limited_bbr_test },
    { "limited_batch", limited_batch_test },
    { "limited_safe", limited_safe_test },
    { "send_stream_blocked", send_stream_blocked_test },
    { "scone_basic", scone_basic_test },
    { "scone_loss", scone_loss_test },
    { "scone_loss_client", scone_loss_client_test },
    { "scone_loss_server", scone_loss_server_test },
    { "scone_none", scone_none_test },
    { "scone_server", scone_server_test },
    { "scone_padding_short_length", scone_padding_short_length_test },
    { "scone_padding_indicator_already_sent", scone_padding_indicator_already_sent_test },
    { "scone_format_packet_too_small", scone_format_packet_too_small_test },
    { "scone_prepare_format_failure", scone_prepare_format_failure_test },
    { "scone_report_guards", scone_report_guards_test },
    { "stream_ack", stream_ack_test },
    { "queue_network_input", queue_network_input_test },
    { "pacing_update", pacing_update_test },
    { "quality_update", quality_update_test },
#ifdef PICOQUIC_WITH_DIRECT_RECEIVE
    { "direct_receive", direct_receive_test },
#endif
    { "address_discovery", address_discovery_test },
    { "af_undef", af_undef_test },
    { "app_limit_cc", app_limit_cc_test },
    { "app_limited_bbr", app_limited_bbr_test },
    { "app_limited_bbr1", app_limited_bbr1_test },
    { "app_limited_bbr_post_idle", app_limited_bbr_post_idle_test },
    { "app_limited_bbr1_post_idle", app_limited_bbr1_post_idle_test },
    { "app_limited_cubic", app_limited_cubic_test },
    { "app_limited_reno", app_limited_reno_test },
    { "app_limited_rpr", app_limited_rpr_test },
    { "app_limited_cubic_idle", app_limited_cubic_idle_test },
    { "cwin_max", cwin_max_test },
    { "bbr1_seed_bdp", bbr1_seed_bdp_test },
    { "bbr1_seed_startup", bbr1_seed_startup_test },
    { "bbr1_ltbw", bbr1_ltbw_test },
    { "bbr1_ltbw_edge", bbr1_ltbw_edge_test },
    { "fastcc_notify", fastcc_notify_test },
    { "c4_notify", c4_notify_test },
    { "c4_seed_initial", c4_seed_initial_test },
    { "c4_seed_delay_threshold", c4_seed_delay_threshold_test },
    { "c4_seed_backoff", c4_seed_backoff_test },
    { "c4_push_rtt", c4_push_rtt_test },
    { "c4_capacity_drop", c4_capacity_drop_test },
    { "c4_spurious_loss", c4_spurious_loss_test },
    { "c4_app_limited_peak", c4_app_limited_peak_test },
    { "c4_push_growth", c4_push_growth_test },
    { "c4_push_ce_cruise", c4_push_ce_cruise_test },
    { "c4_push_initial_ce", c4_push_initial_ce_test },
    { "c4_ecn_ect0", c4_ecn_ect0_test },
    { "c4_ecn_small_ack", c4_ecn_small_ack_test },
    { "c4_ecn_split_ack", c4_ecn_split_ack_test },
    { "c4_ecn_partial_sample", c4_ecn_partial_sample_test },
    { "c4_app_limited_exit", c4_app_limited_exit_test },
    { "c4_stale_peak_rate", c4_stale_peak_rate_test },
    { "cubic_stale_peak_rate", cubic_stale_peak_rate_test },
    { "c4_ecn_recovery_ack", c4_ecn_recovery_ack_test },
    { "c4_ecn_reset_baseline", c4_ecn_reset_baseline_test },
    { "c4_ecn_reordered_ack", c4_ecn_reordered_ack_test },
    { "c4_ecn_incomplete_sample", c4_ecn_incomplete_sample_test },
    { "c4_recovery_loss", c4_recovery_loss_test },
    { "c4_probe_loss_window", c4_probe_loss_window_test },
    { "c4_initial_growth", c4_initial_growth_test },
    { "prague_notify", prague_notify_test },
    { "prague_ecn_recovery", prague_ecn_recovery_test },
    { "cubic_abe", cubic_abe_test },
    { "bbr_ecn_ce_loss", bbr_ecn_ce_loss_test },
    { "bbr_ecn_ce_reset", bbr_ecn_ce_reset_test },
    { "bbr_ecn_ce_mixed", bbr_ecn_ce_mixed_test },
    { "bbr_ecn_ce_long_rtt", bbr_ecn_ce_long_rtt_test },
    { "bbr_ecn_ce_startup", bbr_ecn_ce_startup_test },
    { "cc_algo_reset", cc_algo_reset_test },
    { "cc_common_slow_start_increase", cc_common_slow_start_increase_test },
    { "initial_race", initial_race_test },
    { "aegis_cipher_suite", aegis_cipher_suite_test },
    { "aegis_hp_vector", aegis_hp_vector_test },
    { "hp_aes", hp_aes_test },
    { "aegis128l", aegis128l_test },
    { "aegis256", aegis256_test },
    { "aegis_fallback", aegis_fallback_test },
    { "aegis_0rtt", aegis_0rtt_test },
    { "aegis_retry", aegis_retry_test },
    { "aegis_initial_aes", aegis_initial_aes_test },
    { "chacha20", chacha20_test },
    { "cnx_limit", cnx_limit_test },
    { "cert_verify_bad_cert", cert_verify_bad_cert_test },
    { "cert_verify_bad_sni", cert_verify_bad_sni_test },
    { "cert_verify_null", cert_verify_null_test },
    { "cert_verify_null_sni", cert_verify_null_sni_test },
    { "cert_verify_rsa", cert_verify_rsa_test },
    { "cert_verify_invalid", cert_verify_invalid_test },
    { "cid_quiescence", cid_quiescence_test },
    { "client_auth", request_client_authentication_test },
    { "client_auth_25519", request_client_authentication_25519_test },
    { "client_cert_callback", set_verify_certificate_callback_test },
    { "mediatest_video", mediatest_video_test },
    { "mediatest_video_audio", mediatest_video_audio_test },
    { "mediatest_video_data_audio", mediatest_video_data_audio_test },
    { "mediatest_video2_down", mediatest_video2_down_test },
    { "mediatest_video2_back", mediatest_video2_back_test },
    { "mediatest_video2_probe", mediatest_video2_probe_test },
    { "mediatest_wifi", mediatest_wifi_test },
    { "mediatest_worst", mediatest_worst_test },
    { "mediatest_no_coal", mediatest_no_coal_test },
    { "mediatest_c4_resume", mediatest_c4_resume_test },
    { "mediatest_c4_resume_data", mediatest_c4_resume_data_test },
    { "mediatest_suspension", mediatest_suspension_test },
    { "mediatest_suspension2", mediatest_suspension2_test },
    { "warptest_video", warptest_video_test },
    { "warptest_video_audio", warptest_video_audio_test },
    { "warptest_video_data_audio", warptest_video_data_audio_test },
    { "warptest_worst", warptest_worst_test },
    { "warptest_param", warptest_param_test },
    { "wifi_bbr", wifi_bbr_test },
    { "wifi_bbr_hard", wifi_bbr_hard_test },
    { "wifi_bbr_long", wifi_bbr_long_test },
    { "wifi_bbr_many", wifi_bbr_many_test },
    { "wifi_bbr_shadow", wifi_bbr_shadow_test },
    { "wifi_bbr1", wifi_bbr1_test },
    { "wifi_bbr1_hard", wifi_bbr1_hard_test },
    { "wifi_bbr1_long", wifi_bbr1_long_test },
    { "wifi_cubic", wifi_cubic_test },
    { "wifi_cubic_hard", wifi_cubic_hard_test },
    { "wifi_cubic_long", wifi_cubic_long_test },
    { "wifi_reno", wifi_reno_test },
    { "wifi_reno_hard", wifi_reno_hard_test },
    { "wifi_reno_long", wifi_reno_long_test },
    { "migration_controlled", migration_controlled_test },
    { "migration_mtu_drop", migration_mtu_drop_test },
    { "migration_mtu_drop_new_ip", migration_mtu_drop_new_ip_test },
    { "migration_new_ip", migration_new_ip_test },
    { "migration_amplification", migration_amplification_test },
    { "migration_spoof_recover", migration_spoof_recover_test },
    { "migration_spoof_return", migration_spoof_return_test },
    { "migration_rebinding_outage", migration_rebinding_outage_test },
    { "migration_retire_old_cid", migration_retire_old_cid_test },
    { "spurious_reset_newreno", spurious_reset_newreno_test },
    { "spurious_reset_cubic", spurious_reset_cubic_test },
    { "spurious_reset_dcubic", spurious_reset_dcubic_test },
    { "spurious_reset_fastcc", spurious_reset_fastcc_test },
    { "spurious_reset_bbr1", spurious_reset_bbr1_test },
    { "spurious_reset_bbr", spurious_reset_bbr_test },
    { "spurious_reset_c4", spurious_reset_c4_test },
    { "spurious_reset_prague", spurious_reset_prague_test },
    { "spurious_reset_chained", spurious_reset_chained_test },
    { "spurious_reset_genuine", spurious_reset_genuine_test },
    { "spurious_reset_genuine_bbr1", spurious_reset_genuine_bbr1_test },
    { "spurious_reset_genuine_bbr", spurious_reset_genuine_bbr_test },
    { "spurious_reset_genuine_c4", spurious_reset_genuine_c4_test },
    { "spurious_reset_genuine_prague", spurious_reset_genuine_prague_test },
    { "spurious_reset_repeat", spurious_reset_repeat_test },
    { "spurious_reset_other_address", spurious_reset_other_address_test },
    { "spurious_reset_port_then_address", spurious_reset_port_then_address_test },
    { "spurious_cubic_slow_start", spurious_cubic_slow_start_test },
    { "spurious_startup_newreno", spurious_startup_newreno_test },
    { "spurious_startup_cubic", spurious_startup_cubic_test },
    { "spurious_startup_dcubic", spurious_startup_dcubic_test },
    { "spurious_startup_fastcc", spurious_startup_fastcc_test },
    { "spurious_startup_bbr1", spurious_startup_bbr1_test },
    { "spurious_startup_bbr", spurious_startup_bbr_test },
    { "spurious_startup_c4", spurious_startup_c4_test },
    { "spurious_startup_prague", spurious_startup_prague_test },
    { "minicrypto", minicrypto_test },
    { "minicrypto_is_last", minicrypto_is_last_test },
#ifdef PICOQUIC_WITH_MBEDTLS
    { "mbedtls", mbedtls_test },
    { "mbedtls_crypto", mbedtls_crypto_test },
    { "mbedtls_load_key", mbedtls_load_key_test },
    { "mbedtls_load_key_fail", mbedtls_load_key_fail_test },
    { "mbedtls_retrieve_pubkey", mbedtls_retrieve_pubkey_test },
    { "mbedtls_sign_verify", mbedtls_sign_verify_test },
    { "mbedtls_ecdsa_der", mbedtls_ecdsa_der_test },
    { "mbedtls_ecdsa_verify", mbedtls_ecdsa_verify_test },
    { "mbedtls_configure", mbedtls_configure_test },
#endif
    { "openssl_cert", openssl_cert_test },
    { "monopath_basic", monopath_basic_test },
    { "monopath_hole", monopath_hole_test },
    { "monopath_keep_alive", monopath_keep_alive_test },
    { "monopath_rotation", monopath_rotation_test },
    { "monopath_0rtt", monopath_0rtt_test },
    { "monopath_0rtt_loss", monopath_0rtt_loss_test },
    { "multipath_aead", multipath_aead_test },
    { "multipath_basic", multipath_basic_test },
    { "multipath_drop_first", multipath_drop_first_test },
    { "multipath_drop_second", multipath_drop_second_test },
    { "multipath_drop_first_c2s", multipath_drop_first_c2s_test },
    { "multipath_drop_first_s2c", multipath_drop_first_s2c_test },
    { "multipath_fail", multipath_fail_test },
    { "multipath_ab1", multipath_ab1_test },
    { "multipath_sat_plus", multipath_sat_plus_test },
    { "multipath_renew", multipath_renew_test },
    { "multipath_rotation", multipath_rotation_test },
    { "multipath_break1", multipath_break1_test },
    { "multipath_socket_error", multipath_socket_error_test },
    { "multipath_unreachable", multipath_unreachable_test },
    { "multipath_unreachable_last", multipath_unreachable_last_test },
    { "multipath_unreachable_reprobe", multipath_unreachable_reprobe_test },
    { "multipath_timeout_move", multipath_timeout_move_test },
    { "multipath_timeout_recover", multipath_timeout_recover_test },
    { "multipath_timeout_abandon", multipath_timeout_abandon_test },
    { "multipath_quality_abandon", multipath_quality_abandon_test },
    { "quality_signal", quality_signal_test },
    { "multipath_socket0_error", multipath_socket0_error_test },
    { "multipath_abandon", multipath_abandon_test },
    { "multipath_nat_abandon", multipath_nat_abandon_test },
    { "multipath_late_cid", multipath_late_cid_test },
    { "multipath_late_cid_abandon", multipath_late_cid_abandon_test },
    { "multipath_late_cid_server_abandon", multipath_late_cid_server_abandon_test },
    { "multipath_late_cid_timeout", multipath_late_cid_timeout_test },
    { "multipath_late_cid_challenge_fail", multipath_late_cid_challenge_fail_test },
    { "multipath_bundle_cid", multipath_bundle_cid_test },
    { "multipath_cid_before_challenge", multipath_cid_before_challenge_test },
    { "multipath_cid_after_challenge", multipath_cid_after_challenge_test },
    { "multipath_challenge_flood", multipath_challenge_flood_test },
    { "multipath_abandon_unused", multipath_abandon_unused_test },
    { "multipath_abandon_last", multipath_abandon_last_test },
    { "multipath_abandon_last_by_peer", multipath_abandon_last_by_peer_test },
    { "multipath_last_path_validation_fails", multipath_last_path_validation_fails_test },
    { "multipath_demoted_path0_null_cnxid", multipath_demoted_path0_null_cnxid_test },
    { "multipath_back0", multipath_back0_test },
    { "multipath_back1", multipath_back1_test },
    { "multipath_nat", multipath_nat_test },
    { "multipath_nat_challenge", multipath_nat_challenge_test },
    { "multipath_perf", multipath_perf_test },
    { "multipath_callback", multipath_callback_test },
    { "multipath_quality", multipath_quality_test },
    { "multipath_stream_af", multipath_stream_af_test },
    { "multipath_ack_break", multipath_ack_break_test },
    { "multipath_ack_break_c2s", multipath_ack_break_c2s_test },
    { "multipath_datagram", multipath_datagram_test },
    { "multipath_dg_af", multipath_dg_af_test },
    { "multipath_abandon_callback", multipath_abandon_callback_test },
    { "multipath_abandon_both_ends", multipath_abandon_both_ends_test },
    { "multipath_probe_on_deleted", multipath_probe_on_deleted_test },
    { "multipath_backup", multipath_backup_test },
    { "multipath_stream_af_backup", multipath_stream_af_backup_test },
    { "multipath_stream_af_repeat", multipath_stream_af_repeat_test },
    { "multipath_stream_af_break", multipath_stream_af_break_test },
    { "multipath_stream_af_backup_loss", multipath_stream_af_backup_loss_test },
    { "multipath_stream_af_ready", multipath_stream_af_ready_test },
    { "multipath_turns", multipath_turns_test },
    { "multipath_stream_af_promote", multipath_stream_af_promote_test },
    { "multipath_standup", multipath_standup_test },
    { "multipath_discovery", multipath_discovery_test },
    { "multipath_keep_alive", multipath_keep_alive_test },
    { "multipath_just_one", multipath_just_one_test },
    { "multipath_break_both", multipath_break_both_test },
    { "multipath_qlog", multipath_qlog_test },
    { "multipath_tunnel", multipath_tunnel_test },
    { "multipath_cid_retire", multipath_cid_retire_test },
    { "multipath_abandon_stash", multipath_abandon_stash_test },
    { "multipath_abandon_stash_reverse", multipath_abandon_stash_reverse_test },
    { "multipath_delete_path_stash", multipath_delete_path_stash_test },
    { "multipath_flow_frames_ack", multipath_flow_frames_ack_test },
    { "multipath_max_path_id_repeat", multipath_max_path_id_repeat_test },
    { "multipath_abandon_repeat", multipath_abandon_repeat_test },
    { "multipath_abandon_pending", multipath_abandon_pending_test },
    { "multipath_observed_address_repeat", multipath_observed_address_repeat_test },
    { "multipath_unique_path_id", multipath_unique_path_id_test },
    { "multipath_ack_delay", multipath_ack_delay_test },
    { "multipath_ack_path_stalled", multipath_ack_path_stalled_test },
    { "multipath_nominal_ack_path", multipath_nominal_ack_path_test },
    { "multipath_srtt_update", multipath_srtt_update_test },
    { "multipath_idle_rotation", multipath_idle_rotation_test },
    { "multipath_idle_path", multipath_idle_path_test },
    { "monopath_0rtt", monopath_0rtt_test },
    { "monopath_0rtt_loss", monopath_0rtt_loss_test },
    { "get_hash", get_hash_test },
    { "get_tls_errors", get_tls_errors_test },
    { "dualq_aqm", dualq_aqm_test },
    { "reorder_aqm", reorder_aqm_test },
    { "short_first_aqm", short_first_aqm_test },
    { "reorder_threshold", reorder_threshold_test },
    { "reorder_late", reorder_late_test },
    { "short_first_transfer", short_first_transfer_test },
    { "dualq_backlog", dualq_backlog_test },
    { "ech_config", ech_config_test },
    { "ech_config_p", ech_config_p_test },
    { "ech_config_secp384r1", ech_config_secp384r1_test },
    { "ech_config_pub_secp384r1", ech_config_pub_secp384r1_test },
    { "ech_config_pub_x25519", ech_config_pub_x25519_test },
    { "ech_config_file", ech_config_file_test },
    { "ech_e2e", ech_e2e_test },
    { "ech_e2e_0rtt", ech_e2e_0rtt_test },
    { "ech_grease", ech_grease_test },
    { "ech_no_ech", ech_no_ech_test },
    { "ech_bad_config_empty", ech_bad_config_empty_test },
    { "ech_bad_config_whitespace", ech_bad_config_whitespace_test },
    { "ech_bad_config_too_short", ech_bad_config_too_short_test },
    { "ech_bad_config_missing_file", ech_bad_config_missing_file_test },
    { "ech_bad_config_invalid_base64", ech_bad_config_invalid_base64_test },
    { "ech_kem_lookup", ech_kem_lookup_test },
    { "ech_pubkey_asn1", ech_pubkey_asn1_test },
    { "ech_pubkey_missing_file", ech_pubkey_missing_file_test },
    { "ech_registration_failure", ech_registration_failure_test },
    { "getter", getter_test },
    { "grease_quic_bit", grease_quic_bit_test },
    { "grease_quic_bit_one_way", grease_quic_bit_one_way_test },
    { "bad_chello", bad_chello_test },
    { "pn_random", pn_random_test },
    { "port_blocked", port_blocked_test },
    { "cplusplus", cplusplustest },
    { "stress", stress_test },
    { "fuzz", fuzz_test },
    { "fuzz_initial", fuzz_initial_test},
    { "cnx_stress", cnx_stress_unit_test },
    { "cnx_ddos", cnx_ddos_unit_test },
    { "config_option", config_option_test },
    { "config_option_letters", config_option_letters_test },
    { "config_command_line_index", config_command_line_index_test },
    { "config_quic", config_quic_test },
    { "config_quic_context_edge", config_quic_context_edge_test },
    { "config_qmux", config_qmux_test },
    { "config_usage", config_usage_test },
    { "config_preferred", config_preferred_test },
    { "config_set_port", config_set_port_test }
};

static size_t const nb_tests = sizeof(test_table) / sizeof(picoquic_test_def_t);

static int do_one_test(size_t i, FILE* F)
{
    int ret = 0;

    if (i >= nb_tests) {
        fprintf(F, "Invalid test number %" PRIst "\n", i);
        ret = -1;
    } else {
        fprintf(F, "Starting test number %" PRIst ", %s\n", i, test_table[i].test_name);

        fflush(F);

        ret = test_table[i].test_fn();
        if (ret == 0) {
            fprintf(F, "    Success.\n");
        } else {
            fprintf(F, "    Fails, error: %d.\n", ret);
        }
    }

    fflush(F);

    return ret;
}

int usage(char const * argv0)
{
    fprintf(stderr, "PicoQUIC test execution\n");
    fprintf(stderr, "Usage: picoquic_ct [-x <excluded>] [<list of tests]\n");
    fprintf(stderr, "\nUsage: %s [test1 [test2 ..[testN]]]\n\n", argv0);
    fprintf(stderr, "   Or: %s [-x test]*", argv0);
    fprintf(stderr, "Valid test names are: \n");
    for (size_t x = 0; x < nb_tests; x++) {
        fprintf(stderr, "    ");

        for (int j = 0; j < 4 && x < nb_tests; j++, x++) {
            fprintf(stderr, "%s, ", test_table[x].test_name);
        }
        fprintf(stderr, "\n");
    }
    fprintf(stderr, "Options: \n");
    fprintf(stderr, "  -x test           Do not run the specified test.\n");
    fprintf(stderr, "  -o n1 n2          Only run test numbers in range [n1,n2]");
    fprintf(stderr, "  -s nnn            Run stress for nnn minutes.\n");
    fprintf(stderr, "  -f nnn            Run fuzz for nnn minutes.\n");
    fprintf(stderr, "  -C ccc            Use nnn stress clients in parallel.\n");
    fprintf(stderr, "  -c nnn ccc        Run connection stress for nnn minutes, ccc connections.\n");
    fprintf(stderr, "  -d ppp uuu dir    Run connection ddoss for ppp packets, uuu usec intervals,\n");
    fprintf(stderr, "                    logs in dir. No logs if dir=\"-\"");
    fprintf(stderr, "  -F nnn            Run the corrupt file fuzzer nnn times,\n");
    fprintf(stderr, "  -n                Disable debug prints.\n");
    fprintf(stderr, "  -r                Retry failed tests with debug print enabled.\n");
    fprintf(stderr, "  -h                Print this help message\n");
    fprintf(stderr, "  -S solution_dir   Set the path to the source files to find the default files\n");

    return -1;
}

int get_test_number(char const * test_name)
{
    int test_number = -1;

    for (size_t i = 0; i < nb_tests; i++) {
        if (strcmp(test_name, test_table[i].test_name) == 0) {
            test_number = (int)i;
        }
    }

    return test_number;
}

int main(int argc, char** argv)
{
    int ret = 0;
#if defined(_WINDOWS) && defined(_WINDOWS64)
    SetUnhandledExceptionFilter(picoquic_t_crash_handler);
#endif
    int nb_test_tried = 0;
    int nb_test_failed = 0;
    int stress_minutes = 0;
    int stress_clients = 0;
    int auto_bypass = 0;
    int cf_rounds = 0;
    test_status_t * test_status = (test_status_t *) calloc(nb_tests, sizeof(test_status_t));
    int opt;
    int do_fuzz = 0;
    int do_stress = 0;
    int do_cnx_stress = 0;
    int do_cnx_ddos = 0;
    int do_cf_fuzz = 0;
    int disable_debug = 0;
    int retry_failed_test = 0;
    int cnx_stress_minutes = 0;
    int cnx_stress_nb_cnx = 0;
    int cnx_ddos_packets = 0;
    int cnx_ddos_interval = 0;
    size_t first_test = 0;
    size_t last_test = 10000;

    char const* cnx_ddos_dir = NULL;

    debug_printf_push_stream(stderr);

    if (test_status == NULL)
    {
        fprintf(stderr, "Could not allocate memory.\n");
        ret = -1;
    }
    else
    {
        memset(test_status, 0, nb_tests * sizeof(test_status_t));

        while (ret == 0 && (opt = getopt(argc, argv, "c:C:d:f:F:s:S:x:o:nrh")) != -1) {
            switch (opt) {
            case 'x': {
                optind--;
                while (optind < argc) {
                    char const* tn = argv[optind];
                    if (tn[0] == '-') {
                        break;
                    }
                    else {
                        int test_number = get_test_number(tn);

                        if (test_number < 0) {
                            fprintf(stderr, "Incorrect test name: %s\n", tn);
                            ret = usage(argv[0]);
                        }
                        else {
                            test_status[test_number] = test_excluded;
                        }
                        optind++;
                    }
                }
                break;
            }
            case 'o':
                if (optind + 1 > argc) {
                    fprintf(stderr, "option requires more arguments -- o\n");
                    ret = usage(argv[0]);
                }
                else {
                    int i_first_test = atoi(optarg);
                    int i_last_test = atoi(argv[optind++]);
                    if (i_first_test < 0 || i_last_test < 0) {
                        fprintf(stderr, "Incorrect first/last: %s %s\n", optarg, argv[optind - 1]);
                        ret = usage(argv[0]);
                    }
                    else {
                        first_test = (size_t)i_first_test;
                        last_test = (size_t)i_last_test;
                    }
                }
                break;
            case 'f':
                do_fuzz = 1;
                stress_minutes = atoi(optarg);
                if (stress_minutes <= 0) {
                    fprintf(stderr, "Incorrect stress minutes: %s\n", optarg);
                    ret = usage(argv[0]);
                }
                break;
            case 'F':
                do_cf_fuzz = 1;
                cf_rounds = atoi(optarg);
                if (cf_rounds <= 0) {
                    fprintf(stderr, "Incorrect number of cf_fuzz rounds: %s\n", optarg);
                    ret = usage(argv[0]);
                }
                break;
            case 's':
                do_stress = 1;
                stress_minutes = atoi(optarg);
                if (stress_minutes <= 0) {
                    fprintf(stderr, "Incorrect stress minutes: %s\n", optarg);
                    ret = usage(argv[0]);
                }
                break;
            case 'C':
                do_stress = 1;
                stress_clients = atoi(optarg);
                if (stress_clients <= 0) {
                    fprintf(stderr, "Incorrect number of stress clients: %s\n", optarg);
                    ret = usage(argv[0]);
                }
                break;

            case 'c':
                if (optind + 1 > argc) {
                    fprintf(stderr, "option requires more arguments -- c\n");
                    ret = usage(argv[0]);
                }
                do_cnx_stress = 1;
                cnx_stress_minutes = atoi(optarg);
                cnx_stress_nb_cnx = atoi(argv[optind++]);
                if (cnx_stress_minutes <= 0) {
                    fprintf(stderr, "Incorrect cnx stress minutes: %s\n", optarg);
                    ret = usage(argv[0]);
                }
                else if (cnx_stress_nb_cnx < 0) {
                    fprintf(stderr, "Incorrect cnx stress number of connections: %s\n", argv[optind - 1]);
                    ret = usage(argv[0]);
                }
                break;
            case 'd':
                if (optind + 2 > argc) {
                    fprintf(stderr, "option requires more arguments -- c\n");
                    ret = usage(argv[0]);
                }
                do_cnx_ddos = 1;
                cnx_ddos_packets = atoi(optarg);
                cnx_ddos_interval = atoi(argv[optind++]);
                cnx_ddos_dir = argv[optind++];
                if (cnx_ddos_packets <= 0) {
                    fprintf(stderr, "Incorrect cnx ddos packets: %s\n", optarg);
                    ret = usage(argv[0]);
                }
                else if (cnx_stress_nb_cnx < 0) {
                    fprintf(stderr, "Incorrect cnx ddos interval: %s\n", argv[optind - 1]);
                    ret = usage(argv[0]);
                }
                break;
            case 'S':
                picoquic_set_solution_dir(optarg);
                break;
            case 'n':
                disable_debug = 1;
                break;
            case 'r':
                retry_failed_test = 1;
                break;
            case 'h':
                usage(argv[0]);
                exit(0);
                break;
            default:
                ret = usage(argv[0]);
                break;
            }
        }
        /* If one of the stressers was specified, do not run any other test by default */
        if (do_stress || do_fuzz || do_cnx_stress || do_cnx_ddos || do_cf_fuzz) {
            auto_bypass = 1;
            for (size_t i = 0; i < nb_tests; i++) {
                test_status[i] = test_excluded;
            }
        }

        /* If the argument list ends with a list of selected tests, mark all other tests as excluded */
        if (optind < argc) {
            auto_bypass = 1;
            for (size_t i = 0; i < nb_tests; i++) {
                test_status[i] = test_excluded;
            }
            while (optind < argc) {
                int test_number = get_test_number(argv[optind]);

                if (test_number < 0) {
                    fprintf(stderr, "Incorrect test name: %s\n", optarg);
                    ret = usage(argv[0]);
                }
                else {
                    test_status[test_number] = 0;
                }
                optind++;
            }
        }

        /* If one of the stressers is requested, just execute it,
         */

        if (ret == 0 && (do_stress || do_fuzz || do_cnx_stress || do_cnx_ddos || do_cf_fuzz)) {
            debug_printf_suspend();
            if (do_stress || do_fuzz) {
                picoquic_stress_test_duration = stress_minutes;
                picoquic_stress_test_duration *= 60000000;
                picoquic_stress_nb_clients = stress_clients;
            }

            for (size_t i = 0; i < nb_tests; i++) {
                if ((do_stress && strcmp(test_table[i].test_name, "stress") == 0) ||
                    (do_fuzz && strcmp(test_table[i].test_name, "fuzz") == 0)) {
                    /* Run the stress test or the fuzz test as specified */
                    nb_test_tried++;
                    if (do_one_test(i, stdout) != 0) {
                        test_status[i] = test_failed;
                        nb_test_failed++;
                        ret = -1;
                    }
                    else {
                        test_status[i] = test_success;
                    }
                }
                else if (do_cnx_stress && strcmp(test_table[i].test_name, "cnx_stress") == 0) {
                    uint64_t duration = ((uint64_t)cnx_stress_minutes) * 60000000ull;
                    nb_test_tried++;
                    if (cnx_stress_do_test(duration, cnx_stress_nb_cnx, 1) != 0) {
                        test_status[i] = test_failed;
                        nb_test_failed++;
                        ret = -1;
                    }
                    else {
                        test_status[i] = test_success;
                    }
                }
                else if (do_cnx_ddos && strcmp(test_table[i].test_name, "cnx_ddos") == 0) {
                    nb_test_tried++;
                    if (cnx_ddos_test_loop(cnx_ddos_packets, cnx_ddos_interval, cnx_ddos_dir) != 0) {
                        test_status[i] = test_failed;
                        nb_test_failed++;
                        ret = -1;
                    }
                    else {
                        test_status[i] = test_success;
                    }
                }
                else if (do_cf_fuzz && strcmp(test_table[i].test_name, "eccf_corrupted_fuzz") == 0) {
                    uint64_t r_seed = picoquic_current_time();
                    FILE* F = picoquic_file_open("ECCF_Fuzz_report.csv", "w");

                    if (F == NULL) {
                        test_status[i] = test_failed;
                        nb_test_failed++;
                        ret = -1;
                    }
                    else {
                        (void)fprintf(F, "Seed_hex, Seed, Ret, Elapsed\n");
                        eccf_corrupted_file_fuzz(cf_rounds, r_seed, F);
                        picoquic_file_close(F);
                        test_status[i] = test_success;
                    }
                }
            }
            debug_printf_resume();
        }


        if (disable_debug) {
            debug_printf_suspend();
        }
        else {
            debug_printf_resume();
        }

        /* Execute now all the tests that were not excluded */
        if (ret == 0) {
            for (size_t i = 0; i < nb_tests; i++) {
                if (test_status[i] == test_not_run) {
                    nb_test_tried++;
                    if (i >= first_test && i <= last_test && do_one_test(i, stdout) != 0) {
                        test_status[i] = test_failed;
                        nb_test_failed++;
                        ret = -1;
                    }
                    else {
                        test_status[i] = test_success;
                    }
                }
                else if (!auto_bypass && test_status[i] == test_excluded) {
                    fprintf(stdout, "Test number %d (%s) is bypassed.\n", (int)i, test_table[i].test_name);
                }
            }
        }

        /* Report status, and if specified retry 
         */

        if (nb_test_tried > 1) {
            fprintf(stdout, "Tried %d tests, %d fail%s.\n", nb_test_tried,
                nb_test_failed, (nb_test_failed > 1) ? "" : "s");
        }

        if (nb_test_failed > 0) {
            fprintf(stdout, "Failed test(s): ");
            for (size_t i = 0; i < nb_tests; i++) {
                if (test_status[i] == test_failed) {
                    fprintf(stdout, "%s ", test_table[i].test_name);
                }
            }
            fprintf(stdout, "\n");

            if (disable_debug && retry_failed_test) {
                debug_printf_resume();
                ret = 0;
                for (size_t i = 0; i < nb_tests; i++) {
                    if (test_status[i] == test_failed) {
                        if (strcmp("stress", test_table[i].test_name) == 0 ||
                            strcmp("fuzz", test_table[i].test_name) == 0 ||
                            strcmp("fuzz_initial", test_table[i].test_name) == 0 ||
                            strcmp(test_table[i].test_name, "cnx_stress") == 0 ||
                            strcmp(test_table[i].test_name, "cnx_ddos") == 0 ||
                            strcmp(test_table[i].test_name, "eccf_corrupted_fuzz") == 0)
                        {
                            fprintf(stdout, "Cannot retry %s:\n", test_table[i].test_name);
                            ret = -1;
                        }
                        else {
                            fprintf(stdout, "Retrying %s:\n", test_table[i].test_name);
                            if (do_one_test(i, stdout) != 0) {
                                test_status[i] = test_failed;
                                ret = -1;
                            }
                            else {
                                /* This was a Heisenbug.. */
                                test_status[i] = test_success;
                            }
                        }
                    }
                }
                if (ret == 0) {
                    fprintf(stdout, "All tests pass after second try.\n");
                }
                else {
                    fprintf(stdout, "Still failing: ");
                    for (size_t i = 0; i < nb_tests; i++) {
                        if (test_status[i] == test_failed) {
                            fprintf(stdout, "%s ", test_table[i].test_name);
                        }
                    }
                    fprintf(stdout, "\n");
                }
            }
        }

        free(test_status);
        picoquic_tls_api_unload();
    }
    return (ret);
}
