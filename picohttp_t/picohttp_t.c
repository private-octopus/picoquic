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
static LONG WINAPI picohttp_t_crash_handler(EXCEPTION_POINTERS* ex)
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

extern size_t picohttp_nb_stress_clients;
extern size_t picohttp_test_multifile_number;
extern uint64_t picohttp_random_stress_context;
extern uint64_t picohttp_perf_loopback_size;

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
    { "h3zero_integer", h3zero_integer_test },
    { "h3zero_varint_stream", h3zero_varint_stream_test },
    { "h3zero_incoming_unidir", h3zero_incoming_unidir_test },
    { "h3zero_refused_body", h3zero_refused_body_test },
    { "h3zero_stream_released", h3zero_stream_released_test },
    { "h3zero_stream_released_once", h3zero_stream_released_once_test },
    { "h3zero_unidir_error", h3zero_unidir_error_test },
    { "h3zero_closed_critical_stream", h3zero_closed_critical_stream_test },
#ifdef PICOQUIC_WITH_ALLOC_FAULT
    { "h3zero_stream_alloc_fault", h3zero_stream_alloc_fault_test },
#endif
    { "h3zero_setting_error", h3zero_setting_error_test },
    { "h3zero_remote_control_stream_singleton", h3zero_remote_control_stream_singleton_test },
    { "h3zero_capsule", h3zero_capsule_test },
    { "h3zero_client_data", h3zero_client_data_test },
    { "h3zero_client_data_repeat", h3zero_client_data_repeat_test },
    { "qpack_huffman", qpack_huffman_test },
    { "qpack_huffman_base", qpack_huffman_base_test},
    { "h3zero_name_lookup", h3zero_name_lookup_test },
    { "h3zero_qpack_encode_error", h3zero_qpack_encode_error_test },
    { "h3zero_create_header_frame_error", h3zero_create_header_frame_error_test },
    { "h3zero_parse_duplicate_header_value_string", h3zero_parse_duplicate_header_value_string_test },
    { "h3zero_parse_duplicate_header", h3zero_parse_duplicate_header_test },
    { "h3zero_varint_decode_error", h3zero_varint_decode_error_test },
    { "h3zero_parse_qpack", h3zero_parse_qpack_test },
    { "h3zero_prepare_qpack", h3zero_prepare_qpack_test },
    { "h3zero_user_agent", h3zero_user_agent_test },
    { "h3zero_frame_budget", h3zero_frame_budget_test },
    { "h3zero_delete_frame_budget", h3zero_delete_frame_budget_test },
    { "h3zero_stream_end", h3zero_stream_end_test },
    { "h3zero_wt_protocol_response", h3zero_wt_protocol_response_test },
    { "h3zero_uri", h3zero_uri_test },
    { "h3zero_url_template", h3zero_url_template_test },
    { "h3zero_null_sni", h3zero_null_sni_test },
    { "h3zero_qpack_fuzz", h3zero_qpack_fuzz_test },
    { "h3zero_stream_test", h3zero_stream_test },
    { "h3zero_stream_split_type", h3zero_stream_split_type_test },
    { "h3zero_stream_fuzz", h3zero_stream_fuzz_test },
    { "parse_demo_scenario", parse_demo_scenario_test },
    { "parse_demo_scenario_error", parse_demo_scenario_error_test },
    { "h09_prepare_stream_open_command_too_small", h09_prepare_stream_open_command_too_small_test },
    { "h3zero_server", h3zero_server_test },
    { "h3zero_migration_disabled", h3zero_migration_disabled_test },
    { "h09_server", h09_server_test },
    { "h09_header", h09_header_test },
    { "h09_parse_method", h09_parse_method_test },
    { "h09_parse_protocol", h09_parse_protocol_test },
    { "h09_parse_commandline", h09_parse_commandline_test },
    { "h09_stop_sending_reset", h09_stop_sending_reset_test },
    { "h3zero_server_parse_path", h3zero_server_parse_path_test },
    { "h3zero_server_prepare_to_send", h3zero_server_prepare_to_send_test },
    { "picohttp_find_path_item", picohttp_find_path_item_test },
    { "generic_server", generic_server_test },
    { "h3zero_post", h3zero_post_test },
    { "h09_post", h09_post_test },
    { "demo_alpn", demo_alpn_test },
    { "demo_ticket", demo_ticket_test },
    { "demo_error", demo_error_test },
    { "demo_file_access", demo_file_access_test },
    { "demo_server_file", demo_server_file_test },
    { "h3zero_satellite", h3zero_satellite_test },
    { "h09_satellite", h09_satellite_test },
    { "h09_lone_fin", h09_lone_fin_test },
    { "h3_grease_client", h3_grease_client_test },
    { "h3_grease_server", h3_grease_server_test },
    { "h3_long_file_name", h3_long_file_name_test },
    { "h3_multi_file", h3_multi_file_test },
    { "h3_multi_file_loss", h3_multi_file_loss_test },
    { "h3_multi_file_preemptive", h3_multi_file_preemptive_test },
    { "h09_multi_file", h09_multi_file_test },
    { "h09_multi_file_loss", h09_multi_file_loss_test },
    { "h09_multi_file_preemptive", h09_multi_file_preemptive_test },
    { "h3zero_settings", h3zero_settings_test },
    { "h3zero_settings_components_decode", h3zero_settings_components_decode_test },
    { "h3zero_settings_encode_too_short", h3zero_settings_encode_too_short_test },
    { "h3zero_get_content_type_by_path", h3zero_get_content_type_by_path_test },
    { "h3zero_find_path_item", h3zero_find_path_item_test },
    { "h3zero_process_request_frame", h3zero_process_request_frame_test },
    { "h3zero_post_connect_path", h3zero_post_connect_path_test },
    { "http_stress", http_stress_test },
    { "http_corrupt", http_corrupt_test},
    { "http_corrupt_rdpn", http_corrupt_rdpn_test},
    { "http_drop", http_drop_test},
    { "picomask_udp", picomask_udp_test },
    { "picomask_udp_path", picomask_udp_path_test },
    { "picomask_nat", picomask_nat_test },
    { "picomask_migration_datagram", picomask_migration_datagram_test },
    { "picomask_retire_datagram", picomask_retire_datagram_test },
    { "picomask_reset_datagram", picomask_reset_datagram_test },
    { "picomask_fin_datagram", picomask_fin_datagram_test },
    { "picomask_stop_sending", picomask_stop_sending_test },
    { "picomask_refused", picomask_refused_test },
    { "picomask_connect_error", picomask_connect_error_test },
    { "picowt_baton_basic", picowt_baton_basic_test },
    { "picowt_baton_error", picowt_baton_error_test },
    { "picowt_baton_long", picowt_baton_long_test },
    { "picowt_baton_multi", picowt_baton_multi_test },
    { "picowt_baton_random", picowt_baton_random_test },
    { "picowt_baton_krome", picowt_baton_krome_test },
    { "picowt_baton_uri", picowt_baton_uri_test },
    { "picowt_baton_wrong", picowt_baton_wrong_test },
    { "picowt_baton_reset", picowt_baton_reset_test },
    { "picowt_baton_stop_reset", picowt_baton_stop_reset_test },
    { "wt_interop_url", wt_interop_url_test },
    { "wt_interop_handshake", wt_interop_handshake_test },
    { "wt_interop_uni_receive", wt_interop_uni_receive_test },
    { "wt_interop_uni_send", wt_interop_uni_send_test },
    { "wt_interop_bidi_receive", wt_interop_bidi_receive_test },
    { "wt_interop_bidi_send", wt_interop_bidi_send_test },
    { "wt_interop_datagram_receive", wt_interop_datagram_receive_test },
    { "wt_interop_datagram_send", wt_interop_datagram_send_test },
    { "wt_interop_missing_file", wt_interop_missing_file_test },
    { "wt_interop_uni_missing_file", wt_interop_uni_missing_file_test },
    { "wt_interop_datagram_missing_file", wt_interop_datagram_missing_file_test },
    { "wt_interop_download_fail", wt_interop_download_fail_test },
    { "wt_interop_datagram_large", wt_interop_datagram_large_test },
    { "wt_interop_wildcard_post", wt_interop_wildcard_post_test },
    { "wt_interop_datagram_loss_get", wt_interop_datagram_loss_get_test },
    { "wt_interop_datagram_loss_push", wt_interop_datagram_loss_push_test },
    { "wt_interop_datagram_loss_send", wt_interop_datagram_loss_send_test },
    { "picowt_baton_bad_params", picowt_baton_bad_params_test },
    { "picowt_baton_bad_params_syntax", picowt_baton_bad_params_syntax_test },
    { "picowt_baton_server_reject", picowt_baton_server_reject_test },
    { "picowt_baton_fin_before_baton", picowt_baton_fin_before_baton_test },
    { "picowt_baton_wrong_stream", picowt_baton_wrong_stream_test },
    { "picowt_baton_wildcard", picowt_baton_wildcard_test },
    { "picowt_one_session", picowt_one_session_test },
    { "picowt_one_session_baton_route", picowt_one_session_baton_route_test },
    { "picowt_baton_overflow", picowt_baton_overflow_test },
    { "picowt_drain", picowt_drain_test },
    { "picowt_reset_stream_remote_unidir", picowt_reset_stream_remote_unidir_test },
    { "picowt_select_wt_protocol_whitespace", picowt_select_wt_protocol_whitespace_test },
    { "picowt_webtransport_requirements_met", picowt_webtransport_requirements_met_test },
    { "picowt_format_connect_frame", picowt_format_connect_frame_test },
    { "picowt_send_close_session_already_closed", picowt_send_close_session_already_closed_test },
    { "picowt_connect_fin", picowt_connect_fin_test },
    { "picowt_tp", picowt_tp_test },
    { "quicperf_parse", quicperf_parse_test },
    { "quicperf_scenario_error", quicperf_scenario_error_test },
    { "quicperf_batch", quicperf_batch_test },
    { "quicperf_infinite", quicperf_infinite_test },
    { "quicperf_batch_post", quicperf_batch_post_test },
    { "quicperf_server_timer_batch", quicperf_server_timer_batch_test },
    { "quicperf_batch_priority", quicperf_batch_priority_test },
    { "quicperf_client_media_stream", quicperf_client_media_stream_test },
    { "quicperf_client_media_datagram", quicperf_client_media_datagram_test },
    { "quicperf_datagram_too_large", quicperf_datagram_too_large_test },
    { "quicperf_datagram", quicperf_datagram_test },
    { "quicperf_datagram_multiflow", quicperf_datagram_multiflow_test },
    { "quicperf_media", quicperf_media_test },
    { "quicperf_ungrouped", quicperf_ungrouped_test },
    { "quicperf_group_remainder", quicperf_group_remainder_test },
    { "quicperf_datagram_vs_group", quicperf_datagram_vs_group_test },
    { "quicperf_server_timer_wakeup", quicperf_server_timer_wakeup_test },
    { "quicperf_receive_media_overrun", quicperf_receive_media_overrun_test },
    { "quicperf_server_timer_leak", quicperf_server_timer_leak_test },
    { "quicperf_chain", quicperf_chain_test },
    { "quicperf_print_report", quicperf_print_report_test },
    { "quicperf_multi", quicperf_multi_test },
    { "quicperf_overflow", quicperf_overflow_test },
    { "quicperf_multipath_race", quicperf_multipath_race_test },
    { "quicperf_multipath_race_delayed", quicperf_multipath_race_delayed_test },
    { "quicperf_multipath_settled", quicperf_multipath_settled_test },
    { "perf_loopback", perf_loopback_test },
    { "perf_loopback_loss", perf_loopback_loss_test },
    { "perf_loopback_multistream", perf_loopback_multistream_test },
    { "perf_loopback_multiconn", perf_loopback_multiconn_test },
    { "cc_compete_cubic2", cc_compete_cubic2_test },
    { "cc_compete_prague2", cc_compete_prague2_test },
    { "cc_compete_c4c4", cc_compete_c4c4_test },
    { "cc_compete_d_cubic", cc_compete_d_cubic_test },
    { "cc_ns_asym", cc_ns_asym_test },
    { "cc_ns_blackhole", cc_ns_blackhole_test },
    { "cc_ns_drop_and_back", cc_ns_drop_and_back_test },
    { "cc_ns_low_and_up", cc_ns_low_and_up_test },
    { "cc_ns_wifi_fade", cc_ns_wifi_fade_test },
    { "cc_ns_wifi_suspension", cc_ns_wifi_suspension_test },
    { "cc_ns_wifi_bad_cubic", cc_ns_wifi_bad_cubic_test },
    { "cc_ns_wifi_bad_bbr", cc_ns_wifi_bad_bbr_test },
    { "cc_ns_varylink", cc_ns_varylink_test },
    { "cc_ns_bbr_inflight_hi", cc_ns_bbr_inflight_hi_test },
    { "cc_ns_satellite", cc_ns_satellite_test },
    { "cc_ns_media", cc_ns_media_test },
    { "cc_ns_media_repeat", cc_ns_media_repeat_test },
    { "cc_ns_c4_sparse_loss", cc_ns_c4_sparse_loss_test },
    { "cc_ns_bad_scenario", cc_ns_bad_scenario_test },
    { "cc_ns_no_connections", cc_ns_no_connections_test },
    { "cc_ns_bad_link_scenario", cc_ns_bad_link_scenario_test },
    { "cc_ns_bad_qperf_log", cc_ns_bad_qperf_log_test },
    { "cc_ns_target_time_exceeded", cc_ns_target_time_exceeded_test },
    { "cc_ns_connection_error", cc_ns_connection_error_test },
    { "cc_ns_start_jitter_draw", cc_ns_start_jitter_draw_test },
    { "cc_ns_start_jitter", cc_ns_start_jitter_test },
    { "cc_ns_varylink_zero_rate", cc_ns_varylink_zero_rate_test }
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
    fprintf(stderr, "  -s nnn            Set the number of stress clients to nnn.\n");
    fprintf(stderr, "  -R xxxxxxxx       Set seed for stress tests to xxxxxxxx.\n");
    fprintf(stderr, "  -m nnn            Set number of files in multi file tests to nnn.\n");
    fprintf(stderr, "  -p nnn            Set the response size in bytes for perf_loopback to nnn.\n");
    fprintf(stderr, "  -n                Disable debug prints.\n");
    fprintf(stderr, "  -r                Retry failed tests with debug print enabled.\n");
    fprintf(stderr, "  -h                Print this help message\n");
    fprintf(stderr, "  -S solution_dir   Set the path to the source files to find the default files\n");
    fprintf(stderr, "\nThe list of tests include http_stress, http_drop, http_corrupt\n");
    fprintf(stderr, "and http_corrupt_rpdn, which are all variations of the stress\n");
    fprintf(stderr, "test. Their execution is controlled by a number of clients to\n");
    fprintf(stderr, "simulate, which can be set by the \"-s\" option (default: 128),\n");
    fprintf(stderr, "and by an initial random seed which can be set by the \"R\"\n");
    fprintf(stderr, "option (default: 305,419,896). If the random seed is set to 0,\n");
    fprintf(stderr, "tests will initailize a seed using the cryptographic random");
    fprintf(stderr, "number generator.\n");
    fprintf(stderr, "\nThere are multiple tests that try downloading a series of\n");
    fprintf(stderr, "files with HTTP3 or H09, with out extra loss, with loss, or\n");
    fprintf(stderr, "with loss and using preemptive repeat. For all these tests,\n");
    fprintf(stderr, "the number of files is controlled by the \"-m\" option\n");
    fprintf(stderr, "(default: 1000).\n");
    fprintf(stderr, "\nThe perf_loopback test downloads a batch of the given size over\n");
    fprintf(stderr, "a single QUIC context looped back on itself, with no socket and\n");
    fprintf(stderr, "no simulated network delay -- it is meant for profiling the sending\n");
    fprintf(stderr, "path. The response size is controlled by the \"-p\" option, in bytes\n");
    fprintf(stderr, "(default: 1000000). Set it much higher (e.g. 10000000000 for 10GB)\n");
    fprintf(stderr, "when actually profiling; the default is kept small so the test\n");
    fprintf(stderr, "suite stays fast.\n");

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
    SetUnhandledExceptionFilter(picohttp_t_crash_handler);
#endif
    int nb_test_tried = 0;
    int nb_test_failed = 0;
    int stress_clients = 0;
    test_status_t * test_status = (test_status_t *) calloc(nb_tests, sizeof(test_status_t));
    int opt;
    int random_seed = 0;
    int nb_multi_file = 0;
    int disable_debug = 0;
    int retry_failed_test = 0;

    if (test_status == NULL)
    {
        fprintf(stderr, "Could not allocate memory.\n");
        ret = -1;
    }
    else
    {
        while (ret == 0 && (opt = getopt(argc, argv, "R:s:m:p:S:x:nrh")) != -1) {
            switch (opt) {
            case 'x': {
                int test_number = get_test_number(optarg);

                if (test_number < 0) {
                    fprintf(stderr, "Incorrect test name: %s\n", optarg);
                    ret = usage(argv[0]);
                }
                else {
                    test_status[test_number] = test_excluded;
                }
                break;
            }
            case 'R':
                random_seed = atoi(optarg);
                if (random_seed < 0) {
                    fprintf(stderr, "Incorrect number of stress clients: %s\n", optarg);
                    ret = usage(argv[0]);
                }
                else {
                    picohttp_random_stress_context = (uint64_t)random_seed;
                }
                break;
            case 's':
                stress_clients = atoi(optarg);
                if (stress_clients <= 0) {
                    fprintf(stderr, "Incorrect number of stress clients: %s\n", optarg);
                    ret = usage(argv[0]);
                }
                else {
                    picohttp_nb_stress_clients = (size_t) stress_clients;
                }
                break;
            case 'm':
                nb_multi_file = atoi(optarg);
                if (nb_multi_file <= 0) {
                    fprintf(stderr, "Incorrect number of files for multi-file test: %s\n", optarg);
                    ret = usage(argv[0]);
                }
                else {
                    picohttp_test_multifile_number = (size_t)nb_multi_file;
                }
                break;
            case 'p': {
                char* end_ptr = NULL;
                unsigned long long perf_loopback_size = strtoull(optarg, &end_ptr, 10);

                if (perf_loopback_size == 0 || end_ptr == NULL || *end_ptr != 0) {
                    fprintf(stderr, "Incorrect response size for perf_loopback: %s\n", optarg);
                    ret = usage(argv[0]);
                }
                else {
                    picohttp_perf_loopback_size = (uint64_t)perf_loopback_size;
                }
                break;
            }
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

        if (disable_debug) {
            debug_printf_suspend();
        }
        else {
            debug_printf_push_stream(stderr);
        }

        if (ret == 0)
        {
            if (optind >= argc) {
                for (size_t i = 0; i < nb_tests; i++) {
                    if (test_status[i] == test_not_run) {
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
                    else if (stress_clients == 0) {
                        fprintf(stdout, "Test number %d (%s) is bypassed.\n", (int)i, test_table[i].test_name);
                    }
                }
            }
            else {
                for (int arg_num = optind; arg_num < argc; arg_num++) {
                    int test_number = get_test_number(argv[arg_num]);

                    if (test_number < 0) {
                        fprintf(stderr, "Incorrect test name: %s\n", argv[arg_num]);
                        ret = usage(argv[0]);
                    }
                    else {
                        nb_test_tried++;
                        if (do_one_test(test_number, stdout) != 0) {
                            test_status[test_number] = test_failed;
                            nb_test_failed++;
                            ret = -1;
                        }
                        else if (test_status[test_number] == test_not_run) {
                            test_status[test_number] = test_success;
                        }
                    }
                }
            }
        }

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
                /* debug_printf_push_stream(stderr); */
                debug_printf_resume();
                ret = 0;
                for (size_t i = 0; i < nb_tests; i++) {
                    int is_stress = 0;
                    if (strcmp("http_stress", test_table[i].test_name) == 0) {
                        is_stress = 1;
                    }
                    if (test_status[i] == test_failed) {
                        fprintf(stdout, "Retrying %s:\n", test_table[i].test_name);
                        if (is_stress && !disable_debug) {
                            debug_printf_suspend();
                        }
                        if (do_one_test(i, stdout) != 0) {
                            test_status[i] = test_failed;
                            ret = -1;
                        }
                        else {
                            /* This was a Heisenbug.. */
                            test_status[i] = test_success;
                        }
                        if (is_stress && !disable_debug) {
                            debug_printf_resume();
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
    }
    
    return (ret);
}
