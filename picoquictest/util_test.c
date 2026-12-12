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
#include <stdlib.h>
#ifdef _WINDOWS
#include <malloc.h>
#endif
#include <string.h>
#include "picoquictest_internal.h"

static const picoquic_connection_id_t expected_cnxid[4] = {
    { { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 0, 0, 0 } , 16 },
    { { 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0, 0, 0, 0, 0, 0, 0, 0 } , 8 },
    { { 0xca, 0xfe, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } , 2 },
    { { 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } , 1 },
};

static const char* expected_str[4] = {
    "000102030405060708090a0b0c0d0e0f",
    "fedcba9876543210",
    "cafe",
    "77"
};

static size_t test_cases = sizeof(expected_cnxid) / sizeof(picoquic_connection_id_t);

int util_connection_id_print_test(void)
{
    int ret = 0;  
    char cnxid_str[2 * PICOQUIC_CONNECTION_ID_MAX_SIZE + 1];
  
    for (size_t i = 0; i < test_cases; ++i)
    {
        int result = picoquic_print_connection_id_hexa(cnxid_str, sizeof(cnxid_str), &expected_cnxid[i]);
        if (result != 0) {
            DBG_PRINTF("picoquic_print_connection_id_hexa failed with: %d\n", result);
            ret = -1;
        }
        if (strcmp(cnxid_str, expected_str[i]) != 0) {
            DBG_PRINTF("result: %s, expected: %s\n", cnxid_str, expected_str[i]);
            ret = -1;
        }
    }

    // Test invalid call
    if (picoquic_print_connection_id_hexa("", 0, &expected_cnxid[0]) == 0) {
        DBG_PRINTF("%s", "picoquic_print_connection_id_hexa did not fail\n");
        ret = -1;
    }

    return ret;
}

int util_connection_id_parse_test(void)
{
    int ret = 0;  
    for (size_t i = 0; i < test_cases; ++i) {
        picoquic_connection_id_t cnxid;
        uint8_t id_len = picoquic_parse_connection_id_hexa(expected_str[i], strlen(expected_str[i]), &cnxid);
        if (id_len != expected_cnxid[i].id_len) {
            DBG_PRINTF("Wrong length returned. result: %d, expected: %d\n", id_len, expected_cnxid[i].id_len);
            ret = -1;
        }
        if (picoquic_compare_connection_id(&cnxid, &expected_cnxid[i]) != 0) {
            DBG_PRINTF("%s", "the returned connection id is different than expected.\n");
            ret = -1;
        }
    }
    return ret;
}

typedef struct st_cid_decode_case_t {
    const char* name;
    uint8_t input[PICOQUIC_CONNECTION_ID_MAX_SIZE + 2];
    size_t input_length;
    size_t expected_consumed; /* 0 means decode must fail */
} cid_decode_case_t;

static const cid_decode_case_t cid_decode_cases[] = {
    { "empty", { 0 }, 0, 0 },
    { "length_only", { 4 }, 1, 0 },
    { "truncated", { 8, 1, 2, 3, 4, 5, 6, 7 }, 8, 0 },
    { "too_long", { 21, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21 }, 22, 0 },
    { "zero_length", { 0, 0xaa }, 2, 1 },
    { "exact_fit", { 4, 1, 2, 3, 4 }, 5, 5 },
    { "trailing_bytes", { 2, 0xca, 0xfe, 0xaa, 0xbb }, 5, 3 },
    { "max_length", { 20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20 }, 21, 21 }
};

static const size_t nb_cid_decode_cases = sizeof(cid_decode_cases) / sizeof(cid_decode_case_t);

int util_connection_id_decode_test(void)
{
    int ret = 0;

    for (size_t i = 0; ret == 0 && i < nb_cid_decode_cases; i++) {
        const cid_decode_case_t* c = &cid_decode_cases[i];
        const uint8_t* bytes_max = c->input + c->input_length;
        picoquic_connection_id_t cid;
        const uint8_t* bytes_next;

        /* Stale length from a previous decode must not be used when the length byte is missing */
        memset(&cid, 0xff, sizeof(cid));
        cid.id_len = 8;
        bytes_next = picoquic_frames_cid_decode(c->input, bytes_max, &cid);

        if (c->expected_consumed == 0) {
            if (bytes_next != NULL) {
                DBG_PRINTF("cid decode <%s> should fail", c->name);
                ret = -1;
            }
        }
        else if (bytes_next != c->input + c->expected_consumed) {
            DBG_PRINTF("cid decode <%s> consumed %d instead of %d", c->name,
                (bytes_next == NULL) ? -1 : (int)(bytes_next - c->input), (int)c->expected_consumed);
            ret = -1;
        }
        else if (cid.id_len != c->input[0] || memcmp(cid.id, c->input + 1, cid.id_len) != 0) {
            DBG_PRINTF("cid decode <%s> wrong value", c->name);
            ret = -1;
        }
        else {
            for (size_t j = cid.id_len; j < sizeof(cid.id); j++) {
                if (cid.id[j] != 0) {
                    DBG_PRINTF("cid decode <%s> byte %d not cleared", c->name, (int)j);
                    ret = -1;
                    break;
                }
            }
        }
    }

    return ret;
}

int util_sprintf_test(void)
{
    int ret = 0;
    size_t nb_chars;
    char str[8];
    if (picoquic_sprintf(str, sizeof(str), NULL, "%s%s", "foo", "bar") != 0) {
        DBG_PRINTF("%s", "'foobar' test failed.");
        ret = -1;
    }
    if (picoquic_sprintf(str, sizeof(str), &nb_chars, "%s%s%s", "foo", PICOQUIC_FILE_SEPARATOR, "bar") != 0 ||
        nb_chars != 7) {
        DBG_PRINTF("'foo/bar' test failed. Nb_chars = %d", (int)nb_chars);
        ret = -1;
    }
    if (picoquic_sprintf(str, sizeof(str), NULL, "%s%s%s", "fooo", PICOQUIC_FILE_SEPARATOR, "bar") == 0) {
        DBG_PRINTF("%s", "'fooo/bar' test failed.");
        ret = -1;
    }
    if (picoquic_sprintf(str, sizeof(str), NULL, "%s%s%s", "fooo", PICOQUIC_FILE_SEPARATOR, "barr") == 0) {
        DBG_PRINTF("%s", "'fooo/barr' test failed.");
        ret = -1;
    }
    return ret;
}

int util_addr_text_test(void)
{
    int ret = 0;
    char text[64];
    char const* addr_text;
    struct sockaddr_in addr4;
    struct sockaddr_in6 addr6;
    struct sockaddr_storage addr0 = { 0 };

    memset(&addr4, 0, sizeof(addr4));
    addr4.sin_family = AF_INET;
    addr4.sin_port = htons(4433);
    memset(&addr6, 0, sizeof(addr6));
    addr6.sin6_family = AF_INET6;
    addr6.sin6_port = htons(4433);

    if (inet_pton(AF_INET, "10.0.0.1", &addr4.sin_addr) != 1 ||
        inet_pton(AF_INET6, "::1", &addr6.sin6_addr) != 1) {
        DBG_PRINTF("%s", "Cannot set the test addresses.");
        ret = -1;
    }
    if (ret == 0) {
        addr_text = picoquic_addr_text((struct sockaddr*)&addr4, text, sizeof(text));
        if (strcmp(addr_text, "10.0.0.1:4433") != 0) {
            DBG_PRINTF("IPv4 address text: %s, expected 10.0.0.1:4433", addr_text);
            ret = -1;
        }
    }
    if (ret == 0) {
        addr_text = picoquic_addr_text((struct sockaddr*)&addr6, text, sizeof(text));
        if (strcmp(addr_text, "[::1]:4433") != 0) {
            DBG_PRINTF("IPv6 address text: %s, expected [::1]:4433", addr_text);
            ret = -1;
        }
    }
    if (ret == 0) {
        addr_text = picoquic_addr_text((struct sockaddr*)&addr0, text, sizeof(text));
        if (strcmp(addr_text, "?:?") != 0) {
            DBG_PRINTF("Zeroed address text: %s, expected ?:?", addr_text);
            ret = -1;
        }
    }

    return ret;
}

uint8_t util_uint8_to_str_input[] = {
    'a', 'z', 'A', 'Z', '0', '9', '.', 0xff, 
};

char util_uint8_to_str_out[] = {
    'a', 'z', 'A', 'Z', '0', '9', '.', '?', 0
};

char util_uint8_to_str_out7[] = {
    'a', 'z', 'A', '.', '.', '.', 0
};


char util_uint8_to_str_out2[] = {
   '.', 0
};

int util_uint8_to_str_test(void)
{
    int ret = 0;
    char text[16];

    if (strcmp(picoquic_uint8_to_str(text, 16, util_uint8_to_str_input, sizeof(util_uint8_to_str_input)), util_uint8_to_str_out) != 0 ||
        strcmp(picoquic_uint8_to_str(text, 7, util_uint8_to_str_input, sizeof(util_uint8_to_str_input)), util_uint8_to_str_out7) != 0 ||
        strcmp(picoquic_uint8_to_str(text, 2, util_uint8_to_str_input, sizeof(util_uint8_to_str_input)), util_uint8_to_str_out2) != 0) {
        ret = -1;
    }
    return ret;
}

/* Test the constant time memcmp for correctness and for
 * time constants. The test suite will include two 4MB
 * strings each comprising blocks of 16 bytes.
 *
 * The first block is composed of simple sequences of
 * pseudo random numbers. For each trial, each slice of
 * 16 bytes in the second matches the first one up to a
 * length L. We do the tests with L = 0 to 16, and measure
 * the execution time for each length. They are suppose
 * to not vary with the length. We also measure the
 * execution time of memcmp.
 *
 * The test pass if all the tests at length 0..15 return
 * non zero, if all the tests at length 16 return 0,
 * and if the time differences are not too high
 */

int util_memcmp_test(void)
{
    int ret = 0;
    size_t nb8 = (1 << 20) / sizeof(uint64_t);
    size_t l_total = nb8 * sizeof(uint64_t);
    uint64_t* x8 = (uint64_t*)malloc(l_total);
    uint8_t* x = (uint8_t*)x8;
    uint8_t* y = (uint8_t*)malloc(l_total);
    uint64_t random_seed = 0xbabac001;
    uint64_t time_start;
    uint64_t const_compare_time[16];
#if 0
    uint64_t memcmp_time[2];
#endif
    uint64_t carry;
    uint64_t nb_round = 2;

    if (x == NULL || y == NULL) {
        ret = -1;
    }
    else {
        x8[0] = 0;
        x8[1] = 0;
        x8[2] = 0xffffffffffffffffull;
        x8[3] = 0xffffffffffffffffull;

        for (size_t i = 4; i < nb8; i++) {
            x8[i] = picoquic_test_random(&random_seed);
        }
        /* test for correct detection of equality */
        memcpy(y, x, l_total);
        for (size_t j = 0; j < l_total; j += 16) {
            if (picoquic_constant_time_memcmp(x + j, y + j, 16) != 0) {
                DBG_PRINTF("Unexpected mismatch, rank %d\n", (int)j);
                ret = -1;
                break;
            }
        }

        for (size_t i = 0; ret == 0 && i < 16; i++) {
            /* prepare the y string */
            memcpy(y, x, l_total);
            for (size_t j = i; j < l_total; j += 16) {
                y[j] ^= (uint8_t)0xff;
            }

            /* test for correct detection of differences */
            for (size_t j = 0; j < l_total; j += 16) {
                if (picoquic_constant_time_memcmp(x + j, y + j, 16) == 0) {
                    DBG_PRINTF("Unexpected match, step %d, rank %d\n", (int)i, (int)j);
                    ret = -1;
                    break;
                }
            }
        }


        /* Time measurement: Compare a long string, at 16 different intervals. */
        while (ret == 0) {
            int zero_found = 0;
            for (size_t i = 0; ret == 0 && i < 16; i++) {
                /* prepare the y string */
                memcpy(y, x, l_total);
                y[1 + ((i * l_total) / 16)] ^= 0xff;

                carry = 1;
                time_start = picoquic_current_time();
                for (uint64_t j = 0; j < nb_round; j++) {
                    x[j] ^= 1;
                    y[j] ^= 1;
                    carry &= (picoquic_constant_time_memcmp(x, y, l_total) != 0);
                }
                const_compare_time[i] = picoquic_current_time() - time_start;
                if (carry != 1) {
                    DBG_PRINTF("Unexpected match, step %d\n", (int)i);
                    ret = -1;
                    break;
                }
                if (i == 0 && const_compare_time[i] < 2000) {
                    zero_found = 1;
                    break;
                }
            }

            if (zero_found) {
                nb_round *= 2;
            }
            else {
                break;
            }
        }
    }

    if (ret == 0) {
        DBG_PRINTF("%s", "Delta at, const memcmp (ns)\n");
        for (size_t i = 0; ret == 0 && i < 16; i++) {
            double d = 1000.0*(double)(const_compare_time[i]) / (double)(nb_round * l_total / 16);
            DBG_PRINTF("%d, %f\n", 1 + ((i * l_total) / 16), d);
        }
    }

    for (size_t i = 0; ret == 0 && i < 16; i++) {
        /* The time tests are information only, because measuring time is to susceptible to random noise */
        if (i > 0 && const_compare_time[0] >= 1000 && const_compare_time[i] >= 1000 && ((const_compare_time[i] > 2 * const_compare_time[0]) || (const_compare_time[0] > 2 * const_compare_time[i]))) {
            DBG_PRINTF("Step %d, const cmp time different from step 0, %d vs %d\n", (int)i, (int)const_compare_time[i], (int)const_compare_time[0]);
        }
    }

    #if 0
    while (ret == 0) {
        for (size_t i = 0; ret == 0 && i < 2; i++) {
            /* prepare the y string */
            memcpy(y, x, l_total);

            for (size_t j = 15*i; j < l_total; j += 16) {
                y[j] ^= (uint8_t)0xff;
            }


            carry = 1;
            time_start = picoquic_current_time();

            for (int r = 0; r < nb_round; r++) {
                /* measure compare time */
                for (size_t j = 0; j < l_total; j += 16) {
                    carry &= (memcmp(x, y, 16) != 0);
                }

                if (carry != 1) {
                    DBG_PRINTF("Unexpected memcmp match, step %d\n", (int)i);
                    ret = -1;
                    break;
                }
            }

            memcmp_time[i] = picoquic_current_time() - time_start;
        }

        if (memcmp_time[0] > 2000 && memcmp_time[1] > 2000) {
            break;
        }
        nb_round *= 2;
    } 

    if (ret == 0){
        if (memcmp_time[1] > 2 * memcmp_time[0]) {
            DBG_PRINTF("Memcmp not constant time on 16 bytes: t[0] = %d, t[15] = %d\n", (int)memcmp_time[0], (int)memcmp_time[1]);
            DBG_PRINTF("%s", "Need to compile with -DPICOQUIC_USE_CONSTANT_TIME_MEMCMP");
            ret = -1;
        }
        else {
            DBG_PRINTF("Memcmp constant time on 16 bytes: t[0] = %d, t[15] = %d\n", (int)memcmp_time[0], (int)memcmp_time[1]);
        }
    }
#endif

    if (x != NULL) {
        free(x);
    }

    if (y != NULL) {
        free(y);
    }

    return ret;
}


#define file_test_debug "file_test_debug.txt"
FILE* get_debug_out(void);
int get_debug_suspended(void);

int util_debug_print_test(void)
{
    int ret = 0;
    int was_suspened = get_debug_suspended();
    FILE* old_debug_file = get_debug_out();
    FILE* F = picoquic_file_open(file_test_debug, "w");

    if (F == NULL) {
        ret = -1;
    }
    else {
        debug_set_stream(F);
        debug_printf_resume();
        debug_printf("debug set stream: %d\n", ret);
        F = picoquic_file_close(F);
        debug_set_stream(old_debug_file);
        if (was_suspened) {
            debug_printf_suspend();
        }
    }
    return ret;
}

/* Make sure that debug_set_stream and debug_printf_pop_stream are tested at least once.  */
int util_debug_pop_stream_test(void)
{
    int ret = 0;
    FILE* old_debug_file = get_debug_out();

    debug_set_stream(stderr);
    debug_printf_pop_stream();
    if (get_debug_out() != NULL) {
        ret = -1;
    }
    debug_set_stream(old_debug_file);
    return ret;
}

/* Testing the minimal thread support.
 *
 * We create one mutex and one event to synchronize two threads: one as a mutex demo,
 * the other as a start on event demo. The mutex
 *
 */

typedef struct st_thread_test_data_t {
    uint64_t data;
    picoquic_mutex_t mutex;
    picoquic_event_t event;
} thread_test_data_t;

static picoquic_thread_return_t thread_test_function(void* vctx )
{
    thread_test_data_t* ctx = (thread_test_data_t*)vctx;
    uint64_t x;

    for (int i = 0; i < 20; i++)
    {
        picoquic_lock_mutex(&ctx->mutex);
        x = ctx->data;
        ctx->data = x + 1;
        picoquic_unlock_mutex(&ctx->mutex);

        picoquic_signal_event(&ctx->event);
    }

    picoquic_thread_do_return;
}

/* Each wait is short, but only fail after 10 seconds, as the test machine may be loaded. */
static int thread_test_wait_for_count(thread_test_data_t* ctx, uint64_t count)
{
    int ret = 0;
    uint64_t deadline = picoquic_current_time() + 10000000;

    while (ret == 0 && ctx->data < count) {
        ret = picoquic_wait_for_event(&ctx->event, 10000);
        if (ret != 0) {
            if (picoquic_current_time() < deadline) {
                ret = 0;
            }
            else {
                DBG_PRINTF("Cannot wait for event, ret = %d (0x%x)", ret, ret);
            }
        }
    }

    return ret;
}

int util_threading_test(void)
{
    thread_test_data_t ctx;
    picoquic_thread_t thread;
    uint64_t x;
    int ret;

    memset(&ctx, 0, sizeof(ctx));
    ret = picoquic_create_mutex(&ctx.mutex);
    if (ret != 0) {
        DBG_PRINTF("Create mutex returns %d (0x%x)", ret, ret);
    }

    if (ret == 0){
        ret = picoquic_create_event(&ctx.event);
        if (ret != 0) {
            DBG_PRINTF("Create event returns %d (0x%x)", ret, ret);
        }
    }

    if (ret == 0) {
        ret = picoquic_create_thread(&thread, thread_test_function, &ctx);
        if (ret != 0) {
            DBG_PRINTF("Create thread returns %d (0x%x)", ret, ret);
        }
    }

    if (ret == 0) {
        ret = thread_test_wait_for_count(&ctx, 1);
    }

    for (int i = 0; ret == 0 && i < 10; i++)
    {
        ret = picoquic_lock_mutex(&ctx.mutex);
        if (ret == 0) {
            x = ctx.data;
            ctx.data = x + 1;
            ret = picoquic_unlock_mutex(&ctx.mutex);
            if (ret != 0) {
                DBG_PRINTF("Cannot unlock the mutex, ret = %d (0x%x)", ret, ret);
            }
        }
        else {
            DBG_PRINTF("Cannot lock the mutex, ret = %d (0x%x)", ret, ret);
        }
    }

    if (ret == 0) {
        ret = thread_test_wait_for_count(&ctx, 30);
    }

    picoquic_delete_thread(&thread);
    picoquic_delete_event(&ctx.event);
    picoquic_delete_mutex(&ctx.mutex);

    if (ret == 0 && ctx.data != 30) {
        DBG_PRINTF("Could not count to %d, got %d", 30, ctx.data);
        ret = -1;
    }

    return ret;
}

static picoquic_thread_return_t wait_thread_test_function(void* vctx)
{
    int* p_done = (int*)vctx;
    *p_done = 1;
    picoquic_thread_do_return;
}

/* Exercise util_wait_thread_test, which is not used in the current
* test suite. */
int util_wait_thread_test(void)
{
    int ret = 0;
    int done = 0;
    picoquic_thread_t thread;

    ret = picoquic_create_thread(&thread, wait_thread_test_function, &done);
    if (ret != 0) {
        DBG_PRINTF("Create thread returns %d (0x%x)", ret, ret);
    }
    else {
        ret = picoquic_wait_thread(thread);
        if (ret != 0) {
            DBG_PRINTF("Cannot wait for thread, ret = %d (0x%x)", ret, ret);
        }
        else if (!done) {
            ret = -1;
        }
#ifdef _WINDOWS
        CloseHandle(thread);
#endif
    }

    return ret;
}

/* picoquic_is_path_sane rejects traversal and other unsafe path components;
 * a leading '/' is accepted but not required, so both URL paths (h3zero) and 
 * bare relative file names (the sample server) validate correctly. */
int util_is_path_sane_test(void)
{
    int ret = 0;
    char const* good[] = {
        "/index.html", "/example.com.txt", "/5000000", "/123_45.png", "/a-b-C-Z", "/dir/index.html",
        "index.html", "example.com.txt", "dir/index.html"
    };
    size_t nb_good = sizeof(good) / sizeof(char const*);
    char const* bad[] = {
        "/../index.html", "../index.html", "/dir/../secret.txt", "dir/../secret.txt",
        "/5000000/", "/.123_45.png", ".123_45.png",
        "/a-b-C-Z\\..\\password.txt", "//remote-server/example", ""
    };
    size_t nb_bad = sizeof(bad) / sizeof(char const*);

    for (size_t i = 0; ret == 0 && i < nb_good; i++) {
        if (picoquic_is_path_sane((uint8_t*)good[i], strlen(good[i])) != 0) {
            DBG_PRINTF("Found good path not good: %s\n", good[i]);
            ret = -1;
        }
    }

    for (size_t i = 0; ret == 0 && i < nb_bad; i++) {
        if (picoquic_is_path_sane((uint8_t*)bad[i], strlen(bad[i])) == 0) {
            DBG_PRINTF("Found bad path not bad: %s\n", bad[i]);
            ret = -1;
        }
    }

    return ret;
}

/* picoquic_set_addr_port is a public utility with no callers anywhere in the codebase --
 * exercised here directly, for both the IPv4 and IPv6 sockaddr layouts it branches on. */
int util_set_addr_port_test(void)
{
    int ret = 0;
    struct sockaddr_in addr4;
    struct sockaddr_in6 addr6;

    memset(&addr4, 0, sizeof(addr4));
    addr4.sin_family = AF_INET;
    picoquic_set_addr_port((struct sockaddr*)&addr4, 1234);
    if (addr4.sin_port != 1234) {
        ret = -1;
    }

    if (ret == 0) {
        memset(&addr6, 0, sizeof(addr6));
        addr6.sin6_family = AF_INET6;
        picoquic_set_addr_port((struct sockaddr*)&addr6, 5678);
        if (addr6.sin6_port != 5678) {
            ret = -1;
        }
    }

    return ret;
}
