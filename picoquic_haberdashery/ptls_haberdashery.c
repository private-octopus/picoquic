/*
* Author: Giovanni Marzot
* Copyright (c) 2026, Private Octopus, Inc.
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

/* picotls AES-GCM AEAD algorithms backed by the haberdashery assembly.
 * haberdashery ships one implementation per CPU micro-architecture; the best
 * one this CPU supports is chosen at run time. */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "picotls.h"
#include "ptls_haberdashery.h"

#if defined(__x86_64__)
#include <cpuid.h>
#include <haberdashery/aead/aes128gcm_broadwell.h>
#include <haberdashery/aead/aes128gcm_skylakex.h>
#include <haberdashery/aead/aes128gcm_tigerlake.h>
#include <haberdashery/aead/aes128gcm_sapphirerapids.h>
#include <haberdashery/aead/aes128gcm_zen4.h>
#include <haberdashery/aead/aes256gcm_broadwell.h>
#include <haberdashery/aead/aes256gcm_skylakex.h>
#elif defined(__aarch64__)
#include <sys/auxv.h>
#include <haberdashery/aead/aes128gcm_neoversev2.h>
#include <haberdashery/aead/aes256gcm_neoversev2.h>
#else
#error "haberdashery supports only x86_64 and aarch64"
#endif

/* Largest state and strictest alignment over all implementations (zen4, sapphirerapids). */
#define PTLS_HD_STATE_SIZE 384
#define PTLS_HD_STATE_ALIGN 64

typedef struct st_ptls_hd_impl_t {
    const char* name;
    int (*is_supported)(void);
    int (*init)(void* state, const uint8_t* key, size_t key_len);
    int (*encrypt)(const void* state, const uint8_t* nonce, const uint8_t* aad, size_t aad_len,
        const uint8_t* input, uint8_t* output, size_t len, uint8_t* tag);
    int (*decrypt)(const void* state, const uint8_t* nonce, const uint8_t* aad, size_t aad_len,
        const uint8_t* input, size_t len, const uint8_t* tag, uint8_t* output);
} ptls_hd_impl_t;

static const ptls_hd_impl_t* ptls_hd_find(const ptls_hd_impl_t** impls, const char* name)
{
    for (size_t i = 0; impls[i] != NULL; i++) {
        if ((name == NULL || strcmp(impls[i]->name, name) == 0) && impls[i]->is_supported()) {
            return impls[i];
        }
    }
    return NULL;
}

/* The state type is named with the profile as haberdashery spells it in types (zen_4, neoversev_2). */
#define PTLS_HD_IMPL(alg, prof, type_prof, is_supported_fn)                                                        \
    typedef char ptls_hd_##alg##_##prof##_fits[(sizeof(haberdashery_##alg##_##type_prof##_t) <= PTLS_HD_STATE_SIZE && \
        _Alignof(haberdashery_##alg##_##type_prof##_t) <= PTLS_HD_STATE_ALIGN) ? 1 : -1];                    \
    static int ptls_hd_##alg##_##prof##_init(void* state, const uint8_t* key, size_t key_len)           \
    {                                                                                                    \
        return haberdashery_##alg##_##prof##_init((haberdashery_##alg##_##type_prof##_t*)state, key, key_len); \
    }                                                                                                    \
    static int ptls_hd_##alg##_##prof##_encrypt(const void* state, const uint8_t* nonce,                \
        const uint8_t* aad, size_t aad_len, const uint8_t* input, uint8_t* output, size_t len, uint8_t* tag) \
    {                                                                                                    \
        return haberdashery_##alg##_##prof##_encrypt((const haberdashery_##alg##_##type_prof##_t*)state,     \
            nonce, PTLS_AESGCM_IV_SIZE, aad, aad_len, input, len, output, len, tag, PTLS_AESGCM_TAG_SIZE); \
    }                                                                                                    \
    static int ptls_hd_##alg##_##prof##_decrypt(const void* state, const uint8_t* nonce,                \
        const uint8_t* aad, size_t aad_len, const uint8_t* input, size_t len, const uint8_t* tag, uint8_t* output) \
    {                                                                                                    \
        return haberdashery_##alg##_##prof##_decrypt((const haberdashery_##alg##_##type_prof##_t*)state,     \
            nonce, PTLS_AESGCM_IV_SIZE, aad, aad_len, input, len, tag, PTLS_AESGCM_TAG_SIZE, output, len); \
    }                                                                                                    \
    static const ptls_hd_impl_t ptls_hd_##alg##_##prof = { #prof, is_supported_fn,                     \
        ptls_hd_##alg##_##prof##_init, ptls_hd_##alg##_##prof##_encrypt, ptls_hd_##alg##_##prof##_decrypt };

#if defined(__x86_64__)
PTLS_HD_IMPL(aes128gcm, sapphirerapids, sapphirerapids, haberdashery_aes128gcm_sapphirerapids_is_supported)
PTLS_HD_IMPL(aes128gcm, zen4, zen_4, haberdashery_aes128gcm_zen4_is_supported)
PTLS_HD_IMPL(aes128gcm, tigerlake, tigerlake, haberdashery_aes128gcm_tigerlake_is_supported)
PTLS_HD_IMPL(aes128gcm, skylakex, skylakex, haberdashery_aes128gcm_skylakex_is_supported)
PTLS_HD_IMPL(aes128gcm, broadwell, broadwell, haberdashery_aes128gcm_broadwell_is_supported)
PTLS_HD_IMPL(aes256gcm, skylakex, skylakex, haberdashery_aes256gcm_skylakex_is_supported)
PTLS_HD_IMPL(aes256gcm, broadwell, broadwell, haberdashery_aes256gcm_broadwell_is_supported)

/* By order of preference. Zen 5 also passes the sapphirerapids check, but
 * runs the zen4 code faster. */
static const ptls_hd_impl_t* ptls_hd_aes128gcm_impls_intel[] = {
    &ptls_hd_aes128gcm_sapphirerapids,
    &ptls_hd_aes128gcm_zen4,
    &ptls_hd_aes128gcm_tigerlake,
    &ptls_hd_aes128gcm_skylakex,
    &ptls_hd_aes128gcm_broadwell,
    NULL
};
static const ptls_hd_impl_t* ptls_hd_aes128gcm_impls_amd[] = {
    &ptls_hd_aes128gcm_zen4,
    &ptls_hd_aes128gcm_sapphirerapids,
    &ptls_hd_aes128gcm_tigerlake,
    &ptls_hd_aes128gcm_skylakex,
    &ptls_hd_aes128gcm_broadwell,
    NULL
};
static const ptls_hd_impl_t** ptls_hd_aes128gcm_impls = ptls_hd_aes128gcm_impls_intel;

static int ptls_hd_is_amd(void)
{
    unsigned int eax, ebx, ecx, edx;

    /* Vendor string "AuthenticAMD" */
    return __get_cpuid(0, &eax, &ebx, &ecx, &edx) && ebx == 0x68747541 && edx == 0x69746e65 && ecx == 0x444d4163;
}

static const ptls_hd_impl_t* ptls_hd_aes256gcm_impls[] = {
    &ptls_hd_aes256gcm_skylakex,
    &ptls_hd_aes256gcm_broadwell,
    NULL
};

/* AES-256-GCM: OpenSSL 3.5 is faster than the haberdashery AVX-512 code on
 * full-size packets, so only CPUs without AVX-512 use haberdashery. */
static const ptls_hd_impl_t* ptls_hd_aes256gcm_default(void)
{
    return ptls_hd_aes256gcm_skylakex.is_supported() ? NULL : ptls_hd_find(ptls_hd_aes256gcm_impls, "broadwell");
}
#else
#ifndef HWCAP_CPUID
#define HWCAP_CPUID (1 << 11)
#endif
/* The haberdashery check reads ID registers, which Linux emulates only with HWCAP_CPUID.
 * It is used for both algorithms: the aes256gcm check returns 1 on every CPU, although
 * the code needs SHA3. */
static int ptls_hd_neoversev2_is_supported(void)
{
    return (getauxval(AT_HWCAP) & HWCAP_CPUID) != 0 && haberdashery_aes128gcm_neoversev2_is_supported();
}

PTLS_HD_IMPL(aes128gcm, neoversev2, neoversev_2, ptls_hd_neoversev2_is_supported)
PTLS_HD_IMPL(aes256gcm, neoversev2, neoversev_2, ptls_hd_neoversev2_is_supported)

static const ptls_hd_impl_t* ptls_hd_aes128gcm_impls[] = { &ptls_hd_aes128gcm_neoversev2, NULL };
static const ptls_hd_impl_t* ptls_hd_aes256gcm_impls[] = { &ptls_hd_aes256gcm_neoversev2, NULL };

static const ptls_hd_impl_t* ptls_hd_aes256gcm_default(void)
{
    return ptls_hd_find(ptls_hd_aes256gcm_impls, NULL);
}
#endif

static const ptls_hd_impl_t* ptls_hd_aes128gcm_selected = NULL;
static const ptls_hd_impl_t* ptls_hd_aes256gcm_selected = NULL;

typedef struct st_ptls_hd_aead_context_t {
    ptls_aead_context_t super;
    const ptls_hd_impl_t* impl;
    uint8_t static_iv[PTLS_AESGCM_IV_SIZE];
    uint8_t state_buf[PTLS_HD_STATE_SIZE + PTLS_HD_STATE_ALIGN - 1];
} ptls_hd_aead_context_t;

static uint8_t* ptls_hd_state(ptls_hd_aead_context_t* ctx)
{
    return (uint8_t*)(((uintptr_t)ctx->state_buf + PTLS_HD_STATE_ALIGN - 1) & ~(uintptr_t)(PTLS_HD_STATE_ALIGN - 1));
}

/* Non-NULL pointers for empty inputs. */
static const uint8_t ptls_hd_empty[1] = { 0 };

static void ptls_hd_aead_dispose_crypto(ptls_aead_context_t* _ctx)
{
    ptls_hd_aead_context_t* ctx = (ptls_hd_aead_context_t*)_ctx;

    ptls_clear_memory(ctx->state_buf, sizeof(ctx->state_buf));
    ptls_clear_memory(ctx->static_iv, sizeof(ctx->static_iv));
}

static void ptls_hd_aead_get_iv(ptls_aead_context_t* _ctx, void* iv)
{
    ptls_hd_aead_context_t* ctx = (ptls_hd_aead_context_t*)_ctx;

    memcpy(iv, ctx->static_iv, sizeof(ctx->static_iv));
}

static void ptls_hd_aead_set_iv(ptls_aead_context_t* _ctx, const void* iv)
{
    ptls_hd_aead_context_t* ctx = (ptls_hd_aead_context_t*)_ctx;

    memcpy(ctx->static_iv, iv, sizeof(ctx->static_iv));
}

static void ptls_hd_aead_seal(ptls_hd_aead_context_t* ctx, uint8_t* output, const uint8_t* input, size_t inlen,
    uint64_t seq, const void* aad, size_t aadlen)
{
    uint8_t iv[PTLS_AESGCM_IV_SIZE];

    ptls_aead__build_iv(ctx->super.algo, iv, ctx->static_iv, seq);
    (void)ctx->impl->encrypt(ptls_hd_state(ctx), iv, (aad == NULL) ? ptls_hd_empty : (const uint8_t*)aad, aadlen,
        (input == NULL) ? ptls_hd_empty : input, output, inlen, output + inlen);
}

static void ptls_hd_aead_do_encrypt(ptls_aead_context_t* _ctx, void* output, const void* input, size_t inlen,
    uint64_t seq, const void* aad, size_t aadlen, ptls_aead_supplementary_encryption_t* supp)
{
    ptls_hd_aead_seal((ptls_hd_aead_context_t*)_ctx, (uint8_t*)output, (const uint8_t*)input, inlen, seq, aad, aadlen);

    if (supp != NULL) {
        ptls_cipher_init(supp->ctx, supp->input);
        memset(supp->output, 0, sizeof(supp->output));
        ptls_cipher_encrypt(supp->ctx, supp->output, supp->output, sizeof(supp->output));
    }
}

/* The contiguous API needs one buffer: gather into the output, then encrypt in place. */
static void ptls_hd_aead_do_encrypt_v(ptls_aead_context_t* _ctx, void* output, ptls_iovec_t* input, size_t incnt,
    uint64_t seq, const void* aad, size_t aadlen)
{
    uint8_t* p = (uint8_t*)output;

    for (size_t i = 0; i < incnt; i++) {
        if (input[i].len > 0 && p != input[i].base) {
            memmove(p, input[i].base, input[i].len);
        }
        p += input[i].len;
    }
    ptls_hd_aead_seal((ptls_hd_aead_context_t*)_ctx, (uint8_t*)output, (uint8_t*)output, p - (uint8_t*)output,
        seq, aad, aadlen);
}

static size_t ptls_hd_aead_do_decrypt(ptls_aead_context_t* _ctx, void* output, const void* input, size_t inlen,
    uint64_t seq, const void* aad, size_t aadlen)
{
    ptls_hd_aead_context_t* ctx = (ptls_hd_aead_context_t*)_ctx;
    uint8_t iv[PTLS_AESGCM_IV_SIZE];
    uint8_t no_output;
    size_t len;

    if (inlen < PTLS_AESGCM_TAG_SIZE) {
        return SIZE_MAX;
    }
    len = inlen - PTLS_AESGCM_TAG_SIZE;
    ptls_aead__build_iv(ctx->super.algo, iv, ctx->static_iv, seq);
    if (!ctx->impl->decrypt(ptls_hd_state(ctx), iv, (aad == NULL) ? ptls_hd_empty : (const uint8_t*)aad, aadlen,
        (const uint8_t*)input, len, (const uint8_t*)input + len, (len == 0) ? &no_output : (uint8_t*)output)) {
        return SIZE_MAX;
    }
    return len;
}

static int ptls_hd_aead_setup(ptls_aead_context_t* _ctx, const ptls_hd_impl_t* impl, const void* key, const void* iv)
{
    ptls_hd_aead_context_t* ctx = (ptls_hd_aead_context_t*)_ctx;

    if (impl == NULL) {
        return PTLS_ERROR_NOT_AVAILABLE;
    }
    ctx->impl = impl;
    if (!impl->init(ptls_hd_state(ctx), (const uint8_t*)key, ctx->super.algo->key_size)) {
        ptls_clear_memory(ctx->state_buf, sizeof(ctx->state_buf));
        return PTLS_ERROR_LIBRARY;
    }
    memcpy(ctx->static_iv, iv, sizeof(ctx->static_iv));

    ctx->super.dispose_crypto = ptls_hd_aead_dispose_crypto;
    ctx->super.do_get_iv = ptls_hd_aead_get_iv;
    ctx->super.do_set_iv = ptls_hd_aead_set_iv;
    ctx->super.do_encrypt_init = NULL;
    ctx->super.do_encrypt_update = NULL;
    ctx->super.do_encrypt_final = NULL;
    ctx->super.do_encrypt = ptls_hd_aead_do_encrypt;
    ctx->super.do_encrypt_v = ptls_hd_aead_do_encrypt_v;
    ctx->super.do_decrypt = ptls_hd_aead_do_decrypt;

    return 0;
}

static int ptls_hd_aes128gcm_setup_crypto(ptls_aead_context_t* ctx, int is_enc, const void* key, const void* iv)
{
    (void)is_enc;
    return ptls_hd_aead_setup(ctx, ptls_hd_aes128gcm_selected, key, iv);
}

static int ptls_hd_aes256gcm_setup_crypto(ptls_aead_context_t* ctx, int is_enc, const void* key, const void* iv)
{
    (void)is_enc;
    return ptls_hd_aead_setup(ctx, ptls_hd_aes256gcm_selected, key, iv);
}

struct st_ptls_aead_algorithm_t ptls_haberdashery_aes128gcm = {
    "AES128-GCM",
    PTLS_AESGCM_CONFIDENTIALITY_LIMIT,
    PTLS_AESGCM_INTEGRITY_LIMIT,
    NULL, /* ctr_cipher: set by ptls_haberdashery_init */
    NULL, /* ecb_cipher: set by ptls_haberdashery_init */
    PTLS_AES128_KEY_SIZE,
    PTLS_AESGCM_IV_SIZE,
    PTLS_AESGCM_TAG_SIZE,
    { PTLS_TLS12_AESGCM_FIXED_IV_SIZE, PTLS_TLS12_AESGCM_RECORD_IV_SIZE },
    0,
    0, /* the state is aligned inside the context */
    sizeof(ptls_hd_aead_context_t),
    ptls_hd_aes128gcm_setup_crypto
};

struct st_ptls_aead_algorithm_t ptls_haberdashery_aes256gcm = {
    "AES256-GCM",
    PTLS_AESGCM_CONFIDENTIALITY_LIMIT,
    PTLS_AESGCM_INTEGRITY_LIMIT,
    NULL,
    NULL,
    PTLS_AES256_KEY_SIZE,
    PTLS_AESGCM_IV_SIZE,
    PTLS_AESGCM_TAG_SIZE,
    { PTLS_TLS12_AESGCM_FIXED_IV_SIZE, PTLS_TLS12_AESGCM_RECORD_IV_SIZE },
    0,
    0,
    sizeof(ptls_hd_aead_context_t),
    ptls_hd_aes256gcm_setup_crypto
};

int ptls_haberdashery_init(ptls_cipher_algorithm_t* aes128ctr, ptls_cipher_algorithm_t* aes128ecb,
    ptls_cipher_algorithm_t* aes256ctr, ptls_cipher_algorithm_t* aes256ecb)
{
    int supported = 0;

    ptls_haberdashery_aes128gcm.ctr_cipher = aes128ctr;
    ptls_haberdashery_aes128gcm.ecb_cipher = aes128ecb;
    ptls_haberdashery_aes256gcm.ctr_cipher = aes256ctr;
    ptls_haberdashery_aes256gcm.ecb_cipher = aes256ecb;
#if defined(__x86_64__)
    ptls_hd_aes128gcm_impls = ptls_hd_is_amd() ? ptls_hd_aes128gcm_impls_amd : ptls_hd_aes128gcm_impls_intel;
#endif
    ptls_hd_aes128gcm_selected = ptls_hd_find(ptls_hd_aes128gcm_impls, NULL);
    ptls_hd_aes256gcm_selected = ptls_hd_aes256gcm_default();
    if (ptls_hd_aes128gcm_selected != NULL && aes128ctr != NULL) {
        supported |= PTLS_HABERDASHERY_AES128GCM;
    }
    if (ptls_hd_aes256gcm_selected != NULL && aes256ctr != NULL) {
        supported |= PTLS_HABERDASHERY_AES256GCM;
    }
    return supported;
}

int ptls_haberdashery_select(int algorithm, const char* impl_name)
{
    const ptls_hd_impl_t* impl;

    if (algorithm == PTLS_HABERDASHERY_AES128GCM) {
        if ((impl = ptls_hd_find(ptls_hd_aes128gcm_impls, impl_name)) != NULL) {
            ptls_hd_aes128gcm_selected = impl;
            return 0;
        }
    }
    else if (algorithm == PTLS_HABERDASHERY_AES256GCM) {
        if (impl_name == NULL) {
            ptls_hd_aes256gcm_selected = ptls_hd_aes256gcm_default();
            return 0;
        }
        if ((impl = ptls_hd_find(ptls_hd_aes256gcm_impls, impl_name)) != NULL) {
            ptls_hd_aes256gcm_selected = impl;
            return 0;
        }
    }
    return -1;
}

const char* ptls_haberdashery_impl_name(int algorithm)
{
    const ptls_hd_impl_t* impl = (algorithm == PTLS_HABERDASHERY_AES128GCM) ? ptls_hd_aes128gcm_selected :
        (algorithm == PTLS_HABERDASHERY_AES256GCM) ? ptls_hd_aes256gcm_selected : NULL;

    return (impl == NULL) ? NULL : impl->name;
}
