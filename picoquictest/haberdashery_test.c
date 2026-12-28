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

/* Tests of the haberdashery AES-GCM provider: every implementation this CPU
 * supports is compared with a reference AEAD, checked against the GCM test
 * vectors, and used in a QUIC connection. */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "picoquic.h"
#include "picoquic_internal.h"
#include "picoquic_utils.h"
#include "tls_api.h"
#include "picoquictest_internal.h"
#include "picoquic_picotls.h"
#include "picotls/minicrypto.h"
#include "picoquic_crypto_provider_api.h"
#include "ptls_haberdashery.h"

#define HD_TEST_LEN_MAX 2048

/* Reference AEADs: OpenSSL when available, as minicrypto is slow. */
#ifndef PTLS_WITHOUT_OPENSSL
extern ptls_aead_algorithm_t ptls_openssl_aes128gcm;
extern ptls_aead_algorithm_t ptls_openssl_aes256gcm;
#define HD_TEST_REF_AES128GCM ptls_openssl_aes128gcm
#define HD_TEST_REF_AES256GCM ptls_openssl_aes256gcm
#else
#define HD_TEST_REF_AES128GCM ptls_minicrypto_aes128gcm
#define HD_TEST_REF_AES256GCM ptls_minicrypto_aes256gcm
#endif

static const char* hd_test_impl_names[] = {
    "sapphirerapids", "zen4", "tigerlake", "skylakex", "broadwell", "neoversev2"
};

static uint64_t hd_test_rand_state = 0x9e3779b97f4a7c15ull;

static uint64_t hd_test_rand(void)
{
    hd_test_rand_state ^= hd_test_rand_state >> 12;
    hd_test_rand_state ^= hd_test_rand_state << 25;
    hd_test_rand_state ^= hd_test_rand_state >> 27;
    return hd_test_rand_state * 0x2545f4914f6cdd1dull;
}

static void hd_test_fill(uint8_t* bytes, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        bytes[i] = (uint8_t)hd_test_rand();
    }
}

typedef struct st_hd_test_buffers_t {
    uint8_t pt[HD_TEST_LEN_MAX];
    uint8_t aad[64];
    uint8_t ct_ref[HD_TEST_LEN_MAX + PTLS_AESGCM_TAG_SIZE];
    uint8_t ct_hd[HD_TEST_LEN_MAX + PTLS_AESGCM_TAG_SIZE];
    uint8_t work[HD_TEST_LEN_MAX + PTLS_AESGCM_TAG_SIZE + 1];
} hd_test_buffers_t;

/* One message: same output as the reference, both directions, in place,
 * gathered input, and rejection of any altered byte. */
static int hd_test_message(ptls_aead_context_t* enc, ptls_aead_context_t* dec, ptls_aead_context_t* enc_ref,
    ptls_aead_context_t* dec_ref, hd_test_buffers_t* b, size_t len, size_t aad_len, uint64_t seq)
{
    size_t ct_len = len + PTLS_AESGCM_TAG_SIZE;
    ptls_iovec_t vec[3];
    size_t cut1 = (len == 0) ? 0 : (size_t)(hd_test_rand() % (len + 1));
    size_t cut2 = (len == 0) ? 0 : cut1 + (size_t)(hd_test_rand() % (len - cut1 + 1));
    size_t flip;
    int ret = 0;

    hd_test_fill(b->pt, len);
    hd_test_fill(b->aad, aad_len);

    if (ptls_aead_encrypt(enc_ref, b->ct_ref, b->pt, len, seq, b->aad, aad_len) != ct_len ||
        ptls_aead_encrypt(enc, b->ct_hd, b->pt, len, seq, b->aad, aad_len) != ct_len ||
        memcmp(b->ct_ref, b->ct_hd, ct_len) != 0) {
        DBG_PRINTF("Encrypt differs, len %zu, aad %zu", len, aad_len);
        ret = -1;
    }
    else if (ptls_aead_decrypt(dec, b->work, b->ct_ref, ct_len, seq, b->aad, aad_len) != len ||
        memcmp(b->work, b->pt, len) != 0 ||
        ptls_aead_decrypt(dec_ref, b->work, b->ct_hd, ct_len, seq, b->aad, aad_len) != len ||
        memcmp(b->work, b->pt, len) != 0) {
        DBG_PRINTF("Decrypt fails, len %zu, aad %zu", len, aad_len);
        ret = -1;
    }
    else {
        uint8_t* odd = b->work + 1;

        memcpy(odd, b->pt, len);
        if (ptls_aead_encrypt(enc, odd, odd, len, seq, b->aad, aad_len) != ct_len ||
            memcmp(odd, b->ct_ref, ct_len) != 0 ||
            ptls_aead_decrypt(dec, odd, odd, ct_len, seq, b->aad, aad_len) != len ||
            memcmp(odd, b->pt, len) != 0) {
            DBG_PRINTF("In place at an odd address fails, len %zu, aad %zu", len, aad_len);
            ret = -1;
        }
    }

    if (ret == 0) {
        vec[0] = ptls_iovec_init(b->pt, cut1);
        vec[1] = ptls_iovec_init(b->pt + cut1, cut2 - cut1);
        vec[2] = ptls_iovec_init(b->pt + cut2, len - cut2);
        ptls_aead_encrypt_v(enc, b->work, vec, 3, seq, b->aad, aad_len);
        if (memcmp(b->work, b->ct_ref, ct_len) != 0) {
            DBG_PRINTF("Gathered encrypt differs, len %zu, cuts %zu %zu", len, cut1, cut2);
            ret = -1;
        }
    }

    if (ret == 0) {
        flip = (size_t)(hd_test_rand() % ct_len);
        b->ct_hd[flip] ^= (uint8_t)(1 << (hd_test_rand() % 8));
        if (ptls_aead_decrypt(dec, b->work, b->ct_hd, ct_len, seq, b->aad, aad_len) != SIZE_MAX) {
            DBG_PRINTF("Altered byte %zu accepted, len %zu", flip, len);
            ret = -1;
        }
        else if (ptls_aead_decrypt(dec, b->work, b->ct_ref, ct_len, seq + 1, b->aad, aad_len) != SIZE_MAX) {
            DBG_PRINTF("Wrong sequence accepted, len %zu", len);
            ret = -1;
        }
        else if (aad_len > 0) {
            b->aad[hd_test_rand() % aad_len] ^= 0x80;
            if (ptls_aead_decrypt(dec, b->work, b->ct_ref, ct_len, seq, b->aad, aad_len) != SIZE_MAX) {
                DBG_PRINTF("Altered aad accepted, len %zu", len);
                ret = -1;
            }
        }
    }

    return ret;
}

/* IV calls used by multipath, header protection through the supplementary
 * encryption, and too short input. */
static int hd_test_context_calls(ptls_aead_context_t* enc, ptls_aead_context_t* dec, ptls_aead_context_t* enc_ref,
    ptls_aead_algorithm_t* algo, ptls_aead_algorithm_t* ref, hd_test_buffers_t* b, const uint8_t* iv)
{
    uint8_t iv_read[PTLS_AESGCM_IV_SIZE];
    uint8_t path_id[4] = { 0, 0, 0, 7 };
    uint8_t hp_key[PTLS_AES256_KEY_SIZE];
    ptls_cipher_context_t* hp = NULL;
    ptls_cipher_context_t* hp_ref = NULL;
    ptls_aead_supplementary_encryption_t supp;
    ptls_aead_supplementary_encryption_t supp_ref;
    size_t len = 1200;
    int ret = 0;

    ptls_aead_get_iv(enc, iv_read);
    if (memcmp(iv_read, iv, sizeof(iv_read)) != 0) {
        DBG_PRINTF("%s", "get_iv differs");
        ret = -1;
    }

    if (ret == 0) {
        hd_test_fill(b->pt, len);
        ptls_aead_xor_iv(enc, path_id, sizeof(path_id));
        ptls_aead_xor_iv(enc_ref, path_id, sizeof(path_id));
        (void)ptls_aead_encrypt(enc, b->ct_hd, b->pt, len, 17, NULL, 0);
        (void)ptls_aead_encrypt(enc_ref, b->ct_ref, b->pt, len, 17, NULL, 0);
        ptls_aead_xor_iv(enc, path_id, sizeof(path_id));
        ptls_aead_xor_iv(enc_ref, path_id, sizeof(path_id));
        ptls_aead_get_iv(enc, iv_read);
        if (memcmp(b->ct_hd, b->ct_ref, len + PTLS_AESGCM_TAG_SIZE) != 0 || memcmp(iv_read, iv, sizeof(iv_read)) != 0) {
            DBG_PRINTF("%s", "xor_iv fails");
            ret = -1;
        }
    }

    if (ret == 0) {
        hd_test_fill(hp_key, sizeof(hp_key));
        if ((hp = ptls_cipher_new(algo->ctr_cipher, 1, hp_key)) == NULL ||
            (hp_ref = ptls_cipher_new(ref->ctr_cipher, 1, hp_key)) == NULL) {
            DBG_PRINTF("%s", "Cannot create the header protection ciphers");
            ret = -1;
        }
        else {
            supp.ctx = hp;
            supp.input = b->ct_hd + 4;
            supp_ref.ctx = hp_ref;
            supp_ref.input = b->ct_ref + 4;
            ptls_aead_encrypt_s(enc, b->ct_hd, b->pt, len, 3, NULL, 0, &supp);
            ptls_aead_encrypt_s(enc_ref, b->ct_ref, b->pt, len, 3, NULL, 0, &supp_ref);
            if (memcmp(b->ct_hd, b->ct_ref, len + PTLS_AESGCM_TAG_SIZE) != 0 ||
                memcmp(supp.output, supp_ref.output, sizeof(supp.output)) != 0) {
                DBG_PRINTF("%s", "Supplementary encryption differs");
                ret = -1;
            }
        }
    }

    if (ret == 0 && ptls_aead_decrypt(dec, b->work, b->ct_ref, PTLS_AESGCM_TAG_SIZE - 1, 0, NULL, 0) != SIZE_MAX) {
        DBG_PRINTF("%s", "Short input accepted");
        ret = -1;
    }

    if (hp != NULL) {
        ptls_cipher_free(hp);
    }
    if (hp_ref != NULL) {
        ptls_cipher_free(hp_ref);
    }
    return ret;
}

static int hd_test_compare(ptls_aead_algorithm_t* algo, ptls_aead_algorithm_t* ref)
{
    static const size_t lengths[] = {
        0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 95, 96, 97, 127, 128, 129, 191, 192, 255, 256, 257,
        383, 384, 511, 512, 513, 1023, 1024, 1199, 1200, 1350, 1452, 1500, 2047, 2048 };
    static const size_t aad_lengths[] = { 0, 1, 12, 13, 16, 20, 21, 33, 64 };
    static const uint64_t seqs[] = { 0, 1, 0xffffffffull, 0x3fffffffffffffffull };
    hd_test_buffers_t* b = (hd_test_buffers_t*)malloc(sizeof(hd_test_buffers_t));
    uint8_t key[PTLS_AES256_KEY_SIZE];
    uint8_t iv[PTLS_AESGCM_IV_SIZE];
    int ret = (b == NULL) ? -1 : 0;

    for (int k = 0; ret == 0 && k < 4; k++) {
        ptls_aead_context_t* enc = NULL;
        ptls_aead_context_t* dec = NULL;
        ptls_aead_context_t* enc_ref = NULL;
        ptls_aead_context_t* dec_ref = NULL;

        hd_test_fill(key, sizeof(key));
        hd_test_fill(iv, sizeof(iv));
        if ((enc = ptls_aead_new_direct(algo, 1, key, iv)) == NULL ||
            (dec = ptls_aead_new_direct(algo, 0, key, iv)) == NULL ||
            (enc_ref = ptls_aead_new_direct(ref, 1, key, iv)) == NULL ||
            (dec_ref = ptls_aead_new_direct(ref, 0, key, iv)) == NULL) {
            DBG_PRINTF("%s", "Cannot create the AEAD contexts");
            ret = -1;
        }
        for (size_t i = 0; ret == 0 && i < sizeof(lengths) / sizeof(lengths[0]); i++) {
            for (size_t j = 0; ret == 0 && j < sizeof(aad_lengths) / sizeof(aad_lengths[0]); j++) {
                uint64_t seq = ((i + j) < 4) ? seqs[i + j] : (hd_test_rand() >> 2);
                ret = hd_test_message(enc, dec, enc_ref, dec_ref, b, lengths[i], aad_lengths[j], seq);
            }
        }
        for (int r = 0; ret == 0 && r < 200; r++) {
            ret = hd_test_message(enc, dec, enc_ref, dec_ref, b, (size_t)(hd_test_rand() % (HD_TEST_LEN_MAX + 1)),
                (size_t)(hd_test_rand() % 65), hd_test_rand() >> 2);
        }
        if (ret == 0) {
            ret = hd_test_context_calls(enc, dec, enc_ref, algo, ref, b, iv);
        }
        if (enc != NULL) {
            ptls_aead_free(enc);
        }
        if (dec != NULL) {
            ptls_aead_free(dec);
        }
        if (enc_ref != NULL) {
            ptls_aead_free(enc_ref);
        }
        if (dec_ref != NULL) {
            ptls_aead_free(dec_ref);
        }
    }

    free(b);
    return ret;
}

/* GCM specification test cases 4 (AES-128) and 16 (AES-256). */
static int hd_test_vector(ptls_aead_algorithm_t* algo)
{
    static const uint8_t key[32] = {
        0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
        0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08 };
    static const uint8_t iv[12] = { 0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88 };
    static const uint8_t pt[60] = {
        0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5, 0xa5, 0x59, 0x09, 0xc5, 0xaf, 0xf5, 0x26, 0x9a,
        0x86, 0xa7, 0xa9, 0x53, 0x15, 0x34, 0xf7, 0xda, 0x2e, 0x4c, 0x30, 0x3d, 0x8a, 0x31, 0x8a, 0x72,
        0x1c, 0x3c, 0x0c, 0x95, 0x95, 0x68, 0x09, 0x53, 0x2f, 0xcf, 0x0e, 0x24, 0x49, 0xa6, 0xb5, 0x25,
        0xb1, 0x6a, 0xed, 0xf5, 0xaa, 0x0d, 0xe6, 0x57, 0xba, 0x63, 0x7b, 0x39 };
    static const uint8_t aad[20] = {
        0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef, 0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
        0xab, 0xad, 0xda, 0xd2 };
    static const uint8_t ct128[76] = {
        0x42, 0x83, 0x1e, 0xc2, 0x21, 0x77, 0x74, 0x24, 0x4b, 0x72, 0x21, 0xb7, 0x84, 0xd0, 0xd4, 0x9c,
        0xe3, 0xaa, 0x21, 0x2f, 0x2c, 0x02, 0xa4, 0xe0, 0x35, 0xc1, 0x7e, 0x23, 0x29, 0xac, 0xa1, 0x2e,
        0x21, 0xd5, 0x14, 0xb2, 0x54, 0x66, 0x93, 0x1c, 0x7d, 0x8f, 0x6a, 0x5a, 0xac, 0x84, 0xaa, 0x05,
        0x1b, 0xa3, 0x0b, 0x39, 0x6a, 0x0a, 0xac, 0x97, 0x3d, 0x58, 0xe0, 0x91,
        0x5b, 0xc9, 0x4f, 0xbc, 0x32, 0x21, 0xa5, 0xdb, 0x94, 0xfa, 0xe9, 0x5a, 0xe7, 0x12, 0x1a, 0x47 };
    static const uint8_t ct256[76] = {
        0x52, 0x2d, 0xc1, 0xf0, 0x99, 0x56, 0x7d, 0x07, 0xf4, 0x7f, 0x37, 0xa3, 0x2a, 0x84, 0x42, 0x7d,
        0x64, 0x3a, 0x8c, 0xdc, 0xbf, 0xe5, 0xc0, 0xc9, 0x75, 0x98, 0xa2, 0xbd, 0x25, 0x55, 0xd1, 0xaa,
        0x8c, 0xb0, 0x8e, 0x48, 0x59, 0x0d, 0xbb, 0x3d, 0xa7, 0xb0, 0x8b, 0x10, 0x56, 0x82, 0x88, 0x38,
        0xc5, 0xf6, 0x1e, 0x63, 0x93, 0xba, 0x7a, 0x0a, 0xbc, 0xc9, 0xf6, 0x62,
        0x76, 0xfc, 0x6e, 0xce, 0x0f, 0x4e, 0x17, 0x68, 0xcd, 0xdf, 0x88, 0x53, 0xbb, 0x2d, 0x55, 0x1b };
    const uint8_t* expected = (algo->key_size == PTLS_AES128_KEY_SIZE) ? ct128 : ct256;
    uint8_t out[sizeof(ct128)];
    uint8_t back[sizeof(pt)];
    ptls_aead_context_t* enc = ptls_aead_new_direct(algo, 1, key, iv);
    ptls_aead_context_t* dec = ptls_aead_new_direct(algo, 0, key, iv);
    int ret = 0;

    if (enc == NULL || dec == NULL) {
        ret = -1;
    }
    else if (ptls_aead_encrypt(enc, out, pt, sizeof(pt), 0, aad, sizeof(aad)) != sizeof(out) ||
        memcmp(out, expected, sizeof(out)) != 0 ||
        ptls_aead_decrypt(dec, back, expected, sizeof(out), 0, aad, sizeof(aad)) != sizeof(pt) ||
        memcmp(back, pt, sizeof(pt)) != 0) {
        DBG_PRINTF("Test vector fails for %s", algo->name);
        ret = -1;
    }
    if (enc != NULL) {
        ptls_aead_free(enc);
    }
    if (dec != NULL) {
        ptls_aead_free(dec);
    }
    return ret;
}

/* Runs the test on each implementation this CPU supports, then restores the default choice. */
static int hd_test_each_impl(int (*test_fn)(ptls_aead_algorithm_t* algo, ptls_aead_algorithm_t* ref), int* nb_tested)
{
    static const int algorithms[2] = { PTLS_HABERDASHERY_AES128GCM, PTLS_HABERDASHERY_AES256GCM };
    ptls_aead_algorithm_t* algos[2] = { &ptls_haberdashery_aes128gcm, &ptls_haberdashery_aes256gcm };
    ptls_aead_algorithm_t* refs[2] = { &HD_TEST_REF_AES128GCM, &HD_TEST_REF_AES256GCM };
    int ret = 0;

    picoquic_tls_api_reset(0);
    *nb_tested = 0;
    for (int a = 0; ret == 0 && a < 2; a++) {
        for (size_t i = 0; ret == 0 && i < sizeof(hd_test_impl_names) / sizeof(hd_test_impl_names[0]); i++) {
            if (ptls_haberdashery_select(algorithms[a], hd_test_impl_names[i]) == 0) {
                if ((ret = test_fn(algos[a], refs[a])) != 0) {
                    DBG_PRINTF("%s fails with implementation %s", algos[a]->name, hd_test_impl_names[i]);
                }
                (*nb_tested)++;
            }
        }
        (void)ptls_haberdashery_select(algorithms[a], NULL);
    }
    return ret;
}

static int hd_test_vector_fn(ptls_aead_algorithm_t* algo, ptls_aead_algorithm_t* ref)
{
    (void)ref;
    return hd_test_vector(algo);
}

int haberdashery_aead_test(void)
{
    int nb_tested = 0;
    int ret = hd_test_each_impl(hd_test_compare, &nb_tested);

    if (ret == 0) {
        DBG_PRINTF("Compared %d haberdashery implementations with the reference", nb_tested);
    }
    return ret;
}

int haberdashery_vector_test(void)
{
    int nb_tested = 0;

    return hd_test_each_impl(hd_test_vector_fn, &nb_tested);
}

/* The provider replaces the AES-GCM suites only if the CPU is supported, and not
 * when TLS_API_INIT_FLAGS_NO_HABERDASHERY is set. */
int haberdashery_provider_test(void)
{
    ptls_cipher_suite_t* aes128;
    ptls_cipher_suite_t* aes256;
    int expect128;
    int expect256;
    int ret = 0;

    picoquic_tls_api_reset(0);
    expect128 = (ptls_haberdashery_impl_name(PTLS_HABERDASHERY_AES128GCM) != NULL);
    expect256 = (ptls_haberdashery_impl_name(PTLS_HABERDASHERY_AES256GCM) != NULL);
    aes128 = (ptls_cipher_suite_t*)picoquic_get_cipher_suite_by_id_v(PTLS_CIPHER_SUITE_AES_128_GCM_SHA256);
    aes256 = (ptls_cipher_suite_t*)picoquic_get_cipher_suite_by_id_v(PTLS_CIPHER_SUITE_AES_256_GCM_SHA384);
    if (aes128 == NULL || aes256 == NULL ||
        (aes128->aead == &ptls_haberdashery_aes128gcm) != expect128 ||
        (aes256->aead == &ptls_haberdashery_aes256gcm) != expect256) {
        DBG_PRINTF("%s", "Wrong AES-GCM suites with haberdashery loaded");
        ret = -1;
    }
    else if ((expect128 && (aes128->hash == NULL || aes128->aead->ctr_cipher == NULL || aes128->aead->ecb_cipher == NULL)) ||
        (expect256 && (aes256->hash == NULL || aes256->aead->ctr_cipher == NULL || aes256->aead->ecb_cipher == NULL))) {
        DBG_PRINTF("%s", "haberdashery suites miss the hash or the AES ciphers");
        ret = -1;
    }

    if (ret == 0) {
        picoquic_tls_api_reset(TLS_API_INIT_FLAGS_NO_HABERDASHERY);
        aes128 = (ptls_cipher_suite_t*)picoquic_get_cipher_suite_by_id_v(PTLS_CIPHER_SUITE_AES_128_GCM_SHA256);
        aes256 = (ptls_cipher_suite_t*)picoquic_get_cipher_suite_by_id_v(PTLS_CIPHER_SUITE_AES_256_GCM_SHA384);
        if (aes128 == NULL || aes256 == NULL ||
            aes128->aead == &ptls_haberdashery_aes128gcm || aes256->aead == &ptls_haberdashery_aes256gcm) {
            DBG_PRINTF("%s", "haberdashery suites present although disabled");
            ret = -1;
        }
    }

    picoquic_tls_api_reset(0);
    return ret;
}

static test_api_stream_desc_t hd_test_scenario[] = {
    { 4, 0, 257, 100000 },
    { 8, 0, 531, 20000 }
};

static int hd_test_cnx(int cipher_suite_id, ptls_aead_algorithm_t* algo)
{
    uint64_t simulated_time = 0;
    picoquic_test_tls_api_ctx_t* test_ctx = NULL;
    int ret;

#ifdef PTLS_WITHOUT_OPENSSL
    int use_ecdsa = 1; /* minicrypto loads only the ECDSA test key */
#else
    int use_ecdsa = 0;
#endif

    picoquic_tls_api_reset(0);
    ret = tls_api_init_ctx_ex2(&test_ctx, PICOQUIC_INTERNAL_TEST_VERSION_1, PICOQUIC_TEST_SNI, PICOQUIC_TEST_ALPN,
        &simulated_time, NULL, NULL, 0, 1, 0, NULL, 8, 0, 0, use_ecdsa);
    if (ret == 0 && test_ctx == NULL) {
        ret = -1;
    }
    if (ret == 0) {
        ret = picoquic_set_cipher_suite(test_ctx->qclient, cipher_suite_id);
#ifdef PTLS_WITHOUT_OPENSSL
        /* minicrypto has no certificate verifier */
        picoquic_set_null_verifier(test_ctx->qclient);
#endif
    }
    if (ret == 0) {
        ret = tls_api_one_scenario_body(test_ctx, &simulated_time, hd_test_scenario, sizeof(hd_test_scenario),
            0, 0, 0, 0, 1000000);
    }
    if (ret == 0) {
        ptls_aead_context_t* client_enc = (ptls_aead_context_t*)test_ctx->cnx_client->crypto_context[picoquic_epoch_1rtt].aead_encrypt;
        ptls_aead_context_t* server_enc = (ptls_aead_context_t*)test_ctx->cnx_server->crypto_context[picoquic_epoch_1rtt].aead_encrypt;

        if (client_enc == NULL || server_enc == NULL || client_enc->algo != algo || server_enc->algo != algo) {
            DBG_PRINTF("1-RTT keys do not use haberdashery %s", algo->name);
            ret = -1;
        }
    }
    if (test_ctx != NULL) {
        tls_api_delete_ctx(test_ctx);
    }
    return ret;
}

int haberdashery_cnx_test(void)
{
    int ret = 0;

    picoquic_tls_api_reset(0);
    if (ptls_haberdashery_impl_name(PTLS_HABERDASHERY_AES128GCM) == NULL) {
        DBG_PRINTF("%s", "No haberdashery AES-128-GCM on this CPU, connection not tested.");
    }
    else {
        ret = hd_test_cnx(PTLS_CIPHER_SUITE_AES_128_GCM_SHA256, &ptls_haberdashery_aes128gcm);
    }
    if (ret == 0 && ptls_haberdashery_impl_name(PTLS_HABERDASHERY_AES256GCM) != NULL) {
        ret = hd_test_cnx(PTLS_CIPHER_SUITE_AES_256_GCM_SHA384, &ptls_haberdashery_aes256gcm);
    }
    picoquic_tls_api_reset(0);
    return ret;
}
