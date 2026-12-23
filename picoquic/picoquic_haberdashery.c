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

/* Registers the haberdashery AES-GCM cipher suites when the CPU has a
 * matching implementation. Built only with PICOQUIC_WITH_HABERDASHERY.
 * Loaded after the other providers, so these suites replace theirs; header
 * protection and the hash stay with the provider loaded before. */

#include "picoquic_picotls.h"
#include "picoquic.h"
#include "picoquic_utils.h"
#include "tls_api.h"
#include "picoquic_crypto_provider_api.h"
#include "ptls_haberdashery.h"

static struct st_ptls_cipher_suite_t picoquic_haberdashery_aes128gcmsha256 = {
    .id = PTLS_CIPHER_SUITE_AES_128_GCM_SHA256,
    .name = PTLS_CIPHER_SUITE_NAME_AES_128_GCM_SHA256,
    .aead = &ptls_haberdashery_aes128gcm,
    .hash = NULL /* from the suite registered before */
};

static struct st_ptls_cipher_suite_t picoquic_haberdashery_aes256gcmsha384 = {
    .id = PTLS_CIPHER_SUITE_AES_256_GCM_SHA384,
    .name = PTLS_CIPHER_SUITE_NAME_AES_256_GCM_SHA384,
    .aead = &ptls_haberdashery_aes256gcm,
    .hash = NULL
};

void picoquic_haberdashery_load(int unload)
{
    if (!unload) {
        ptls_cipher_suite_t* aes128 = (ptls_cipher_suite_t*)picoquic_get_cipher_suite_by_id_v(PTLS_CIPHER_SUITE_AES_128_GCM_SHA256);
        ptls_cipher_suite_t* aes256 = (ptls_cipher_suite_t*)picoquic_get_cipher_suite_by_id_v(PTLS_CIPHER_SUITE_AES_256_GCM_SHA384);
        int supported;

        if ((aes128 != NULL && aes128->aead == &ptls_haberdashery_aes128gcm) ||
            (aes256 != NULL && aes256->aead == &ptls_haberdashery_aes256gcm)) {
            return;
        }
        supported = ptls_haberdashery_init(
            (aes128 == NULL) ? NULL : aes128->aead->ctr_cipher, (aes128 == NULL) ? NULL : aes128->aead->ecb_cipher,
            (aes256 == NULL) ? NULL : aes256->aead->ctr_cipher, (aes256 == NULL) ? NULL : aes256->aead->ecb_cipher);
        if ((supported & PTLS_HABERDASHERY_AES128GCM) != 0) {
            picoquic_haberdashery_aes128gcmsha256.hash = aes128->hash;
            picoquic_register_ciphersuite(&picoquic_haberdashery_aes128gcmsha256);
        }
        if ((supported & PTLS_HABERDASHERY_AES256GCM) != 0) {
            picoquic_haberdashery_aes256gcmsha384.hash = aes256->hash;
            picoquic_register_ciphersuite(&picoquic_haberdashery_aes256gcmsha384);
        }
        DBG_PRINTF("haberdashery AES-128-GCM: %s, AES-256-GCM: %s",
            ((supported & PTLS_HABERDASHERY_AES128GCM) != 0) ? ptls_haberdashery_impl_name(PTLS_HABERDASHERY_AES128GCM) : "not used",
            ((supported & PTLS_HABERDASHERY_AES256GCM) != 0) ? ptls_haberdashery_impl_name(PTLS_HABERDASHERY_AES256GCM) : "not used");
    }
}

void picoquic_haberdashery_log_version(picoquic_cnx_t* cnx)
{
    ptls_cipher_suite_t* aes128 = (ptls_cipher_suite_t*)picoquic_get_cipher_suite_by_id_v(PTLS_CIPHER_SUITE_AES_128_GCM_SHA256);
    ptls_cipher_suite_t* aes256 = (ptls_cipher_suite_t*)picoquic_get_cipher_suite_by_id_v(PTLS_CIPHER_SUITE_AES_256_GCM_SHA384);

    picoquic_log_app_message(cnx, "haberdashery AES-128-GCM: %s, AES-256-GCM: %s",
        (aes128 != NULL && aes128->aead == &ptls_haberdashery_aes128gcm) ? ptls_haberdashery_impl_name(PTLS_HABERDASHERY_AES128GCM) : "not used",
        (aes256 != NULL && aes256->aead == &ptls_haberdashery_aes256gcm) ? ptls_haberdashery_impl_name(PTLS_HABERDASHERY_AES256GCM) : "not used");
}
