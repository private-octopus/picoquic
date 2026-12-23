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

#ifndef PTLS_HABERDASHERY_H
#define PTLS_HABERDASHERY_H

#include "picotls.h"

#ifdef __cplusplus
extern "C" {
#endif

/* AES-GCM AEAD algorithms backed by haberdashery. They are usable only after
 * ptls_haberdashery_init() reports them supported on this CPU. */
extern struct st_ptls_aead_algorithm_t ptls_haberdashery_aes128gcm;
extern struct st_ptls_aead_algorithm_t ptls_haberdashery_aes256gcm;

/* Selects the default haberdashery implementation for this CPU and sets the AES-CTR and
 * AES-ECB ciphers the AEADs expose for header protection and CID encryption.
 * Returns a bit mask: 1 if AES-128-GCM is supported, 2 if AES-256-GCM is. */
int ptls_haberdashery_init(ptls_cipher_algorithm_t* aes128ctr, ptls_cipher_algorithm_t* aes128ecb,
    ptls_cipher_algorithm_t* aes256ctr, ptls_cipher_algorithm_t* aes256ecb);

#define PTLS_HABERDASHERY_AES128GCM 1
#define PTLS_HABERDASHERY_AES256GCM 2

/* Selects the implementation named e.g. "zen4" or "broadwell" for new contexts, or the default
 * choice if impl_name is NULL. Returns 0, or -1 if unknown or not supported by this CPU.
 * Not thread safe: call it before contexts are created, as ptls_haberdashery_init(). */
int ptls_haberdashery_select(int algorithm, const char* impl_name);

/* Name of the implementation selected for the algorithm, or NULL if none. */
const char* ptls_haberdashery_impl_name(int algorithm);

#ifdef __cplusplus
}
#endif

#endif /* PTLS_HABERDASHERY_H */
