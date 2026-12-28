/*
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

#ifndef ALLOC_FAULT_H
#define ALLOC_FAULT_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Allocation fault injection, for test builds only.
 *
 * When picoquic is configured with -DENABLE_ALLOC_FAULT=ON, the picoquic-core,
 * picoquic-log and picohttp-core libraries are compiled with malloc, calloc and
 * realloc renamed to the picoquic_alloc_fault_* functions below. The test code
 * and the TLS libraries keep calling the system functions, so an injected
 * failure can only hit an allocation made by picoquic itself.
 *
 * A test prepares its context normally, arms the injection just before the
 * operation being tested, and disarms it just after:
 *
 *    picoquic_alloc_fault_arm(1);
 *    ... operation ...
 *    if (!picoquic_alloc_fault_disarm()) { the operation did not allocate: test error }
 *
 * Only one allocation fails. The next ones succeed, so the error handling code
 * can run. The state is global and not protected by a lock: do not arm the
 * injection while another thread is running picoquic code.
 */

/* Make the nth allocation from now fail. The next allocation is number 1. */
void picoquic_alloc_fault_arm(size_t nth);

/* Stop the injection. Return 1 if an allocation failed since the last call to
 * picoquic_alloc_fault_arm, 0 if not. */
int picoquic_alloc_fault_disarm(void);

/* Replacements of the system functions, called by the picoquic libraries. */
void* picoquic_alloc_fault_malloc(size_t size);
void* picoquic_alloc_fault_calloc(size_t count, size_t size);
void* picoquic_alloc_fault_realloc(void* ptr, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* ALLOC_FAULT_H */
