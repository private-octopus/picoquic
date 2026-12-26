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

/* This file is part of picoquic-core when ENABLE_ALLOC_FAULT is ON. It must call
 * the system allocator, so it is compiled without the renaming of malloc, calloc
 * and realloc that is applied to the other files of the library. */
#undef malloc
#undef calloc
#undef realloc

#include <stdlib.h>
#include "alloc_fault.h"

/* Number of allocations until the one that fails, or 0 if the injection is off. */
static size_t alloc_fault_countdown = 0;
static int alloc_fault_injected = 0;

void picoquic_alloc_fault_arm(size_t nth)
{
    alloc_fault_injected = 0;
    alloc_fault_countdown = nth;
}

int picoquic_alloc_fault_disarm(void)
{
    alloc_fault_countdown = 0;
    return alloc_fault_injected;
}

static int alloc_fault_is_due(void)
{
    int is_due = 0;

    if (alloc_fault_countdown > 0) {
        alloc_fault_countdown--;
        if (alloc_fault_countdown == 0) {
            alloc_fault_injected = 1;
            is_due = 1;
        }
    }

    return is_due;
}

void* picoquic_alloc_fault_malloc(size_t size)
{
    return (alloc_fault_is_due()) ? NULL : malloc(size);
}

void* picoquic_alloc_fault_calloc(size_t count, size_t size)
{
    return (alloc_fault_is_due()) ? NULL : calloc(count, size);
}

/* As with the system function, the original block is still valid after a failure. */
void* picoquic_alloc_fault_realloc(void* ptr, size_t size)
{
    return (alloc_fault_is_due()) ? NULL : realloc(ptr, size);
}
