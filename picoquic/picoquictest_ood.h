/*
* Author: Christian Huitema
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

#ifndef PICOQUICTEST_OOD_H
#define PICOQUICTEST_OOD_H

#include "picoquic_utils.h"

#ifdef __cplusplus
extern "C" {
#endif

    /* Hold back one packet out of "packets_between_reorders", drawn at random, for "reorder_delay" microseconds. */
    int reorder_aqm_configure(picoquictest_sim_link_t* link, uint64_t packets_between_reorders, uint64_t reorder_delay);
    /* Serve the packets of at most "short_packet_max" bytes before the others. */
    int short_first_aqm_configure(picoquictest_sim_link_t* link, size_t short_packet_max);
    /* Number of packets that passed at least one packet submitted before them. The link must use one of these two AQMs. */
    uint64_t ood_aqm_packets_reordered(picoquictest_sim_link_t* link);

#ifdef __cplusplus
}
#endif

#endif /* PICOQUICTEST_OOD_H */
