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

/* Simulation of out of order delivery, using the AQM API of the simulated link:
 *
 * - Reorder: simulates the spreading of packets over paths of different length, as in
 *   equal cost multipath. Packets drawn at random are held in a queue for a set delay
 *   before they are pushed to the link. The other packets are pushed immediately.
 * - Short first: simulates routers that favor short messages. There are two queues, one
 *   for the short packets and one for the others. The short packet queue is always
 *   served first. All packets are dropped if the queues are full.
 */

#include "picoquic_internal.h"
#include "picoquic_utils.h"
#include <stdlib.h>
#include <string.h>
#include "picoquictest_dualq.h"
#include "picoquictest_ood.h"

/* Start of the state of both AQMs */
typedef struct st_ood_state_t {
    struct st_picoquictest_aqm_t super;
    uint64_t packets_reordered; /* Packets that passed at least one packet submitted before them */
} ood_state_t;

typedef struct st_reorder_state_t {
    ood_state_t ood;
    uint64_t packets_between_reorders;
    uint64_t reorder_delay;
    dualq_queue_t held; /* Packets not yet pushed. The arrival time is set to the time at which to push */
} reorder_state_t;

typedef struct st_short_first_state_t {
    ood_state_t ood;
    size_t short_packet_max;
    dualq_queue_t short_queue;
    dualq_queue_t long_queue;
} short_first_state_t;

/* Push a packet to the link. If the link was suspended, submit just keeps the packet until it resumes. */
static void ood_push(picoquictest_sim_link_t* link, picoquictest_sim_packet_t* packet, uint64_t current_time, int should_drop)
{
    packet->next_packet = NULL;
    if (link->is_suspended) {
        picoquictest_sim_link_submit(link, packet, current_time);
    }
    else {
        picoquictest_sim_link_enqueue(link, packet, current_time, should_drop);
    }
}

static void ood_release_queue(dualq_queue_t* queue, picoquictest_sim_link_t* link)
{
    picoquictest_sim_packet_t* packet;

    while ((packet = dualq_dequeue_queue(queue)) != NULL) {
        picoquictest_sim_link_enqueue(link, packet, 0, 1);
    }
}

/* Install the new AQM on the link, instead of the previous one if any. */
static void ood_install(picoquictest_sim_link_t* link, picoquictest_aqm_t* aqm)
{
    if (link->aqm_state != NULL) {
        link->aqm_state->release(link->aqm_state, link);
    }
    link->aqm_state = aqm;
}

uint64_t ood_aqm_packets_reordered(picoquictest_sim_link_t* link)
{
    return (link->aqm_state == NULL) ? 0 : ((ood_state_t*)link->aqm_state)->packets_reordered;
}

/* Reorder AQM */

/* Without AQM, the link drops the packets that arrive when the queue is full: do the same here. */
static void reorder_push(picoquictest_sim_link_t* link, picoquictest_sim_packet_t* packet, uint64_t current_time)
{
    int should_drop = (link->queue_delay_max > 0 &&
        picoquictest_sim_link_queue_delay(link, current_time) >= link->queue_delay_max);

    ood_push(link, packet, current_time, should_drop);
}

static int reorder_has_pending(picoquictest_aqm_t* self)
{
    return (((reorder_state_t*)self)->held.queue_first != NULL);
}

/* Only called if there are packets pending */
static uint64_t reorder_next_admission(picoquictest_aqm_t* self, picoquictest_sim_link_t* UNUSED(link), uint64_t current_time)
{
    uint64_t push_time = ((reorder_state_t*)self)->held.queue_first->arrival_time;
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(link);
#endif
    return (push_time < current_time) ? current_time : push_time;
}

static void reorder_admit_pending(picoquictest_aqm_t* self, picoquictest_sim_link_t* link, uint64_t current_time)
{
    reorder_state_t* reorder = (reorder_state_t*)self;

    while (reorder->held.queue_first != NULL && reorder->held.queue_first->arrival_time <= current_time) {
        reorder_push(link, dualq_dequeue_queue(&reorder->held), current_time);
    }
}

static void reorder_submit(picoquictest_aqm_t* self, picoquictest_sim_link_t* link,
    picoquictest_sim_packet_t* packet, uint64_t current_time)
{
    reorder_state_t* reorder = (reorder_state_t*)self;

    reorder_admit_pending(self, link, current_time);

    if (reorder->packets_between_reorders > 0 &&
        picoquic_test_uniform_random(&link->jitter_seed, reorder->packets_between_reorders) == 0) {
        packet->arrival_time = current_time + reorder->reorder_delay;
        dualq_enqueue_queue(&reorder->held, packet);
    }
    else {
        if (reorder->held.queue_first != NULL) {
            reorder->ood.packets_reordered++;
        }
        reorder_push(link, packet, current_time);
    }
}

static void reorder_release(picoquictest_aqm_t* self, picoquictest_sim_link_t* link)
{
    ood_release_queue(&((reorder_state_t*)self)->held, link);
    free(self);
    link->aqm_state = NULL;
}

int reorder_aqm_configure(picoquictest_sim_link_t* link, uint64_t packets_between_reorders, uint64_t reorder_delay)
{
    int ret = 0;
    reorder_state_t* reorder = (reorder_state_t*)malloc(sizeof(reorder_state_t));

    if (reorder == NULL) {
        ret = PICOQUIC_ERROR_MEMORY;
    }
    else {
        memset(reorder, 0, sizeof(reorder_state_t));
        reorder->ood.super.submit = reorder_submit;
        reorder->ood.super.reset = reorder_admit_pending;
        reorder->ood.super.release = reorder_release;
        reorder->ood.super.has_pending = reorder_has_pending;
        reorder->ood.super.admit_pending = reorder_admit_pending;
        reorder->ood.super.next_admission = reorder_next_admission;
        reorder->packets_between_reorders = packets_between_reorders;
        reorder->reorder_delay = reorder_delay;
        ood_install(link, &reorder->ood.super);
    }
    return ret;
}

/* Short first AQM */

static int short_first_has_pending(picoquictest_aqm_t* self)
{
    short_first_state_t* short_first = (short_first_state_t*)self;

    return (short_first->short_queue.queue_first != NULL || short_first->long_queue.queue_first != NULL);
}

/* The next packet is pushed when the link is free */
static uint64_t short_first_next_admission(picoquictest_aqm_t* UNUSED(self), picoquictest_sim_link_t* link, uint64_t current_time)
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(self);
#endif
    return (link->queue_time < current_time) ? current_time : link->queue_time;
}

static void short_first_admit_pending(picoquictest_aqm_t* self, picoquictest_sim_link_t* link, uint64_t current_time)
{
    short_first_state_t* short_first = (short_first_state_t*)self;

    while (link->queue_time <= current_time && short_first_has_pending(self)) {
        picoquictest_sim_packet_t* packet = dualq_dequeue_queue(&short_first->short_queue);

        if (packet == NULL) {
            packet = dualq_dequeue_queue(&short_first->long_queue);
        }
        ood_push(link, packet, current_time, 0);
    }
}

static void short_first_submit(picoquictest_aqm_t* self, picoquictest_sim_link_t* link,
    picoquictest_sim_packet_t* packet, uint64_t current_time)
{
    short_first_state_t* short_first = (short_first_state_t*)self;
    uint64_t queued_bytes = short_first->short_queue.queue_bytes + short_first->long_queue.queue_bytes;
    uint64_t queue_delay = picoquictest_sim_link_queue_delay(link, current_time) +
        ((link->picosec_per_byte * queued_bytes) >> 20);

    if (link->queue_delay_max > 0 && queue_delay >= link->queue_delay_max) {
        picoquictest_sim_link_enqueue(link, packet, current_time, 1);
    }
    else {
        int is_short = (packet->length <= short_first->short_packet_max);

        if (is_short && short_first->long_queue.queue_first != NULL) {
            short_first->ood.packets_reordered++;
        }
        dualq_enqueue_queue((is_short) ? &short_first->short_queue : &short_first->long_queue, packet);
        short_first_admit_pending(self, link, current_time);
    }
}

static void short_first_release(picoquictest_aqm_t* self, picoquictest_sim_link_t* link)
{
    ood_release_queue(&((short_first_state_t*)self)->short_queue, link);
    ood_release_queue(&((short_first_state_t*)self)->long_queue, link);
    free(self);
    link->aqm_state = NULL;
}

int short_first_aqm_configure(picoquictest_sim_link_t* link, size_t short_packet_max)
{
    int ret = 0;
    short_first_state_t* short_first = (short_first_state_t*)malloc(sizeof(short_first_state_t));

    if (short_first == NULL) {
        ret = PICOQUIC_ERROR_MEMORY;
    }
    else {
        memset(short_first, 0, sizeof(short_first_state_t));
        short_first->ood.super.submit = short_first_submit;
        short_first->ood.super.reset = short_first_admit_pending;
        short_first->ood.super.release = short_first_release;
        short_first->ood.super.has_pending = short_first_has_pending;
        short_first->ood.super.admit_pending = short_first_admit_pending;
        short_first->ood.super.next_admission = short_first_next_admission;
        short_first->short_packet_max = short_packet_max;
        ood_install(link, &short_first->ood.super);
    }
    return ret;
}
