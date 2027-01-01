/*
* Author: Christian Huitema
* Copyright (c) 2025, Private Octopus, Inc.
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
#include <string.h>
#include "cc_common.h"
#include "tls_api.h"

/* C4 algorithm is a work in progress.
* See the specification: https://datatracker.ietf.org/doc/draft-huitema-ccwg-c4-spec/
 */

#define C4_WITH_LOGGING

#define PICOQUIC_CC_ALGO_NUMBER_C4 8
#define C4_DELAY_THRESHOLD_MAX 25000
#define MULT1024(c, v) (((v)*(c)) >> 10)
#define C4_ALPHA_RECOVER_1024 960 /* 93.75% */
#define C4_ALPHA_RECOVER2_1024 896 /* 87.50% */
#define C4_ALPHA_CRUISE_1024 1024 /* 100% */
#define C4_ALPHA_PUSH_1024 1280 /* 125 % */
#define C4_ALPHA_PUSH_LOW_1024 1088 /* 106.25 % */
#define C4_ALPHA_PUSH_VERY_LOW_1024 1056 /* 103.125 % */
#define C4_ALPHA_INITIAL 2048 /* 200% */
#define C4_ALPHA_PREVIOUS_LOW 960 /* 93.75% */
#define C4_BETA_LOSS_1024 256 /* 25%, 1/4th */
#define C4_NB_PACKETS_BEFORE_LOSS 20
#define C4_NB_CRUISE_BEFORE_PUSH 2
#define C4_RTT_MARGIN_DELAY 15000
#define C4_MAX_RTT_MIN 1000
#define C4_MAX_JITTER 250000
#define C4_ECN_SHIFT_G 4 /* g = 1/2^4, gain parameter for alpha EWMA */

#define C4_PROBE_LEVEL_MAX 3
#define C4_LOSS_THRESHOLD 0.02 /* Loss rate that signals congestion, at any data rate */
#define C4_LOSS_MIN_PACKETS 64 /* Floor of loss rate denominator, so one loss stays under 2% */
#define C4_PROBE_LEVEL_DEFAULT 1

#define C4_ALPHA_PUSH_12_5 1152 /* 112.5 % */
#define C4_ALPHA_PUSH_25 1280 /* 125 % */
#define C4_ALPHA_PUSH_50_0 1536 /* 150.0% % */
#define C4_ALPHA_PUSH_100_0 2048 /* 200.0% % */
#define C4_ALPHA_PUSH_200_0 3072 /* 300.0% % */

#define C4_INITIAL_PACING 0x20000 /* 1,048,576 bit/s */
#define C4_INITIAL_INTERVALS 4 /* Initial tracks growth per quarter-RTT interval */
#define C4_ALPHA_INITIAL_MIN 1152 /* 112.5%, lowest pacing in Initial: enough to find out if more capacity is available */
#define C4_INITIAL_NO_GROWTH_MAX 3584 /* Exit Initial after 3.5 intervals without growth, in 1/1024th */
#define C4_ALPHA_PUSH_MIN 1088 /* 106.25%, lowest pacing after the first era of a push */
#define C4_PUSH_NO_GROWTH_MAX 1536 /* Stop pushing after 1.5 intervals without growth, in 1/1024th */
#define C4_PUSH_EFFICIENCY_MIN 768 /* 75%, efficiency of the push required to move from Pushing to Initial */
#define C4_DROP_RATE_1024 512 /* 50%, samples below this fraction of the nominal rate may signal a capacity drop */
#define C4_ALPHA_PEAK 922 /* 90%, fraction of the peak rate used if application limited */
#define C4_PEAK_RATIO_MIN 1536 /* 150%, ignore the peak rate if it is closer than that to the nominal rate */
#define C4_PEAK_LOSS_1024 768 /* 75%, reduction of the peak rate after losses with a high delay */
#define C4_PEAK_HOLD_ERAS 3 /* Number of era changes before using the peak rate again after a delay or CE signal */
#define C4_ALPHA_DRAINING 768 /* 75 % */ /* was 896 */
#define C4_ALPHA_DRAINING_MID 896 /* 7/8th -- as used in initial draining tests */

uint64_t c4_push_rate_by_probe_level[C4_PROBE_LEVEL_MAX + 1] = {
    C4_ALPHA_PUSH_VERY_LOW_1024, C4_ALPHA_PUSH_LOW_1024, C4_ALPHA_PUSH_50_0, C4_ALPHA_PUSH_200_0
};

typedef enum {
    c4_initial = 0,
    c4_recovery,
    c4_cruising,
    c4_probing,
    c4_pushing
} c4_alg_state_t;

typedef enum {
    c4_congestion_none = 0,
    c4_congestion_delay,
    c4_congestion_ecn,
    c4_congestion_loss
} c4_congestion_t;

typedef enum {
    c4_growing_none = 0,
    c4_growing_slow,
    c4_growing_fast
} c4_growing_t;

typedef struct st_c4_state_t {
    c4_alg_state_t alg_state;
    uint64_t nominal_rate; /* Control variable if not delay based. */
    uint64_t nominal_max_rtt; /* Estimate of queue-free max RTT */
    uint64_t initial_cwnd; /* CWND value used during Initial phase */
    uint64_t initial_interval_start; /* Start time of the current quarter-RTT interval */
    uint64_t initial_rates[C4_INITIAL_INTERVALS + 1]; /* Nominal rate at the end of the last intervals, oldest first. Also used in Pushing */
    uint64_t initial_alphas[C4_INITIAL_INTERVALS + 1]; /* Pacing factor at the end of the last intervals, oldest first */
    uint64_t initial_alpha; /* Current pacing factor, from C4_ALPHA_INITIAL_MIN to C4_ALPHA_INITIAL */
    uint64_t initial_no_growth; /* Number of intervals without growth, in 1/1024th */
    uint64_t initial_backlog; /* Data pushed but not delivered, in 1/1024th of an RTT */
    uint64_t backlog_1024; /* estimate of the queue buildup during push or initial, as a fraction of epoch */
    uint64_t initial_last_time; /* time of exit from last initial */
    uint64_t running_min_rtt; /* Rough estimate of min RTT, for buffer estimation */
    uint64_t alpha_1024_current;
    uint64_t nb_packets_in_startup;
    uint64_t era_sequence; /* sequence number of first packet in era */
    uint64_t nb_cruise_left_before_push; /* Number of cruise periods required before push */
    uint64_t seed_cwin; /* Value of CWIN remembered from previous trials */
    uint64_t seed_rate; /* data rate remembered from seed cwin. */
    uint64_t recent_maximum_rate;
    uint64_t previous_maximum_rate;
    int recent_congestions;

    int probe_level; /* Rate of probing, from 3.125% to 25% */
    /* TODO: the probe level was removed from the specification.
    * The corresponding code could not be removed, because the
    * probe level is used to detect rapid growth, which is
    * critical in some scenario. Rapid growth should be handled
    * inside the pushing state instead. */
    int nb_eras_no_increase;
    uint64_t push_rate_old;
    uint64_t recovery_rate_cap; /* after congestion in a push, rate samples in recovery count up to this rate */
    uint64_t push_alpha;
    uint64_t push_growth_start; /* Arrival time of the first ACK of the push, 0 before that */
    uint64_t push_efficiency; /* Growth obtained from the push, as a fraction of the expected growth */
    uint64_t push_no_growth; /* Number of intervals without growth, in 1/1024th */
    uint64_t push_total; /* Data sent above the nominal rate during the push, in 1/1024th of an RTT */

    uint64_t push_first_sequence; /* First packet of the last push, i.e., sent above the nominal rate */
    uint64_t push_end_sequence; /* First packet sent after the last push, UINT64_MAX if still pushing */

    uint64_t era_max_rtt; /* Max RTT in era. Except in Initial, ignores packets sent in a push */
    uint64_t era_min_rtt; /* Min RTT in era, for the same packets */

    uint64_t delay_threshold;
    uint64_t recent_delay_excess;
    int peak_hold_eras; /* Remaining era changes before the peak rate can be used */
    uint64_t era_sender_limited_time; /* Last time the application limited the sender, as of the start of the era */

    uint64_t drop_start_time; /* Time of the first of successive signs of a capacity drop, 0 if none */
    uint64_t drop_end_sequence; /* First packet sent after the last reaction to a capacity drop */
    uint64_t drop_saved_rate; /* Nominal rate before that reaction, 0 if it cannot be undone */
    uint64_t drop_undo_rtt; /* RTT above which the reaction is undone, once the queue is drained */
    uint64_t drop_drained_sequence; /* First packet sent after the queue drained, UINT64_MAX before that */

    uint64_t loss_window_seq; /* Sequence number at start of current loss window era */
    uint64_t nb_lost_era; /* Packets lost in current loss window era */
    uint64_t nb_lost_prev_era; /* Packets lost in previous loss window era */
    uint64_t nb_sent_prev_era; /* Packets sent in previous loss window era */
    double loss_rate; /* Loss rate over the current and previous eras */
    uint64_t loss_undo_rate; /* Nominal rate before the last reaction to losses, 0 if it cannot be undone */
    uint64_t loss_undo_max_rtt; /* Nominal max RTT before that reaction */

    uint64_t ecn_alpha; /* average marking rate */
    uint64_t ecn_ect; /* running total of ECT(0) and ECT(1) marks */
    uint64_t ecn_ce; /* running total of ce marks */

    unsigned int congestion_notified : 1;
    unsigned int push_was_not_limited : 1;
    unsigned int interval_was_not_limited : 1; /* Same as push_was_not_limited, per interval instead of per era */
    unsigned int is_initial_after_push : 1; /* Initial entered from Pushing: the push increases progressively */
    unsigned int is_initial_seeded : 1; /* Initial entered at a remembered rate: eras without growth count even if limited */
    unsigned int era_was_blocked : 1; /* Flow control blocked the sender during this era */
    unsigned int was_app_limited : 1; /* The application limited the sender during the previous era */
    unsigned int interval_was_blocked : 1; /* Same as era_was_blocked, per interval instead of per era */
    unsigned int use_seed_cwin : 1;
    unsigned int excess_ce_after_push : 1;
    unsigned int is_after_drop : 1; /* Capacity drop: do not reenter Initial until the rate grows */
    unsigned int recovery_takes_samples : 1; /* congestion at the seed rate: rate samples in recovery still measure the path */
    /* Handling of options. */
    char const* option_string;
    /* Rate model before the last reset, restored if the reset is spurious */
    c4_alg_state_t pre_reset_alg_state;
    uint64_t pre_reset_nominal_rate;
    uint64_t pre_reset_nominal_max_rtt;
    uint64_t pre_reset_running_min_rtt;
    uint64_t pre_reset_recent_maximum_rate;
} c4_state_t;

static void c4_enter_recovery(
    picoquic_path_t* path_x,
    c4_state_t* c4_state,
    c4_congestion_t c_mode);

static void c4_enter_cruise(
    picoquic_path_t* path_x,
    c4_state_t* c4_state);

static void c4_enter_probing(
    picoquic_path_t* path_x,
    c4_state_t* c4_state);

static void c4_enter_pushing(
    picoquic_path_t* path_x,
    c4_state_t* c4_state);

static void c4_on_pushing_ack(
    picoquic_path_t* path_x,
    c4_state_t* c4_state,
    uint64_t current_time);

static void c4_notify_congestion(
    picoquic_path_t* path_x,
    c4_state_t* c4_state,
    c4_congestion_t c_mode);

#ifdef C4_WITH_LOGGING
/* Collect raw measurements for analysis */
void c4_logger(picoquic_path_t* path_x, uint64_t rate_measurement, c4_state_t* c4_state,
    picoquic_per_ack_state_t* ack_state, uint64_t beta, c4_congestion_t congestion_mode)
{
    picoquic_log_app_message(path_x->cnx,
        "C4_rate, %" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%d ,%" PRIu64 ", %d, %d, %d, %d, %d, %d, %d",
        rate_measurement, c4_state->nominal_rate,
        (ack_state == NULL) ? 0 : ack_state->nb_bytes_delivered_since_packet_sent,
        (ack_state == NULL) ? 0 : ack_state->rtt_measurement,
        (ack_state == NULL) ? 0 : ack_state->send_delay,
        c4_state->nominal_max_rtt, (int)c4_state->alg_state, path_x->bandwidth_estimate,
        (int)(path_x->bytes_in_transit),
        beta, congestion_mode, (int)c4_state->ecn_alpha,
        (int)(path_x->smoothed_rtt),
        (int)(path_x->rtt_variant),
        (int)c4_state->alpha_1024_current);
}
#define C4_LOGGER(path_x, rate_measurement, c4_state, ack_state, beta, congestion_mode) \
    c4_logger(path_x, rate_measurement, c4_state, ack_state, beta, congestion_mode)
#else
#define C4_LOGGER(path_x, rate_measurement, c4_state, ack_state, beta, congestion_mode)
#endif

/* Sensitivity, 0 to 1024, grows with the log of the nominal rate: flows that use more react more */
#define C4_SENSITIVITY_RATE_MIN 64000 /* 512 kb/s, sensitivity 0 */
#define C4_SENSITIVITY_RATE_MAX 12500000 /* 100 Mb/s, sensitivity 1024 */
#define C4_DELAY_THRESHOLD_1024 64 /* Delay threshold, 1/16th of nominal max RTT */
#define C4_ECN_MIN_SAMPLE 16 /* ECN counts needed to update alpha: small ACKs of slow flows would over-weight a single mark */

/* Log2 of x times 16, with linear interpolation between powers of 2 */
static uint64_t c4_log2_16(uint64_t x)
{
    uint64_t n = 0;
    while ((x >> n) > 1) {
        n++;
    }
    return 16 * n + ((x << 4) >> n) - 16;
}

static uint64_t c4_sensitivity_1024(c4_state_t* c4_state)
{
    uint64_t sensitivity = 0;
    if (c4_state->nominal_rate >= C4_SENSITIVITY_RATE_MAX) {
        sensitivity = 1024;
    }
    else if (c4_state->nominal_rate > C4_SENSITIVITY_RATE_MIN) {
        uint64_t log_min = c4_log2_16(C4_SENSITIVITY_RATE_MIN);
        uint64_t log_max = c4_log2_16(C4_SENSITIVITY_RATE_MAX);
        sensitivity = (c4_log2_16(c4_state->nominal_rate) - log_min) * 1024 / (log_max - log_min);
    }
    return sensitivity;
}

/* Delay threshold for declaring congestion: RTT/16, at most C4_DELAY_THRESHOLD_MAX (25 ms) */
uint64_t c4_delay_threshold(c4_state_t* c4_state)
{
    uint64_t delay = MULT1024(C4_DELAY_THRESHOLD_1024, c4_state->nominal_max_rtt);
    if (delay > C4_DELAY_THRESHOLD_MAX) {
        delay = C4_DELAY_THRESHOLD_MAX;
    }
    return delay;
}

/* Compute the loss rate over the current and previous eras; losses of packets sent before the window are ignored */
/* The number sent includes ACK-only packets and packets in flight: the rate reads low for flows sending mostly ACKs */
/* If the loss was spurious, the packet is removed from the count */
void c4_update_loss_rate(picoquic_path_t* path_x, c4_state_t* c4_state, uint64_t lost_packet_number, int is_spurious)
{
    uint64_t next_seq = picoquic_cc_get_sequence_number(path_x->cnx, path_x);
    uint64_t nb_sent = c4_state->nb_sent_prev_era + next_seq - c4_state->loss_window_seq;
    uint64_t* nb_lost = NULL;

    if (lost_packet_number >= c4_state->loss_window_seq) {
        nb_lost = &c4_state->nb_lost_era;
    }
    else if (lost_packet_number + c4_state->nb_sent_prev_era >= c4_state->loss_window_seq) {
        nb_lost = &c4_state->nb_lost_prev_era;
    }
    if (nb_lost != NULL) {
        if (!is_spurious) {
            *nb_lost += 1;
        }
        else if (*nb_lost > 0) {
            *nb_lost -= 1;
        }
    }
    if (nb_sent < C4_LOSS_MIN_PACKETS) {
        nb_sent = C4_LOSS_MIN_PACKETS;
    }
    c4_state->loss_rate = ((double)(c4_state->nb_lost_era + c4_state->nb_lost_prev_era)) / ((double)nb_sent);
}

/* Remember which packets are sent above the nominal rate. Recovery separates the pushes: only one can be in flight. */
static void c4_track_push(picoquic_path_t* path_x, c4_state_t* c4_state)
{
    uint64_t next_sequence = picoquic_cc_get_sequence_number(path_x->cnx, path_x);

    if (c4_state->alg_state != c4_recovery && c4_state->alg_state != c4_cruising) {
        if (c4_state->push_end_sequence != UINT64_MAX) {
            c4_state->push_first_sequence = next_sequence;
            c4_state->push_end_sequence = UINT64_MAX;
        }
    }
    else if (c4_state->push_end_sequence == UINT64_MAX) {
        c4_state->push_end_sequence = next_sequence;
    }
}

/* Check whether the last acknowledged packet, which provided the RTT sample, was sent in a push */
static int c4_is_push_sample(picoquic_path_t* path_x, c4_state_t* c4_state)
{
    uint64_t acked = picoquic_cc_get_ack_number(path_x->cnx, path_x);

    return (acked >= c4_state->push_first_sequence && acked < c4_state->push_end_sequence);
}

/* Shift the loss window by one era */
static void c4_loss_window_roll(picoquic_path_t* path_x, c4_state_t* c4_state)
{
    uint64_t next_seq = picoquic_cc_get_sequence_number(path_x->cnx, path_x);

    c4_state->nb_lost_prev_era = c4_state->nb_lost_era;
    c4_state->nb_sent_prev_era = next_seq - c4_state->loss_window_seq;
    c4_state->nb_lost_era = 0;
    c4_state->loss_window_seq = next_seq;
}

/* Forget past losses, e.g., after a rate change */
static void c4_loss_window_clear(picoquic_path_t* path_x, c4_state_t* c4_state)
{
    c4_state->nb_lost_era = 0;
    c4_state->nb_lost_prev_era = 0;
    c4_state->nb_sent_prev_era = 0;
    c4_state->loss_window_seq = picoquic_cc_get_sequence_number(path_x->cnx, path_x);
    c4_state->loss_rate = 0;
}

/* Forget past ECN marks, including those of an incomplete sample, e.g., after a rate change */
static void c4_ecn_clear(picoquic_path_t* path_x, c4_state_t* c4_state)
{
    c4_state->ecn_alpha = 0;
    c4_state->ecn_ect = path_x->ecn_ect0_total_remote + path_x->ecn_ect1_total_remote;
    c4_state->ecn_ce = path_x->ecn_ce_total_remote;
}

/* Compute the ECN alpha
*
* This is similar the prague implementation.
* Returns 1 if a complete sample with CE marks was processed.
*/
static int c4_update_ecn_alpha(picoquic_path_t* path_x, c4_state_t* c4_state)
{
    int has_ce_sample = 0;
    uint64_t frac = 0;
    int64_t delta_ect = (path_x->ecn_ect0_total_remote + path_x->ecn_ect1_total_remote) - c4_state->ecn_ect;
    int64_t delta_ce = path_x->ecn_ce_total_remote - c4_state->ecn_ce;

    if (delta_ce + delta_ect >= C4_ECN_MIN_SAMPLE) {
        c4_state->ecn_ect = path_x->ecn_ect0_total_remote + path_x->ecn_ect1_total_remote;
        c4_state->ecn_ce = path_x->ecn_ce_total_remote;
        frac = (delta_ce * 1024) / (delta_ce + delta_ect);
        has_ce_sample = (delta_ce > 0);

        if (frac > c4_state->ecn_alpha && frac >= 512) {
            c4_state->ecn_alpha = frac;
        }
        else
        {
            uint64_t alpha_shifted = c4_state->ecn_alpha << C4_ECN_SHIFT_G;
            alpha_shifted -= c4_state->ecn_alpha;
            alpha_shifted += frac;
            c4_state->ecn_alpha = alpha_shifted >> C4_ECN_SHIFT_G;
        }
    }
    return has_ce_sample;
}

/*
* c4_apply_rate_and_cwin:
* Manage all setting of the actual cwin, pacing rate and quantum
* at a single place, based on the state parameters computed
* in the other functions.
*/

/* Clear the history of growth when entering Initial */
static void c4_initial_growth_clear(c4_state_t* c4_state)
{
    c4_state->initial_interval_start = 0;
    memset(c4_state->initial_rates, 0, sizeof(c4_state->initial_rates));
    memset(c4_state->initial_alphas, 0, sizeof(c4_state->initial_alphas));
    c4_state->initial_alpha = C4_ALPHA_INITIAL;
    c4_state->initial_no_growth = 0;
    c4_state->initial_backlog = 0;
    c4_state->interval_was_not_limited = 0;
    c4_state->interval_was_blocked = 0;
    c4_state->is_initial_after_push = 0;
    c4_state->is_initial_seeded = 0;
}

/* Remember the nominal rate and the pacing factor at the end of an interval */
static void c4_growth_history_add(c4_state_t* c4_state, uint64_t alpha)
{
    for (int i = 0; i < C4_INITIAL_INTERVALS; i++) {
        c4_state->initial_rates[i] = c4_state->initial_rates[i + 1];
        c4_state->initial_alphas[i] = c4_state->initial_alphas[i + 1];
    }
    c4_state->initial_rates[C4_INITIAL_INTERVALS] = c4_state->nominal_rate;
    c4_state->initial_alphas[C4_INITIAL_INTERVALS] = alpha;
}

/* Set the pacing factor in Initial from the efficiency of the push: the growth of
* the nominal rate during the last RTT, divided by the push in force one RTT ago.
 */
static void c4_initial_update_alpha(picoquic_path_t* path_x, c4_state_t* c4_state, uint64_t current_time)
{
    uint64_t efficiency = 1024;
    uint64_t push = 0;
    int is_interval_end = (current_time > c4_state->initial_interval_start + path_x->smoothed_rtt / C4_INITIAL_INTERVALS);

    if (is_interval_end) {
        c4_growth_history_add(c4_state, c4_state->initial_alpha);
        c4_state->initial_interval_start = current_time;
    }

    if (c4_state->initial_rates[0] > 0) {
        uint64_t growth = (c4_state->nominal_rate > c4_state->initial_rates[0]) ?
            (c4_state->nominal_rate - c4_state->initial_rates[0]) * 1024 / c4_state->initial_rates[0] : 0;
        push = c4_state->initial_alphas[0] - 1024;
        if (growth < push) {
            efficiency = growth * 1024 / push;
        }
    }

    if (is_interval_end) {
        if (c4_state->interval_was_not_limited && !c4_state->interval_was_blocked) {
            c4_state->initial_no_growth = MULT1024(1024 - efficiency, c4_state->initial_no_growth + 1024);
            c4_state->initial_backlog = MULT1024(1024 - efficiency, c4_state->initial_backlog + push / C4_INITIAL_INTERVALS);
        }
        else {
            /* The application did not push, the lack of growth proves nothing */
            c4_state->initial_no_growth = 0;
        }
        c4_state->interval_was_not_limited = 0;
        c4_state->interval_was_blocked = 0;
    }

    /* The square makes the pacing factor drop early when growth slows down */
    c4_state->initial_alpha = (c4_state->nominal_rate <= C4_INITIAL_PACING) ? C4_ALPHA_INITIAL :
        C4_ALPHA_INITIAL_MIN + MULT1024(MULT1024(efficiency, efficiency), C4_ALPHA_INITIAL - C4_ALPHA_INITIAL_MIN);

    if (c4_state->is_initial_after_push) {
        /* Avoid spikes: push at most twice as much as one RTT ago */
        uint64_t max_alpha = 1024 + 2 * (c4_state->initial_alphas[0] - 1024);
        if (c4_state->initial_alpha > max_alpha) {
            c4_state->initial_alpha = max_alpha;
        }
    }
    if (c4_state->is_initial_seeded && c4_state->use_seed_cwin && c4_state->initial_alpha > C4_ALPHA_PUSH_25) {
        /* Until the seed is verified, push no more than 25% above the reduced seed */
        c4_state->initial_alpha = C4_ALPHA_PUSH_25;
    }
}

/* Lowest pacing factor during the last RTT: the growth that can be expected from the current era */
static uint64_t c4_initial_lowest_alpha(c4_state_t* c4_state)
{
    uint64_t alpha = c4_state->initial_alpha;

    for (int i = 0; i <= C4_INITIAL_INTERVALS; i++) {
        if (c4_state->initial_alphas[i] > 0 && c4_state->initial_alphas[i] < alpha) {
            alpha = c4_state->initial_alphas[i];
        }
    }
    return alpha;
}

/* Until a rate sample verifies it, the seed sets pacing and window, not the nominal rate */
static uint64_t c4_base_rate(c4_state_t* c4_state)
{
    uint64_t base_rate = c4_state->nominal_rate;

    if (c4_state->alg_state == c4_initial && c4_state->is_initial_seeded && c4_state->use_seed_cwin &&
        c4_state->seed_rate > base_rate) {
        base_rate = c4_state->seed_rate;
    }
    return base_rate;
}

/* The nominal rate of an application limited sender falls close to the application's rate under competition or losses.
 * Sending large frames at the measured peak rate avoids delaying them. Returns 0 if the peak rate should not be used.
 * Delay or CE signals show that a queue builds up, and suspend the rule. Losses do not, because they may be random. */
static uint64_t c4_app_limited_rate(picoquic_path_t* path_x, c4_state_t* c4_state)
{
    uint64_t peak_rate = 0;

    if (c4_state->was_app_limited && c4_state->peak_hold_eras == 0 && c4_state->alg_state != c4_initial) {
        peak_rate = MULT1024(C4_ALPHA_PEAK, path_x->peak_bandwidth_estimate);
        if (peak_rate <= MULT1024(C4_PEAK_RATIO_MIN, c4_state->nominal_rate)) {
            peak_rate = 0;
        }
    }
    return peak_rate;
}

static void c4_apply_rate_and_cwin(
    picoquic_path_t* path_x,
    c4_state_t* c4_state)
{
    uint64_t base_rate = c4_base_rate(c4_state);
    uint64_t pacing_rate = MULT1024(c4_state->alpha_1024_current, base_rate);
    uint64_t quantum;
    uint64_t target_cwin = PICOQUIC_CWIN_INITIAL;
    uint64_t peak_rate = c4_app_limited_rate(path_x, c4_state);

    c4_track_push(path_x, c4_state);
    if (c4_state->nominal_max_rtt != 0 && base_rate != 0) {
        target_cwin = PICOQUIC_BYTES_FROM_RATE(c4_state->nominal_max_rtt, pacing_rate);
    }

    if (c4_state->alg_state == c4_initial) {
        if (c4_state->is_initial_seeded) {
            /* The seed is not verified: the window follows the push, not twice the seed */
            target_cwin = PICOQUIC_BYTES_FROM_RATE(c4_state->nominal_max_rtt, MULT1024(c4_state->initial_alpha, base_rate));
        }
        if (target_cwin < c4_state->initial_cwnd) {
            target_cwin = c4_state->initial_cwnd;
        }
        /* Initial special case: bandwidth discovery */
        if (c4_state->nb_packets_in_startup > 0) {
            if (pacing_rate < C4_INITIAL_PACING) {
                pacing_rate = C4_INITIAL_PACING;
            }
            if (path_x->peak_bandwidth_estimate > pacing_rate) {
                uint64_t min_win;
                pacing_rate = (pacing_rate + path_x->peak_bandwidth_estimate)/2;
                min_win = PICOQUIC_BYTES_FROM_RATE(path_x->smoothed_rtt, path_x->peak_bandwidth_estimate) / 2;
                if (min_win > target_cwin) {
                    target_cwin = min_win;
                }
            }
            if (c4_state->initial_alpha < C4_ALPHA_INITIAL) {
                /* The push is not fully efficient, slow down before the queues build up */
                uint64_t max_rate = MULT1024(c4_state->initial_alpha, base_rate);
                if (pacing_rate > max_rate) {
                    pacing_rate = max_rate;
                }
            }
        }
    }
    else {
        uint64_t delta_rtt_target = C4_RTT_MARGIN_DELAY;
        if (c4_state->nominal_max_rtt < 4* C4_RTT_MARGIN_DELAY) {
            delta_rtt_target = c4_state->nominal_max_rtt / 4;
        }
        target_cwin += PICOQUIC_BYTES_FROM_RATE(delta_rtt_target, pacing_rate);

        if (c4_state->alg_state == c4_probing || c4_state->alg_state == c4_pushing) {
            uint64_t delta_alpha = c4_state->alpha_1024_current - 1024;
            uint64_t delta_rate = MULT1024(delta_alpha, c4_state->nominal_rate);
            uint64_t delta_cwin = PICOQUIC_BYTES_FROM_RATE(c4_state->nominal_max_rtt, delta_rate);
            if (delta_cwin < path_x->send_mtu) {
                target_cwin += path_x->send_mtu - delta_cwin;
            }
        }
    }

    /* Keep at least two packets per RTT, so the rate can recover after heavy marking */
    if (target_cwin < PICOQUIC_CWIN_MINIMUM) {
        target_cwin = PICOQUIC_CWIN_MINIMUM;
    }
    if (c4_state->nominal_max_rtt > 0 && pacing_rate < PICOQUIC_RATE_FROM_BYTES(PICOQUIC_CWIN_MINIMUM, c4_state->nominal_max_rtt)) {
        pacing_rate = PICOQUIC_RATE_FROM_BYTES(PICOQUIC_CWIN_MINIMUM, c4_state->nominal_max_rtt);
    }
    if (peak_rate > pacing_rate) {
        uint64_t peak_cwin = PICOQUIC_BYTES_FROM_RATE(c4_state->nominal_max_rtt, peak_rate);

        pacing_rate = peak_rate;
        if (peak_cwin > target_cwin) {
            target_cwin = peak_cwin;
        }
    }
    path_x->cwin = target_cwin;
    /* set the quantum to 4 milliseconds (OK, 4/1.024 ms, for simplicity) */
    quantum = MULT1024(4, pacing_rate);
    if (quantum > 0x10000) {
        quantum = 0x10000;
    }
    else if (quantum < 2 * path_x->send_mtu) {
        quantum = 2 * path_x->send_mtu;
    }
    picoquic_update_pacing_rate(path_x, (double)pacing_rate, quantum);
}

/* Perform evaluation. Assess whether the previous era resulted
 * in a significant increase or not.
 */
static c4_growing_t c4_growth_evaluate(c4_state_t* c4_state)
{
    c4_growing_t is_growing = c4_growing_none;
    if (c4_state->push_alpha > C4_ALPHA_PUSH_LOW_1024) {
        /* If the value of "push_alpha" was large enough, we can reasonably
         * measure growth. */
        uint64_t target_rate = (3*c4_state->push_rate_old +
            MULT1024(c4_state->push_alpha, c4_state->push_rate_old)) / 4;
        if (c4_state->nominal_rate >= target_rate) {
            uint64_t higher_rate = (c4_state->push_rate_old +
                3*MULT1024(c4_state->push_alpha, c4_state->push_rate_old)) / 4;
            is_growing = (c4_state->nominal_rate > higher_rate) ? c4_growing_fast : c4_growing_slow;
        }
    }
    else {
        /* If the value was not big enough, we have to make decision
         * based on congestion signals.
         */
        if (c4_state->nominal_rate > c4_state->push_rate_old &&
            !c4_state->congestion_notified) {
            is_growing = c4_growing_fast;
        }
    }
    return is_growing;
}

static void c4_growth_reset(c4_state_t* c4_state)
{
    c4_state->congestion_notified = 0;
    c4_state->push_was_not_limited = 0;
    c4_state->push_rate_old = c4_state->nominal_rate;
    /* Push alpha will have to be reset to the correct value when entering push */
    c4_state->push_alpha = c4_state->alpha_1024_current;
}


/* End of round trip.
* Happens if packet waited for is acked.
* Add bandwidth measurement to bandwidth barrel.
 */
static int c4_era_check(
    picoquic_path_t* path_x,
    c4_state_t* c4_state)
{
    if (path_x->cnx->cnx_state < picoquic_state_ready) {
        return 0;
    }
    else {
        return (picoquic_cc_get_lowest_not_ack(path_x) > c4_state->era_sequence);
    }
}

static void c4_era_reset(
    picoquic_path_t* path_x,
    c4_state_t* c4_state)
{
    c4_state->era_sequence = picoquic_cc_get_sequence_number(path_x->cnx, path_x);
    c4_state->era_max_rtt = 0;
    c4_state->era_min_rtt = UINT64_MAX;
    c4_state->era_was_blocked = 0;
    if (c4_state->peak_hold_eras > 0) {
        c4_state->peak_hold_eras--;
    }
    c4_state->was_app_limited = (path_x->last_sender_limited_time != c4_state->era_sender_limited_time);
    c4_state->era_sender_limited_time = path_x->last_sender_limited_time;
    c4_loss_window_roll(path_x, c4_state);
}

/* Forget the signs of a capacity drop, and the last reaction to one */
static void c4_drop_clear(c4_state_t* c4_state)
{
    c4_state->drop_start_time = 0;
    c4_state->drop_saved_rate = 0;
    c4_state->is_after_drop = 0;
}

static void c4_enter_initial(picoquic_path_t* path_x, c4_state_t* c4_state)
{
    c4_state->alg_state = c4_initial;
    c4_drop_clear(c4_state);
    c4_state->nominal_max_rtt = path_x->smoothed_rtt;
    if (c4_state->nominal_rate > 0) {
        c4_state->initial_cwnd = PICOQUIC_BYTES_FROM_RATE(c4_state->nominal_max_rtt, c4_state->nominal_rate);
        /* The peak rate may predate a capacity drop: only use peaks measured after reentering Initial */
        path_x->peak_bandwidth_estimate = 0;
    }
    else {
        c4_state->initial_cwnd = path_x->cwin;
    }
    c4_state->initial_last_time = 0;
    c4_state->probe_level = C4_PROBE_LEVEL_DEFAULT;
    c4_state->alpha_1024_current = C4_ALPHA_INITIAL;
    c4_state->nb_packets_in_startup = 0;
    c4_loss_window_clear(path_x, c4_state);
    c4_era_reset(path_x, c4_state);
    c4_state->nb_eras_no_increase = 0;
    c4_initial_growth_clear(c4_state);
    c4_ecn_clear(path_x, c4_state);
    c4_growth_reset(c4_state);
}

/* Handling of careful resume.
* The seed rate and seed window come from remembered values: set by the
* application, or the nominal rate before persistent congestion. C4 reenters
* Initial pushing 25% above the seed, and measures growth against it.
*
* The seed is not a rate estimate: the nominal rate stays measured, and the
* seed only sets pacing and window until a rate sample at the seed rate
* verifies it. A loss or a delay signal before that drops the seed: C4 exits
* Initial at the measured rate, or restarts a plain Initial if nothing was
* measured. A limited sender may never send at the seed rate: the eras without
* growth count anyway, so Initial ends, but not while flow control blocks it.
*/
static void c4_enter_initial_seeded(picoquic_path_t* path_x, c4_state_t* c4_state, uint64_t seed_rate, uint64_t seed_cwin, uint64_t current_time)
{
    uint64_t max_rtt = c4_state->nominal_max_rtt;

    c4_enter_initial(path_x, c4_state);
    if (c4_state->nominal_max_rtt < max_rtt) {
        c4_state->nominal_max_rtt = max_rtt;
    }
    /* Start at 80% of the seed, so that the 25% push sends at the seed rate */
    seed_rate = (seed_rate * 4) / 5;
    seed_cwin = (seed_cwin * 4) / 5;
    c4_state->seed_rate = seed_rate;
    c4_state->seed_cwin = seed_cwin;
    c4_state->use_seed_cwin = 1;
    c4_state->delay_threshold = c4_delay_threshold(c4_state);
    c4_state->initial_cwnd = seed_cwin;
    for (int i = 0; i <= C4_INITIAL_INTERVALS; i++) {
        c4_state->initial_rates[i] = (c4_state->nominal_rate > seed_rate) ? c4_state->nominal_rate : seed_rate;
        c4_state->initial_alphas[i] = C4_ALPHA_PUSH_25;
    }
    c4_state->initial_alpha = C4_ALPHA_PUSH_25;
    c4_state->initial_interval_start = current_time;
    c4_state->is_initial_after_push = 1;
    c4_state->is_initial_seeded = 1;
    c4_state->nb_packets_in_startup = 1; /* The pacing limit applies at once */
}

static void c4_set_options(c4_state_t* c4_state)
{
    if (c4_state->option_string != NULL) {
        char const* x = c4_state->option_string;
        char c;
        int ended = 0;

        while ((c = *x) != 0 && !ended) {
            x++;
            switch (c) {
            default:
                ended = 1;
                break;
            }
        }
    }
}

void c4_reset(c4_state_t* c4_state, picoquic_path_t* path_x, char const* option_string)
{
    c4_alg_state_t pre_reset_alg_state = c4_state->alg_state;
    uint64_t pre_reset_nominal_rate = c4_state->nominal_rate;
    uint64_t pre_reset_nominal_max_rtt = c4_state->nominal_max_rtt;
    uint64_t pre_reset_running_min_rtt = c4_state->running_min_rtt;
    uint64_t pre_reset_recent_maximum_rate = c4_state->recent_maximum_rate;

    memset(c4_state, 0, sizeof(c4_state_t));
    c4_state->push_first_sequence = picoquic_cc_get_sequence_number(path_x->cnx, path_x);
    c4_state->push_end_sequence = UINT64_MAX;
    c4_state->pre_reset_alg_state = pre_reset_alg_state;
    c4_state->pre_reset_nominal_rate = pre_reset_nominal_rate;
    c4_state->pre_reset_nominal_max_rtt = pre_reset_nominal_max_rtt;
    c4_state->pre_reset_running_min_rtt = pre_reset_running_min_rtt;
    c4_state->pre_reset_recent_maximum_rate = pre_reset_recent_maximum_rate;
    c4_state->option_string = option_string;
    c4_state->running_min_rtt = UINT64_MAX;
    c4_state->alpha_1024_current = C4_ALPHA_INITIAL;
    c4_set_options(c4_state);
    /* c4_enter_initial falls back to path_x->cwin for initial_cwnd when nominal_rate is 0 (as it
     * always is here, just after the memset above) -- reset cwin first, so a reset (e.g. on path
     * migration) does not carry forward what the old path could sustain. */
    path_x->cwin = PICOQUIC_CWIN_INITIAL;
    c4_enter_initial(path_x, c4_state);
}

void c4_seed_cwin(picoquic_path_t * path_x, c4_state_t* c4_state, uint64_t bytes_in_flight, uint64_t current_time)
{
    if (c4_state->alg_state == c4_initial) {
        /* The seed is applied at the first RTT sample: the max RTT is still the default, use the measured RTT */
        c4_state->nominal_max_rtt = path_x->smoothed_rtt;
        if (c4_state->nominal_max_rtt < C4_MAX_RTT_MIN) {
            c4_state->nominal_max_rtt = C4_MAX_RTT_MIN;
        }
        c4_enter_initial_seeded(path_x, c4_state, PICOQUIC_RATE_FROM_BYTES(bytes_in_flight, path_x->smoothed_rtt),
            bytes_in_flight, current_time);
    }
}

static void c4_exit_initial(picoquic_path_t* path_x, c4_state_t* c4_state)
{
    if (c4_state->nominal_rate > 0) {
        /* The backlog was estimated during Initial from the part of the push that was not delivered.
        * We can estimate how much of that backlog is drained per epoch:
        * something like drain rate = (1 - beta)*nominal_rate.
        * Diminish the backlog after each epoch, only exit recovery when backlog is
        * cleared?
         */
        /* We assume that any required correction is done prior to calling this */
        uint64_t ssthresh = c4_state->initial_cwnd / 2;
        uint64_t measured_rtt = (c4_state->era_max_rtt > path_x->smoothed_rtt) ? c4_state->era_max_rtt : path_x->smoothed_rtt;
        c4_state->backlog_1024 = (c4_state->initial_backlog < 1024) ? c4_state->initial_backlog : 1024;
        if (!c4_state->is_initial_seeded) {
            c4_state->nominal_max_rtt = ssthresh * 1000000 / c4_state->nominal_rate;
            /* The cwnd of an app limited flow keeps growing without being used: do not derive an RTT larger than measured */
            if (c4_state->nominal_max_rtt > measured_rtt) {
                c4_state->nominal_max_rtt = measured_rtt;
            }
        }
        /* else: the window was the seed, not a slow start overshoot, keep the max RTT */
        if (c4_state->nominal_max_rtt < C4_MAX_RTT_MIN) {
            c4_state->nominal_max_rtt = C4_MAX_RTT_MIN;
            c4_state->backlog_1024 = 0;
        }
        else if (path_x->smoothed_rtt < C4_MAX_RTT_MIN) {
            c4_state->backlog_1024 = 0;
        }
        c4_state->delay_threshold = c4_delay_threshold(c4_state);
        c4_state->nb_eras_no_increase = 0;
        c4_state->probe_level = C4_PROBE_LEVEL_DEFAULT;
        c4_enter_recovery(path_x, c4_state, c4_congestion_none);
    }
}

/* Congestion at the seed rate: drop the seed, rate samples in recovery still measure the path */
static void c4_initial_seed_failed(picoquic_path_t* path_x, c4_state_t* c4_state)
{
    c4_state->use_seed_cwin = 0;
    if (c4_state->nominal_rate == 0) {
        /* Nothing measured yet: restart a plain Initial */
        c4_enter_initial(path_x, c4_state);
        c4_state->initial_cwnd = PICOQUIC_CWIN_INITIAL;
    }
    else {
        c4_state->recovery_takes_samples = 1;
        c4_exit_initial(path_x, c4_state);
    }
}

static void c4_initial_handle_rtt_excess(picoquic_path_t* path_x, c4_state_t* c4_state)
{
    /* HyStart. */
    /* Using RTT increases as congestion signal. This is used
     * for getting out of slow start, but also for ending a cycle
     * during congestion avoidance */
    /* we do not directly use "hystart test", because we want to separate the
    * "update_rtt" functions from the actual tests.
     */
    if (c4_state->recent_delay_excess > 0 && c4_state->is_initial_seeded && c4_state->use_seed_cwin &&
        c4_state->nb_eras_no_increase > 1) {
        /* A single delay sample may only reflect a pacing burst: wait for eras without growth */
        c4_initial_seed_failed(path_x, c4_state);
    }
    else if (c4_state->recent_delay_excess > 0
        && c4_state->nb_eras_no_increase > 1
        && c4_state->push_rate_old >= c4_state->nominal_rate){

        c4_exit_initial(path_x, c4_state);
    }
}

static void c4_initial_handle_loss(picoquic_path_t* path_x, c4_state_t* c4_state)
{
    c4_state->nb_packets_in_startup += 1;
    if (c4_state->is_initial_seeded && c4_state->use_seed_cwin) {
        c4_initial_seed_failed(path_x, c4_state);
    }
    else if (c4_state->nb_packets_in_startup > C4_NB_PACKETS_BEFORE_LOSS) {
        c4_exit_initial(path_x, c4_state);
    }
}

static void c4_initial_handle_ack(picoquic_path_t* path_x, c4_state_t* c4_state, picoquic_per_ack_state_t* ack_state, uint64_t current_time)
{
    c4_state->nb_packets_in_startup += 1;
    c4_initial_update_alpha(path_x, c4_state, current_time);
    /* We implement Reno style slow start, doubling the CWND every RTT, by
    * incrementing CWND by the number of new bytes acknowledged.
    * However, this is too aggressive at the end of the initial phase.
    * The exit test is "3 successive RTT with no data rate increase".
    * If the CWND keeps increasing after noticing the first increase,
    * it grows too much and the queues build up too much. But then, the first
    * notice can also be due to a jitter event, which causes rate measurment to be low,
    * in which case we need  to increase the CWND to eventually catch with a new RTT.
    * The 'shift' in the formula is a compromise, kinda similar to "Hystart++",
    * causing the CWND to increase slower if we may be close to the exit.
    */
    c4_state->initial_cwnd += ack_state->nb_bytes_acknowledged >> (3 * c4_state->nb_eras_no_increase);
    if (c4_state->use_seed_cwin && c4_state->seed_rate > 0 && !c4_state->is_initial_seeded &&
        c4_state->nominal_rate >= c4_state->seed_rate) {
        /* The nominal bandwidth is larger than the seed. The seed has been validated. */
        c4_state->use_seed_cwin = 0;
    }
    if (c4_state->initial_no_growth >= C4_INITIAL_NO_GROWTH_MAX && c4_state->nominal_rate > C4_INITIAL_PACING) {
        /* About one RTT of pushing without any growth */
        c4_exit_initial(path_x, c4_state);
    }
    else if (c4_era_check(path_x, c4_state)) {
        /*
        * We should only consider a lack of increase if the application is
        * not app limited. However, if the application *is* app limited,
        * that strategy leads to staying in "initial" mode forever,
        * which is not good either. If we don't check if the app limited,
        * we lose in the very common case where the server sends almost
        * nothing for several RTT, until the client asks for some data.
        * So we test that we have seen at least some data.
        */
        c4_growing_t is_growing;

        c4_state->push_alpha = c4_initial_lowest_alpha(c4_state);
        is_growing = c4_growth_evaluate(c4_state);
        if (is_growing != c4_growing_none) {
            c4_state->nb_eras_no_increase = 0;
        }
        else if ((c4_state->push_was_not_limited || c4_state->is_initial_seeded) && c4_state->nominal_rate > 0 &&
            !c4_state->era_was_blocked) {
            /* A limited sender cannot verify the seed: keep it rather than wait forever */
            c4_state->nb_eras_no_increase++;
        }
        
        c4_era_reset(path_x, c4_state);
        if (c4_state->nb_eras_no_increase >= 3) {
            c4_exit_initial(path_x, c4_state);
            return;
        }
        else {
            c4_growth_reset(c4_state);
        }
    }
}

void c4_init(picoquic_path_t* path_x, char const* UNUSED(option_string), uint64_t UNUSED(current_time))
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(current_time);
#endif
    /* Initialize the state of the congestion control algorithm */
    c4_state_t* c4_state = path_x->congestion_alg_state;
    
    if (c4_state == NULL) {
        c4_state = (c4_state_t*)malloc(sizeof(c4_state_t));
        if (c4_state != NULL) {
            memset(c4_state, 0, sizeof(c4_state_t));
        }
    }
    
    if (c4_state != NULL){
        path_x->cnx->is_lost_feedback_notification_required = 1;
        
        c4_reset(c4_state, path_x, option_string);
    }

    path_x->congestion_alg_state = (void*)c4_state;
}

/*
* Enter recovery.
* CWIN is set to C4_ALPHA_RECOVER of nominal value (90%)
* Remember the first no ACK packet -- recovery will end when that
* packet is acked.
*/
static void c4_enter_recovery(
    picoquic_path_t* path_x,
    c4_state_t* c4_state,
    c4_congestion_t c_mode)
{
    if (c4_state->alg_state == c4_initial) {
        c4_growth_reset(c4_state);
    }
    if (c_mode == c4_congestion_none) {
        c4_state->recovery_rate_cap = 0;
        c4_state->loss_undo_rate = 0;
    }
    /* There may be multiple congestion signals coming in, but we 
    * will not reinitialize the state if C4 is already in recovery.
     */
    if (c4_state->alg_state != c4_recovery) {
        if ((c4_state->backlog_1024 <= (1024 - C4_ALPHA_RECOVER_1024)) || (c4_state->nominal_max_rtt <= C4_MAX_RTT_MIN)) {
            c4_state->alpha_1024_current = C4_ALPHA_RECOVER_1024;
        }
        else if (c4_state->backlog_1024 <= (1024 - C4_ALPHA_DRAINING_MID)){
            c4_state->alpha_1024_current = C4_ALPHA_DRAINING_MID;
        }
        else {
            c4_state->alpha_1024_current = C4_ALPHA_DRAINING;
        }
        c4_state->excess_ce_after_push = (c_mode != c4_congestion_ecn) ? 0 : 1;
        c4_state->alg_state = c4_recovery;
        c4_era_reset(path_x, c4_state);
    }
}

/* Exit recovery. We will test whether the previous push was successful.
* We do that by comparing the nominal cwin to the value before entering
* push. This "previous value" would be zero if the previous state
* was not probing.
 */

static void c4_exit_recovery(
    picoquic_path_t* path_x,
    c4_state_t* c4_state, uint64_t current_time)
{
    /* Assess growth */
    int is_growing = c4_growth_evaluate(c4_state);

    if (c4_state->initial_last_time == 0) {
        c4_state->initial_last_time = current_time;
    }

    /* Estimate remaining backlog */
    if (c4_state->backlog_1024 > (1024 - c4_state->alpha_1024_current)) {
        c4_state->backlog_1024 -= (1024 - c4_state->alpha_1024_current);
    }
    else {
        c4_state->backlog_1024 = 0;
    }

    if (is_growing) {
        c4_state->is_after_drop = 0;
    }

    if (is_growing && c4_state->excess_ce_after_push) {
        /* The rate grew, but the CE marks say the queue is full: cruise instead of pushing again */
        c4_state->probe_level = C4_PROBE_LEVEL_DEFAULT;
        c4_state->recent_congestions = 0;
        c4_state->previous_maximum_rate = c4_state->recent_maximum_rate;
    }
    else if (is_growing) {
        c4_state->probe_level++;
        c4_state->recent_congestions = 0;
        c4_state->previous_maximum_rate = c4_state->recent_maximum_rate;
    }
    else {
        /* TODO: this is obsolete, we should remove the cascade code. */
        if (c4_state->push_was_not_limited) {
            c4_state->probe_level = 1;
            if (c4_state->excess_ce_after_push) {
                c4_state->probe_level = 0;
            }
        }

        if (c4_state->congestion_notified) {
            c4_state->recent_congestions += 1;
            if (c4_state->recent_congestions >= 2 &&
                c4_state->recent_maximum_rate > 0 &&
                c4_state->nominal_rate > c4_state->recent_maximum_rate) {
                c4_state->nominal_rate = c4_state->recent_maximum_rate;
                c4_state->recent_congestions = 0;
            }
            c4_state->previous_maximum_rate = c4_state->recent_maximum_rate;
        }
        else {
            c4_state->recent_congestions = 0;
            if (c4_state->push_was_not_limited) {
                uint64_t max_of_2_rates = (c4_state->recent_maximum_rate > c4_state->previous_maximum_rate) ?
                    c4_state->recent_maximum_rate : c4_state->previous_maximum_rate;
                if (c4_state->nominal_rate > max_of_2_rates &&
                    path_x->smoothed_rtt > C4_MAX_RTT_MIN) {
                    c4_state->nominal_rate = max_of_2_rates;
                }
                c4_state->previous_maximum_rate = c4_state->recent_maximum_rate;
            }
        }

    }
    c4_state->recovery_takes_samples = 0;
    c4_state->recent_maximum_rate = 0;
    c4_growth_reset(c4_state);
    /* Reset the delay excess to avoid bounces of delay event */
    c4_state->recent_delay_excess = 0;
    /* Reset the loss rate at the end of recovery.
    * so that the next measurements reflect the new parameters.
    */
    c4_loss_window_clear(path_x, c4_state);
    c4_state->loss_undo_rate = 0;
    /* Reset the ECN state */
    c4_ecn_clear(path_x, c4_state);

    if (c4_state->probe_level > C4_PROBE_LEVEL_MAX) {
        /* This test appears fires in the "c4_wifi_bad_bbr" test case.
        * Suppressing it makes C4 less performant in these conditions.
         */
        c4_enter_initial(path_x, c4_state);
    }
    else if (c4_state->probe_level > C4_PROBE_LEVEL_DEFAULT) {
        c4_enter_pushing(path_x, c4_state);
    }
    else {
        c4_enter_cruise(path_x, c4_state);
    }
}

/* Enter cruise.
* CWIN is set C4_ALPHA_CRUISE of nominal value (98%?)
* Ack target if set to nominal cwin times log2 of cwin.
*/
static void c4_enter_cruise(
    picoquic_path_t* path_x,
    c4_state_t* c4_state)
{
    c4_era_reset(path_x, c4_state);
    c4_state->use_seed_cwin = 0;

    if (c4_state->nb_cruise_left_before_push == 0) {
        c4_state->nb_cruise_left_before_push = (c4_state->probe_level == 0) ? 1 : C4_NB_CRUISE_BEFORE_PUSH;
    }

    c4_state->alpha_1024_current = C4_ALPHA_CRUISE_1024;
    if (path_x->smoothed_rtt < C4_MAX_RTT_MIN) {
        /* When operating in a CPU limited environment, pacing is too
         * conservative, and should be loosened. Ideally, we would detect
         * the CPU limited condition by comparing pacing rate and the actual
         * send rate, but that requires some amount of testing. In practice,
         * we have only tested this loosening in loopback tests, so we only
         * apply it if the RTT is below 1ms.
         */
        c4_state->alpha_1024_current += 48;
    }
    c4_state->alg_state = c4_cruising;
}

/* Enter probing. The probe level will be either 3.6125% if reacting to
* ECN marks, or 6.25% in the default case.
*/
static void c4_enter_probing(
    picoquic_path_t* path_x,
    c4_state_t* c4_state)
{ 
    c4_state->alpha_1024_current = c4_push_rate_by_probe_level[c4_state->probe_level];
    c4_state->push_alpha = c4_state->alpha_1024_current;
    c4_era_reset(path_x, c4_state);
    c4_state->alg_state = c4_probing;
}

/* Enter pushing.
* The push rate is 25% during the first era: the rate cannot increase before the
* packets sent in this state are acked. After that, see c4_on_pushing_ack.
*/
static void c4_enter_pushing(
    picoquic_path_t* path_x,
    c4_state_t* c4_state)
{
    c4_state->alpha_1024_current = C4_ALPHA_PUSH_25;
    c4_state->push_alpha = c4_state->alpha_1024_current;
    c4_state->alg_state = c4_pushing;
    c4_state->push_growth_start = 0;
    c4_state->push_efficiency = 1024;
    c4_state->push_no_growth = 0;
    c4_state->push_total = 0;
    c4_state->nb_eras_no_increase = 0;
    c4_growth_reset(c4_state);
    c4_era_reset(path_x, c4_state);
}

/* Compute how much of the push was delivered. The nominal rate reflects the packets sent between one and two
 * RTT ago: it starts growing when the first packet of the push is acked, and reaches the full push one RTT later. */
static void c4_push_update_efficiency(picoquic_path_t* path_x, c4_state_t* c4_state, uint64_t current_time)
{
    uint64_t elapsed = current_time - c4_state->push_growth_start;
    uint64_t expected = MULT1024(C4_ALPHA_PUSH_25 - 1024, c4_state->push_rate_old);
    uint64_t growth = (c4_state->nominal_rate > c4_state->push_rate_old) ? c4_state->nominal_rate - c4_state->push_rate_old : 0;

    if (elapsed < path_x->smoothed_rtt) {
        expected = expected * elapsed / path_x->smoothed_rtt;
    }
    c4_state->push_efficiency = (growth < expected) ? growth * 1024 / expected : 1024;
}

/* At the end of an interval, slow down if the push is not efficient. */
static void c4_push_interval_end(c4_state_t* c4_state, uint64_t current_time)
{
    c4_growth_history_add(c4_state, c4_state->alpha_1024_current);
    c4_state->push_total += (c4_state->alpha_1024_current - 1024) / C4_INITIAL_INTERVALS;
    if (c4_state->interval_was_not_limited) {
        c4_state->push_no_growth = MULT1024(1024 - c4_state->push_efficiency, c4_state->push_no_growth + 1024);
        c4_state->alpha_1024_current = C4_ALPHA_PUSH_MIN +
            MULT1024(MULT1024(c4_state->push_efficiency, c4_state->push_efficiency), C4_ALPHA_PUSH_25 - C4_ALPHA_PUSH_MIN);
    }
    else {
        /* The application did not push, the lack of growth proves nothing */
        c4_state->push_no_growth = 0;
    }
    c4_state->interval_was_not_limited = 0;
    c4_state->initial_interval_start = current_time;
}

/* Move from Pushing to Initial, keeping the history of growth so the push increases progressively. */
static void c4_enter_initial_after_push(picoquic_path_t* path_x, c4_state_t* c4_state, uint64_t current_time)
{
    uint64_t rates[C4_INITIAL_INTERVALS + 1];
    uint64_t alphas[C4_INITIAL_INTERVALS + 1];

    memcpy(rates, c4_state->initial_rates, sizeof(rates));
    memcpy(alphas, c4_state->initial_alphas, sizeof(alphas));
    c4_enter_initial(path_x, c4_state);
    memcpy(c4_state->initial_rates, rates, sizeof(rates));
    memcpy(c4_state->initial_alphas, alphas, sizeof(alphas));
    c4_state->initial_interval_start = current_time;
    c4_state->is_initial_after_push = 1;
    c4_state->nb_packets_in_startup = 1; /* The pacing limit applies at once */
    c4_state->initial_alpha = C4_ALPHA_PUSH_25;
}

/* Pushing lasts two eras. During the first one, the ACKs are for packets sent before the push.
 * During the second one, the growth is checked four times per RTT. */
static void c4_on_pushing_ack(
    picoquic_path_t* path_x,
    c4_state_t* c4_state,
    uint64_t current_time)
{
    int is_era_end = c4_era_check(path_x, c4_state);

    if (c4_state->push_growth_start == 0) {
        if (is_era_end) {
            for (int i = 0; i <= C4_INITIAL_INTERVALS; i++) {
                c4_growth_history_add(c4_state, c4_state->alpha_1024_current);
            }
            c4_state->push_total = c4_state->alpha_1024_current - 1024;
            c4_state->push_growth_start = current_time;
            c4_state->initial_interval_start = current_time;
            c4_state->interval_was_not_limited = 0;
            c4_era_reset(path_x, c4_state);
        }
    }
    else {
        c4_push_update_efficiency(path_x, c4_state, current_time);
        if (current_time > c4_state->initial_interval_start + path_x->smoothed_rtt / C4_INITIAL_INTERVALS) {
            c4_push_interval_end(c4_state, current_time);
        }
        if (is_era_end && c4_state->push_efficiency >= C4_PUSH_EFFICIENCY_MIN) {
            c4_enter_initial_after_push(path_x, c4_state, current_time);
        }
        else if (is_era_end || c4_state->push_no_growth >= C4_PUSH_NO_GROWTH_MAX) {
            /* The backlog is the part of the push that was not delivered */
            c4_state->backlog_1024 += MULT1024(1024 - c4_state->push_efficiency, c4_state->push_total);
            c4_enter_recovery(path_x, c4_state, c4_congestion_none);
        }
    }
}

/* RFC 9002 7.6: the gap drained the queues of previous pushes, so resume at the nominal rate without a recovery era. */
static void c4_on_persistent_congestion(
    picoquic_path_t* path_x,
    c4_state_t* c4_state,
    uint64_t current_time)
{
    if (c4_state->nominal_rate > 0 && c4_state->alg_state == c4_initial && path_x->smoothed_rtt > 0) {
        /* In Initial, nominal_max_rtt is still the RTT at entry, often the initial default: use the measured one. */
        c4_state->nominal_max_rtt = path_x->smoothed_rtt;
        c4_state->delay_threshold = c4_delay_threshold(c4_state);
    }
    if (c4_state->nominal_rate > 0 && c4_state->nominal_max_rtt > 0) {
        c4_state->backlog_1024 = 0;
        c4_state->recent_delay_excess = 0;
        c4_enter_initial_seeded(path_x, c4_state, c4_state->nominal_rate,
            PICOQUIC_BYTES_FROM_RATE(c4_state->nominal_max_rtt, c4_state->nominal_rate), current_time);
        c4_apply_rate_and_cwin(path_x, c4_state);
    }
}

/* handle of RTT */
void c4_update_min_max_rtt(c4_state_t* c4_state)
{
    /* TODO: some of that logic might be located at the end of the RTT cycle, or the end of the era.
    */

    if (c4_state->era_max_rtt > 0) {
        /* There were samples from packets sent at or below the nominal rate. */
        /* Update the running min RTT, as the max RTT computation depends on it. */
        if (c4_state->era_min_rtt < c4_state->running_min_rtt) {
            c4_state->running_min_rtt = c4_state->era_min_rtt;
        }
        else {
            c4_state->running_min_rtt = (7 * c4_state->running_min_rtt + c4_state->era_min_rtt) / 8;
        }

        /* We want to increase the max RTT, but we want to limit the jitter
         * measurement to avoid aberrant behavior.
         */
        uint64_t corrected_max = (c4_state->era_max_rtt < c4_state->running_min_rtt + C4_MAX_JITTER) ?
            c4_state->era_max_rtt : c4_state->running_min_rtt + C4_MAX_JITTER;

        if (corrected_max > c4_state->nominal_max_rtt) {
            c4_state->nominal_max_rtt = corrected_max;
        }
        else {
            /* TODO: move this specific bit to the exit recovery function. */
            /* If not growing, slowly diminish the max rtt */
            c4_state->nominal_max_rtt = (7 * c4_state->nominal_max_rtt + corrected_max) / 8;
        }
        /* Recompute the delay threshold as the max RTT was updated. */
        c4_state->delay_threshold = c4_delay_threshold(c4_state);
    }

    if (c4_state->nominal_max_rtt < C4_MAX_RTT_MIN) {
        c4_state->backlog_1024 = 0;
        c4_state->nominal_max_rtt = C4_MAX_RTT_MIN;
        c4_state->delay_threshold = c4_delay_threshold(c4_state);
    }
}

/* If the path became longer, not slower, the RTT remains high after the queue drains: restore the nominal rate */
static void c4_check_drop_undo(picoquic_path_t* path_x, c4_state_t* c4_state, uint64_t rtt_measurement)
{
    if (c4_state->drop_drained_sequence == UINT64_MAX) {
        if (path_x->bytes_in_transit <= path_x->cwin) {
            c4_state->drop_drained_sequence = picoquic_cc_get_sequence_number(path_x->cnx, path_x);
        }
    }
    else if (picoquic_cc_get_ack_number(path_x->cnx, path_x) >= c4_state->drop_drained_sequence) {
        if (rtt_measurement > c4_state->drop_undo_rtt && c4_state->drop_saved_rate > c4_state->nominal_rate) {
            c4_state->nominal_rate = c4_state->drop_saved_rate;
            c4_state->recent_maximum_rate = c4_state->drop_saved_rate;
            c4_state->previous_maximum_rate = c4_state->drop_saved_rate;
            if (c4_state->nominal_max_rtt < rtt_measurement) {
                c4_state->nominal_max_rtt = rtt_measurement;
            }
            c4_state->delay_threshold = c4_delay_threshold(c4_state);
            c4_state->is_after_drop = 0;
        }
        c4_state->drop_saved_rate = 0;
    }
}

/* A sign of a capacity drop: high RTT and low rate, while the network limits the sender. An application limited
 * sender also gets low rates, but its packets are acknowledged as fast as they are sent. */
static int c4_is_drop_sign(picoquic_path_t* path_x, c4_state_t* c4_state, picoquic_per_ack_state_t* ack_state)
{
    uint64_t rate = path_x->bandwidth_estimate;
    int is_network_limited = (5 * ack_state->send_delay < 4 * ack_state->rtt_measurement) ||
        (path_x->bytes_in_transit + 2 * path_x->send_mtu >= path_x->cwin);

    return (is_network_limited && path_x->smoothed_rtt > C4_MAX_RTT_MIN &&
        rate > 0 && rate < MULT1024(C4_DROP_RATE_1024, c4_state->nominal_rate) &&
        ack_state->rtt_measurement > c4_state->nominal_max_rtt + c4_state->delay_threshold &&
        picoquic_cc_get_ack_number(path_x->cnx, path_x) >= c4_state->drop_end_sequence);
}

/* React to a capacity drop: adopt the measured rate, and drain the queue in Recovery */
static void c4_on_capacity_drop(picoquic_path_t* path_x, c4_state_t* c4_state, uint64_t rtt_measurement)
{
    /* The older samples may predate the drop: use the last one, Recovery accepts higher ones */
    uint64_t rate = path_x->bandwidth_estimate;
    uint64_t high_rtt = (7 * rtt_measurement) / 8;

    /* With the queue drained, the RTT should be close to the max RTT, plus the time to send a small window */
    c4_state->drop_undo_rtt = 3 * c4_state->nominal_max_rtt + (2 * PICOQUIC_CWIN_MINIMUM * 1000000ull) / rate;
    if (c4_state->drop_undo_rtt < high_rtt) {
        c4_state->drop_undo_rtt = high_rtt;
    }
    /* The peak rate predates the drop */
    path_x->peak_bandwidth_estimate = 0;
    c4_state->drop_saved_rate = c4_state->nominal_rate;
    c4_state->drop_drained_sequence = UINT64_MAX;
    c4_state->drop_end_sequence = picoquic_cc_get_sequence_number(path_x->cnx, path_x);
    c4_state->drop_start_time = 0;
    c4_state->is_after_drop = 1;
    c4_state->nominal_rate = rate;
    c4_state->recent_maximum_rate = rate;
    c4_state->previous_maximum_rate = rate;
    c4_state->delay_threshold = c4_delay_threshold(c4_state);
    c4_state->recent_delay_excess = 0;
    c4_state->backlog_1024 = 1024;
    c4_state->probe_level = C4_PROBE_LEVEL_DEFAULT;
    c4_enter_recovery(path_x, c4_state, c4_congestion_none);
    c4_growth_reset(c4_state);
}

/* Large buffers hide capacity drops: no loss, no CE mark, and delays are ignored in cruising. React if all the
 * ACKs received during one max RTT show signs of a drop. Isolated late packets, as in Wi-Fi jitter, do not matter. */
static int c4_check_capacity_drop(picoquic_path_t* path_x, c4_state_t* c4_state, picoquic_per_ack_state_t* ack_state, uint64_t current_time)
{
    int is_drop = 0;

    if (ack_state->rtt_measurement > 0) {
        if (c4_state->drop_saved_rate > 0) {
            c4_check_drop_undo(path_x, c4_state, ack_state->rtt_measurement);
        }
        if (c4_state->alg_state == c4_initial || c4_state->alg_state == c4_recovery ||
            !c4_is_drop_sign(path_x, c4_state, ack_state)) {
            c4_state->drop_start_time = 0;
        }
        else if (c4_state->drop_start_time == 0) {
            c4_state->drop_start_time = current_time;
        }
        else if (current_time >= c4_state->drop_start_time + c4_state->nominal_max_rtt) {
            c4_on_capacity_drop(path_x, c4_state, ack_state->rtt_measurement);
            is_drop = 1;
        }
    }
    return is_drop;
}

/* Handle data ack event.
 */
void c4_handle_ack(picoquic_path_t* path_x, c4_state_t* c4_state, picoquic_per_ack_state_t* ack_state, uint64_t current_time)
{
    uint64_t previous_rate = c4_state->nominal_rate;
    uint64_t rate_measurement = 0;

    if (path_x->cnx->flow_blocked || path_x->cnx->stream_blocked) {
        /* Blocked by flow control, not the path: the lack of growth proves nothing */
        c4_state->era_was_blocked = 1;
        c4_state->interval_was_blocked = 1;
    }

    if (ack_state->rtt_measurement > 0 && ack_state->nb_bytes_delivered_since_packet_sent > 0) {

        rate_measurement = path_x->bandwidth_estimate;
        C4_LOGGER(path_x, rate_measurement, c4_state, ack_state, 0, 0);

        if (rate_measurement > c4_state->recent_maximum_rate) {
            c4_state->recent_maximum_rate = rate_measurement;
        }
        if (c4_state->is_initial_seeded && c4_state->use_seed_cwin &&
            rate_measurement >= c4_state->seed_rate) {
            /* A sample at the seed rate verifies the seed */
            c4_state->use_seed_cwin = 0;
        }

        if (c4_state->alg_state == c4_recovery && c4_state->congestion_notified != 0 && !c4_state->recovery_takes_samples) {
            /* The samples measure the path, but the congestion signals competition: count them up to the cap */
            uint64_t capped_rate = (rate_measurement < c4_state->recovery_rate_cap) ? rate_measurement : c4_state->recovery_rate_cap;
            if (capped_rate > c4_state->nominal_rate) {
                c4_state->nominal_rate = capped_rate;
                c4_state->delay_threshold = c4_delay_threshold(c4_state);
            }
        }

        /* Assessment of rate limited status */
        if (rate_measurement > c4_state->nominal_rate &&
            !(c4_state->alg_state == c4_recovery && c4_state->congestion_notified != 0 && !c4_state->recovery_takes_samples)) {
            c4_state->push_was_not_limited = 1;
            c4_state->interval_was_not_limited = 1;
            c4_state->nominal_rate = rate_measurement;
            c4_state->delay_threshold = c4_delay_threshold(c4_state);
            c4_state->backlog_1024 = 0;
        }
        else {
            /* The ACK rate did not grow, but that's not a proof.
                * If the number of bytes sent are larger than the corrected bytes,
                * we know the delivery was slowed by the network, not the app.
                */
            uint64_t target_cwin = PICOQUIC_BYTES_FROM_RATE(c4_state->running_min_rtt, previous_rate);
            if (ack_state->nb_bytes_delivered_since_packet_sent > target_cwin) {
                c4_state->push_was_not_limited = 1;
                c4_state->interval_was_not_limited = 1;
            }
        }
    }

    if (c4_state->alg_state == c4_initial) {
        c4_initial_handle_ack(path_x, c4_state, ack_state, current_time);
    }
    else if (!c4_check_capacity_drop(path_x, c4_state, ack_state, current_time)) {
        /* During a possible capacity drop, wait: the max RTT should not reflect the queue */
        if (c4_state->drop_start_time == 0 && c4_era_check(path_x, c4_state)) {
            /* Update max rtt and running min rtt */
            c4_update_min_max_rtt(c4_state);
            /* The initial phase may have exited too early if we have both high jitter and competition
            * from other flows. Finding an RTT higher than the previous max is an indication that
            * the previous initial might have exited too soon, especially if the difference between
            * max RTT and min RTT is large. Reentering Initial remedies that.
            * However, reentering Initial is a bit of a hack. It is OK in the high jitter or
            * competition secnarios, but it can backfire and cause congestion and losses. So we don't
            * do that if the RTT is low (lower than 50ms) or if the data rate is high enough
            * (higher than 1Mbps, i.e., 8Mbps).
            */
            if (!c4_state->is_after_drop &&
                c4_state->nominal_max_rtt > 50000 &&
                c4_state->nominal_rate < 1000000 &&
                5 * c4_state->running_min_rtt < 2 * c4_state->nominal_max_rtt &&
                c4_state->initial_last_time > 0 &&
                current_time > c4_state->initial_last_time + 1000000) {
                c4_enter_initial(path_x, c4_state);
            }
            else {
                /* Manage the transition to the next state */
                switch (c4_state->alg_state) {
                case c4_recovery:
                    c4_exit_recovery(path_x, c4_state, current_time);
                    break;
                case c4_cruising:
                    if (c4_state->nb_cruise_left_before_push > 0) {
                        c4_state->nb_cruise_left_before_push--;
                    }
                    if (c4_state->nb_cruise_left_before_push <= 0 &&
                        path_x->last_time_acked_data_frame_sent > path_x->last_sender_limited_time) {
                        /* Entering probing resets the era: rolling the loss window twice would drop the cruise era */
                        c4_enter_probing(path_x, c4_state);
                    }
                    else {
                        c4_era_reset(path_x, c4_state);
                    }
                    break;
                case c4_probing:
                    c4_enter_recovery(path_x, c4_state, c4_congestion_none);
                    break;
                case c4_pushing:
                    c4_on_pushing_ack(path_x, c4_state, current_time);
                    break;
                default:
                    c4_era_reset(path_x, c4_state);
                    break;
                }
            }
        }
        else if (c4_state->alg_state == c4_pushing) {
            c4_on_pushing_ack(path_x, c4_state, current_time);
        }
    }
}

/* Losses with a high delay show a full buffer: the link may be slower than when the peak rate was measured.
 * Competition causes the same signals, so reduce the peak rate progressively. If the rate is also low, the high RTT
 * is not jitter: do not re-enter Initial until the rate grows. */
static void c4_reduce_peak_rate(picoquic_path_t* path_x, c4_state_t* c4_state)
{
    if (c4_state->was_app_limited && c4_state->recent_delay_excess > 0 && c4_state->alg_state != c4_recovery) {
        uint64_t peak_rate = MULT1024(C4_PEAK_LOSS_1024, path_x->peak_bandwidth_estimate);

        path_x->peak_bandwidth_estimate = (peak_rate > path_x->bandwidth_estimate) ? peak_rate : path_x->bandwidth_estimate;
        if (path_x->bandwidth_estimate < MULT1024(C4_DROP_RATE_1024, c4_state->nominal_rate)) {
            c4_state->is_after_drop = 1;
        }
    }
}

/* Reaction to ECN/CE or sustained losses.
 * This is more or less the same code as added to bbr.
 * This code is called if an ECN/EC event is received, 
 * or a lost event indicating a high loss rate,
 * or a delay event.
 * 
 * TODO: proper treatment of ECN per L4S
 */
static void c4_notify_congestion(
    picoquic_path_t* path_x,
    c4_state_t* c4_state,
    c4_congestion_t c_mode)
{
    uint64_t beta = C4_BETA_LOSS_1024;
    c4_state->congestion_notified = 1;
    if (c_mode != c4_congestion_loss) {
        c4_state->peak_hold_eras = C4_PEAK_HOLD_ERAS;
    }
    else {
        c4_reduce_peak_rate(path_x, c4_state);
    }

    if (c_mode == c4_congestion_ecn) {
        /* C4 sends ECT(0): CE gets the same reduction as a loss (RFC 3168) */
        /* Do not try to apply backlog reduction if ECN drives it */
        c4_state->backlog_1024 = 0;
    }
    
    if (c_mode == c4_congestion_delay) {
        /* TODO: we should really use bytes in flight! */
        beta = c4_state->recent_delay_excess*1024/c4_state->delay_threshold;

        if (beta > C4_BETA_LOSS_1024) {
            /* capping beta to the standard 1/4th. */
            beta = C4_BETA_LOSS_1024;
        }
    }
    else {
        /* Clear the excess delay to avoid spurious delay measurements */
        c4_state->recent_delay_excess = 0;
        /* Loss or CE confirm the last capacity drop */
        c4_state->drop_saved_rate = 0;
    }
    /* Scale the back-off by (1 + sensitivity)/2, so faster flows give back more: fairness between C4 flows */
    beta = (beta + MULT1024(c4_sensitivity_1024(c4_state), beta)) / 2;

    if (c4_state->alg_state == c4_recovery) {
        if (c_mode != c4_congestion_loss) {
            /* Delays or CE marks confirm the congestion */
            c4_state->loss_undo_rate = 0;
        }
        if (c4_state->recovery_rate_cap == 0 && c4_state->push_alpha > 1024) {
            /* First signal in the recovery that follows a push: cap the rate at the push rate, reduced by beta */
            c4_state->recovery_rate_cap = MULT1024(1024 - beta, MULT1024(c4_state->push_alpha, c4_state->nominal_rate));
        }
        if (c4_state->alpha_1024_current == C4_ALPHA_RECOVER_1024) {
            /* Congestion notification after entering recovery 
             * indicates that queues are building up. It is thus
             * prudent to decrease "alpha_current" and to spend a bit
             * more time in recovery, to reduce these queues. */
            c4_state->alpha_1024_current = C4_ALPHA_RECOVER2_1024;
            c4_state->era_sequence = picoquic_cc_get_sequence_number(path_x->cnx, path_x);
            C4_LOGGER(path_x, 0, c4_state, NULL, beta, c_mode);
        }
        if (c_mode == c4_congestion_ecn) {
            c4_state->excess_ce_after_push = 1;
        }
    }
    else
    {
        c4_state->loss_undo_rate = (c_mode == c4_congestion_loss) ? c4_state->nominal_rate : 0;
        c4_state->loss_undo_max_rtt = c4_state->nominal_max_rtt;
        /* Congestion during a push: cap the rate at the pacing rate of the push, reduced by beta */
        c4_state->recovery_rate_cap = (c4_state->alg_state == c4_pushing || c4_state->alg_state == c4_probing) ?
            MULT1024(1024 - beta, MULT1024(c4_state->alpha_1024_current, c4_state->nominal_rate)) : 0;
        if (c4_state->alg_state != c4_probing && c4_state->alg_state != c4_pushing) {
            c4_state->nominal_rate -= MULT1024(beta, c4_state->nominal_rate);
            if (c_mode == c4_congestion_loss) {
                c4_state->nominal_max_rtt -= MULT1024(beta, c4_state->nominal_max_rtt);
                if (c4_state->nominal_max_rtt < C4_MAX_RTT_MIN) {
                    c4_state->nominal_max_rtt = C4_MAX_RTT_MIN;
                }
                c4_state->delay_threshold = c4_delay_threshold(c4_state);
            }
            C4_LOGGER(path_x, 0, c4_state, NULL, beta, c_mode);
        }
        c4_enter_recovery(path_x, c4_state, c_mode);
    }

    c4_apply_rate_and_cwin(path_x, c4_state);

    path_x->is_ssthresh_initialized = 1;
}

/* Late packets were counted as lost. If the remaining losses do not signal congestion, undo the reaction. */
static void c4_on_spurious_loss(picoquic_path_t* path_x, c4_state_t* c4_state, uint64_t lost_packet_number)
{
    c4_update_loss_rate(path_x, c4_state, lost_packet_number, 1);

    if (c4_state->alg_state == c4_recovery && c4_state->loss_undo_rate > 0 && c4_state->loss_rate <= C4_LOSS_THRESHOLD) {
        if (c4_state->nominal_rate < c4_state->loss_undo_rate) {
            c4_state->nominal_rate = c4_state->loss_undo_rate;
        }
        if (c4_state->nominal_max_rtt < c4_state->loss_undo_max_rtt) {
            c4_state->nominal_max_rtt = c4_state->loss_undo_max_rtt;
        }
        c4_state->delay_threshold = c4_delay_threshold(c4_state);
        /* The rate samples received in recovery count again */
        c4_state->congestion_notified = 0;
        c4_state->recovery_rate_cap = 0;
        c4_state->loss_undo_rate = 0;
        c4_apply_rate_and_cwin(path_x, c4_state);
    }
}

/* Update RTT:
* Maintain rtt_min, rtt_max, and rtt_min_stamp,
* as well as rtt_min_is_trusted and delay_threshold.
* Do not otherwise change the state.
 */

static void c4_update_rtt(
    picoquic_path_t* path_x,
    c4_state_t* c4_state,
    uint64_t rtt_measurement)
{
    /* The RTT of packets sent in a push may include the queue that they built. In Initial, only the cap applied on exit uses it. */
    /* The RTT of packets sent before the reaction to a capacity drop include the queue that caused it. */
    if (c4_state->alg_state == c4_initial || (!c4_is_push_sample(path_x, c4_state) &&
        picoquic_cc_get_ack_number(path_x->cnx, path_x) >= c4_state->drop_end_sequence)) {
        if (rtt_measurement > c4_state->era_max_rtt) {
            c4_state->era_max_rtt = rtt_measurement;
        }
        if (rtt_measurement < c4_state->era_min_rtt) {
            c4_state->era_min_rtt = rtt_measurement;
        }
    }
    if (rtt_measurement < c4_state->running_min_rtt) {
        c4_state->running_min_rtt = rtt_measurement;
    }
    if (c4_state->nominal_max_rtt == 0) {
        c4_state->nominal_max_rtt = rtt_measurement;
        if (c4_state->nominal_max_rtt < C4_MAX_RTT_MIN) {
            c4_state->nominal_max_rtt = C4_MAX_RTT_MIN;
        }
        c4_state->delay_threshold = c4_delay_threshold(c4_state);
        c4_state->recent_delay_excess = 0;
    }
    else {
        uint64_t target_rtt = c4_state->nominal_max_rtt + c4_state->delay_threshold;
        if (rtt_measurement > target_rtt) {
            c4_state->recent_delay_excess = rtt_measurement - target_rtt;
        }
        else {
            c4_state->recent_delay_excess = 0;
        }
    }
}

static void c4_handle_rtt_excess(
    picoquic_path_t* path_x,
    c4_state_t* c4_state)
{
    /* Delays are ignored in cruising, or if the packet was not sent in a push */
    if (c4_state->recent_delay_excess > 0 && c4_state->alg_state != c4_cruising &&
        c4_is_push_sample(path_x, c4_state)) {
        /* May well be congested */
        c4_notify_congestion(path_x, c4_state, c4_congestion_delay);
    }
}

/* Back to the address used before a spurious reset. Past the initial phase, restore the rate model
 * and enter cruise, whose era starts with the next packet. In the initial phase, resume from the old cwin. */
static void c4_reset_spurious(c4_state_t* c4_state, picoquic_path_t* path_x)
{
    c4_alg_state_t pre_reset_alg_state = c4_state->pre_reset_alg_state;
    uint64_t pre_reset_nominal_rate = c4_state->pre_reset_nominal_rate;
    uint64_t pre_reset_nominal_max_rtt = c4_state->pre_reset_nominal_max_rtt;
    uint64_t pre_reset_running_min_rtt = c4_state->pre_reset_running_min_rtt;
    uint64_t pre_reset_recent_maximum_rate = c4_state->pre_reset_recent_maximum_rate;

    c4_reset(c4_state, path_x, c4_state->option_string);
    if (path_x->pre_reset.is_valid) {
        if (pre_reset_alg_state != c4_initial && pre_reset_nominal_rate > 0 && pre_reset_nominal_max_rtt > 0) {
            c4_state->nominal_rate = pre_reset_nominal_rate;
            c4_state->nominal_max_rtt = pre_reset_nominal_max_rtt;
            c4_state->running_min_rtt = pre_reset_running_min_rtt;
            c4_state->recent_maximum_rate = pre_reset_recent_maximum_rate;
            c4_state->delay_threshold = c4_delay_threshold(c4_state);
            path_x->is_ssthresh_initialized = 1;
            c4_enter_cruise(path_x, c4_state);
            c4_apply_rate_and_cwin(path_x, c4_state);
        }
        else {
            if (path_x->pre_reset.cwin > c4_state->initial_cwnd) {
                c4_state->initial_cwnd = path_x->pre_reset.cwin;
            }
            path_x->cwin = c4_state->initial_cwnd;
            picoquic_update_pacing_data(path_x, 1);
        }
    }
}

/* React to a sample with CE marks, whether it was completed by a CE report or by a later ACK */
static void c4_update_and_check_ecn(picoquic_path_t* path_x, c4_state_t* c4_state)
{
    if (c4_update_ecn_alpha(path_x, c4_state)) {
        if (c4_state->alg_state == c4_initial) {
            /* An Initial entered from a push starts near the path rate: CE ends it, as a loss would */
            if ((c4_state->is_initial_after_push
                && c4_state->nb_packets_in_startup > C4_NB_PACKETS_BEFORE_LOSS) ||
                (c4_state->recent_delay_excess > 0
                && c4_state->nb_eras_no_increase > 1
                && c4_state->push_rate_old >= c4_state->nominal_rate)) {
                c4_exit_initial(path_x, c4_state);
            }
        }
        else {
            c4_notify_congestion(path_x, c4_state, c4_congestion_ecn);
        }
    }
}

/*
 * Properly implementing c4 requires managing a number of
 * signals, such as packet losses or acknowledgements. We attempt
 * to condensate all that in a single API, which could be shared
 * by many different congestion control algorithms.
 */
void c4_notify(
    picoquic_cnx_t* UNUSED(cnx), picoquic_path_t* path_x,
    picoquic_congestion_notification_t notification,
    picoquic_per_ack_state_t * ack_state,
    uint64_t current_time)
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(cnx);
#endif
    c4_state_t* c4_state = (c4_state_t*)path_x->congestion_alg_state;
    path_x->is_cc_data_updated = 1;

    if (ack_state != NULL && ack_state->pc != picoquic_packet_context_application) {
        return;
    }

    if (c4_state != NULL) {
        switch (notification) {
        case picoquic_congestion_notification_acknowledgement:
            /* A clean ACK may complete a sample that holds earlier CE marks */
            c4_update_and_check_ecn(path_x, c4_state);
            c4_handle_ack(path_x, c4_state, ack_state, current_time);
            c4_apply_rate_and_cwin(path_x, c4_state);
            break;
        case picoquic_congestion_notification_ecn_ec:
            /* TODO: ECN is special? Implement the prague logic */
            c4_update_and_check_ecn(path_x, c4_state);
            break;
        case picoquic_congestion_notification_repeat:
            c4_update_loss_rate(path_x, c4_state, ack_state->lost_packet_number, 0);
            if (c4_state->alg_state == c4_recovery && ack_state->lost_packet_number < c4_state->era_sequence) {
                /* Do not react again to losses of packets sent before entering recovery */
                break;
            }

            if (c4_state->loss_rate > C4_LOSS_THRESHOLD) {
                if (c4_state->alg_state == c4_initial) {
                    c4_initial_handle_loss(path_x, c4_state);
                }
                else {
                    c4_notify_congestion(path_x, c4_state, c4_congestion_loss);
                }
            }
            break;
        case picoquic_congestion_notification_timeout:
            /* Treat timeout as PTO: no impact on congestion control */
            break;
        case picoquic_congestion_notification_persistent_congestion:
            c4_on_persistent_congestion(path_x, c4_state, current_time);
            break;
        case picoquic_congestion_notification_spurious_repeat:
            /* Timeouts are not counted as losses */
            if (!ack_state->is_timer_loss) {
                c4_on_spurious_loss(path_x, c4_state, ack_state->lost_packet_number);
            }
            break;
        case picoquic_congestion_notification_rtt_measurement:
            c4_update_rtt(path_x, c4_state, ack_state->rtt_measurement);
            if (c4_state->alg_state == c4_initial) {
                c4_initial_handle_rtt_excess(path_x, c4_state);
                c4_apply_rate_and_cwin(path_x, c4_state);
            }
            else {
                c4_handle_rtt_excess(path_x, c4_state);
            }
            break;
        case picoquic_congestion_notification_lost_feedback:
            break;
        case picoquic_congestion_notification_cwin_blocked:
            break;
        case picoquic_congestion_notification_reset:
            c4_reset(c4_state, path_x, c4_state->option_string);
            /* No rate estimate after the reset, pace from the initial cwin */
            picoquic_update_pacing_data(path_x, 1);
            break;
        case picoquic_congestion_notification_spurious_reset:
            c4_reset_spurious(c4_state, path_x);
            break;
        case picoquic_congestion_notification_seed_cwin:
            c4_seed_cwin(path_x, c4_state, ack_state->nb_bytes_acknowledged, current_time);
            c4_apply_rate_and_cwin(path_x, c4_state);
            break;
        default:
            /* ignore */
            break;
        }
    }
}

/* Release the state of the congestion control algorithm */
void c4_delete(picoquic_path_t* path_x)
{
    if (path_x->congestion_alg_state != NULL) {
        free(path_x->congestion_alg_state);
        path_x->congestion_alg_state = NULL;
    }
}

/* Observe the state of congestion control */
void c4_observe(picoquic_path_t* path_x, uint64_t* cc_state, uint64_t* cc_param)
{
    c4_state_t* c4_state = (c4_state_t*)path_x->congestion_alg_state;
    *cc_state = (uint64_t)c4_state->alg_state;
    *cc_param = c4_state->nominal_max_rtt;
}

/* Definition record for the C4 CC algorithm */
#define C4_ID "c4" 

picoquic_congestion_algorithm_t c4_algorithm_struct = {
    C4_ID, PICOQUIC_CC_ALGO_NUMBER_C4, PICOQUIC_ECN_ECT_0,
    c4_init,
    c4_notify,
    c4_delete,
    c4_observe
};

picoquic_congestion_algorithm_t* c4_algorithm = &c4_algorithm_struct;
