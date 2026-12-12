/*
* Author: Christian Huitema
* Copyright (c) 2019, Private Octopus, Inc.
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

#define PICOQUIC_CUBIC_C 0.4
#define PICOQUIC_CUBIC_BETA_ECN (7.0 / 8.0)
#define PICOQUIC_CUBIC_BETA (3.0 / 4.0)
/* Multiplicative decrease factor of RFC 9438, used when the "R" or "A"
 * option is set. */
#define PICOQUIC_CUBIC_BETA_RFC9438 0.7
/* ABE, Alternative Backoff with ECN (RFC 8511): beta_ecn used in congestion
 * avoidance when the peer reports ECN-CE marks. RFC 8511 section 3.1 reports
 * that "CUBIC connections benefit from beta_{ecn} of 0.85". */
#define PICOQUIC_CUBIC_BETA_ABE 0.85

/*
 * Options, set with the congestion control option string:
 *
 *  R       Standard CUBIC backoff: the window is reduced to 0.7 x cwnd on
 *          both packet loss and ECN-CE marks.
 *  A       Enable ABE (RFC 8511). In congestion avoidance, an ECN-CE
 *          notification reduces the window by beta_ecn = 0.85 instead of
 *          beta_loss = 0.7. As recommended in RFC 8511 section 4, ABE is
 *          not applied while in slow start (cwnd < ssthresh).
 *  E<nn>   Run ABE with a different value of beta_ecn = nn/100, e.g. "E80"
 *          for 0.8. RFC 8511 recommends 0.85 for CUBIC, but other values
 *          in the range [0.7, 0.85] can also be tried.
 *
 * Without options, the classic picoquic behavior is kept: a single factor of
 * 7/8 for both loss and ECN-CE.
 */

typedef enum {
    picoquic_cubic_alg_slow_start = 0,
    picoquic_cubic_alg_recovery,
    picoquic_cubic_alg_congestion_avoidance
} picoquic_cubic_alg_state_t;

typedef struct st_picoquic_cubic_state_t {
    picoquic_cubic_alg_state_t alg_state;
    uint64_t recovery_sequence;
    uint64_t start_of_epoch;
    uint64_t previous_start_of_epoch;
    uint64_t previous_alg_state;
    uint64_t previous_ssthresh;
    uint64_t previous_cwin;
    double K;
    double W_max;
    double W_last_max;
    double W_reno;
    uint64_t ssthresh;
    picoquic_min_max_rtt_t rtt_filter;
    char const* option_string;
    int is_rfc9438;      /* use the RFC 9438 decrease rules, see "R" option */
    int is_abe_enabled;  /* use beta_ecn on ECN-CE, see "A" option */
    double beta_loss;    /* multiplicative decrease on loss */
    double beta_ecn;     /* multiplicative decrease on ECN-CE */
    double reno_alpha;   /* additive increase of the Reno-friendly estimate */
    uint64_t cwin_prior; /* cwin before the last decrease */
    uint64_t nb_loss_backoff;
    uint64_t nb_ecn_backoff;
    /* State before the last reset, restored if the reset is spurious */
    picoquic_cubic_alg_state_t pre_reset_alg_state;
    uint64_t pre_reset_ssthresh;
    double pre_reset_W_max;
    double pre_reset_W_last_max;
} picoquic_cubic_state_t;

static void cubic_set_options(picoquic_cubic_state_t* cubic_state)
{
    char const* x = cubic_state->option_string;

    cubic_state->beta_loss = PICOQUIC_CUBIC_BETA_ECN;
    cubic_state->beta_ecn = 0;

    if (x != NULL) {
        char c;
        while ((c = *x) != 0) {
            x++;
            switch (c) {
            case 'R':
                cubic_state->is_rfc9438 = 1;
                break;
            case 'A':
                cubic_state->is_rfc9438 = 1;
                cubic_state->is_abe_enabled = 1;
                break;
            case 'E': {
                int v = 0;
                while ((c = *x) >= '0' && c <= '9') {
                    v = 10 * v + (c - '0');
                    x++;
                }
                if (v > 0 && v < 100) {
                    cubic_state->is_rfc9438 = 1;
                    cubic_state->is_abe_enabled = 1;
                    cubic_state->beta_ecn = ((double)v) / 100.0;
                }
                break;
            }
            default:
                break;
            }
        }
    }
    if (cubic_state->is_rfc9438) {
        cubic_state->beta_loss = PICOQUIC_CUBIC_BETA_RFC9438;
    }
    if (!cubic_state->is_abe_enabled) {
        cubic_state->beta_ecn = cubic_state->beta_loss;
    }
    else if (cubic_state->beta_ecn == 0) {
        cubic_state->beta_ecn = PICOQUIC_CUBIC_BETA_ABE;
    }
}

static void cubic_reset(picoquic_cubic_state_t* cubic_state, picoquic_path_t* path_x, uint64_t current_time) {
    picoquic_cubic_alg_state_t pre_reset_alg_state = cubic_state->alg_state;
    uint64_t pre_reset_ssthresh = cubic_state->ssthresh;
    double pre_reset_W_max = cubic_state->W_max;
    double pre_reset_W_last_max = cubic_state->W_last_max;
    char const* option_string = cubic_state->option_string;
    memset(&cubic_state->rtt_filter, 0, sizeof(picoquic_min_max_rtt_t));
    memset(cubic_state, 0, sizeof(picoquic_cubic_state_t));
    cubic_state->option_string = option_string;
    cubic_set_options(cubic_state);
    cubic_state->reno_alpha = 1.0;
    cubic_state->pre_reset_alg_state = pre_reset_alg_state;
    cubic_state->pre_reset_ssthresh = pre_reset_ssthresh;
    cubic_state->pre_reset_W_max = pre_reset_W_max;
    cubic_state->pre_reset_W_last_max = pre_reset_W_last_max;
    path_x->cwin = PICOQUIC_CWIN_INITIAL;
    cubic_state->alg_state = picoquic_cubic_alg_slow_start;
    cubic_state->ssthresh = UINT64_MAX;
    cubic_state->W_last_max = (double)cubic_state->ssthresh / (double)path_x->send_mtu;
    cubic_state->W_max = cubic_state->W_last_max;
    cubic_state->start_of_epoch = current_time;
    cubic_state->previous_start_of_epoch = current_time;
    cubic_state->previous_alg_state = cubic_state->alg_state;
    cubic_state->previous_cwin = path_x->cwin;
    cubic_state->previous_ssthresh = UINT64_MAX;
    cubic_state->W_reno = PICOQUIC_CWIN_INITIAL;
    cubic_state->recovery_sequence = 0;
}

static void cubic_init(picoquic_path_t* path_x, char const* option_string, uint64_t current_time)
{
    /* Initialize the state of the congestion control algorithm */
    picoquic_cubic_state_t* cubic_state = (picoquic_cubic_state_t*)malloc(sizeof(picoquic_cubic_state_t));
    path_x->congestion_alg_state = (void*)cubic_state;
    if (cubic_state != NULL) {
        memset(cubic_state, 0, sizeof(picoquic_cubic_state_t));
        cubic_state->option_string = option_string;
        cubic_reset(cubic_state, path_x, current_time);
    }
}

static double cubic_root(double x)
{
    /* First find an approximation */
    double v = 1;
    double y = 1.0;
    double y2;
    double y3;

    /*
     * v = 1
     *
     * x = (cubic_state->W_max * (1.0 - PICOQUIC_CUBIC_BETA)) / PICOQUIC_CUBIC_C
     * PICOQUIC_CUBIC_C = 0.4
     * (1.0 - PICOQUIC_CUBIC_BETA) = 1 - 7/8 = 1/8
     *
     * v > x * 8
     * 1 > (cubic_state->W_max * (1/8) / 0.4) * 8
     * cubic_state->W_max < 2/5
     */
    while (v > x * 8) {
        v /= 8;
        y /= 2;
    }

    while (v < x) {
        v *= 8;
        y *= 2;
    }

    for (int i = 0; i < 3; i++) {
        y2 = y * y;
        y3 = y2 * y;
        y += (x - y3) / (3.0*y2);
    }

    return y;
}

/* Compute W_cubic(t) = C * (t - K) ^ 3 + W_max */
static double cubic_W_cubic(
    picoquic_cubic_state_t* cubic_state,
    uint64_t current_time)
{
    double delta_t_sec = ((double)(current_time - cubic_state->start_of_epoch) / 1000000.0) - cubic_state->K;
    double W_cubic = (PICOQUIC_CUBIC_C * (delta_t_sec * delta_t_sec * delta_t_sec)) + cubic_state->W_max;

    return W_cubic;
}

/* On entering congestion avoidance, need to compute the new coefficients
 * of the cubic curve */
static void cubic_enter_avoidance(
    picoquic_cubic_state_t* cubic_state,
    uint64_t current_time)
{
    cubic_state->K = cubic_root(cubic_state->W_max*(1.0 - cubic_state->beta_loss) / PICOQUIC_CUBIC_C);
    cubic_state->alg_state = picoquic_cubic_alg_congestion_avoidance;
    cubic_state->start_of_epoch = current_time;
    cubic_state->previous_start_of_epoch = cubic_state->start_of_epoch;
}

/* RFC 9002 7.6.2: collapse to the minimum window, and slow start up to ssthresh. */
static void cubic_enter_persistent_congestion(picoquic_path_t* path_x, picoquic_cubic_state_t* cubic_state, uint64_t current_time)
{
    path_x->cwin = PICOQUIC_CWIN_MINIMUM;
    cubic_state->previous_start_of_epoch = cubic_state->start_of_epoch;
    cubic_state->start_of_epoch = current_time;
    cubic_state->alg_state = picoquic_cubic_alg_slow_start;
}

/* The recovery state last 1 RTT, during which parameters will be frozen
 */
static void cubic_enter_recovery(picoquic_cnx_t * cnx,
    picoquic_path_t* path_x,
    picoquic_congestion_notification_t notification,
    picoquic_cubic_state_t* cubic_state,
    uint64_t current_time)
{
    cubic_state->recovery_sequence = picoquic_cc_get_sequence_number(cnx, path_x);
    cubic_state->previous_start_of_epoch = cubic_state->start_of_epoch;
    cubic_state->previous_alg_state = cubic_state->alg_state;
    cubic_state->previous_ssthresh = cubic_state->ssthresh;
    cubic_state->previous_cwin = path_x->cwin;
    /* Pick the multiplicative decrease factor. With ABE (RFC 8511), ECN-CE
     * marks get the gentler beta_ecn, but only in congestion avoidance:
     * RFC 8511 section 4 does not recommend ABE when cwnd < ssthresh. */
    double beta = cubic_state->beta_loss;
    if (notification == picoquic_congestion_notification_ecn_ec) {
        if (cubic_state->is_abe_enabled && cubic_state->alg_state != picoquic_cubic_alg_slow_start) {
            beta = cubic_state->beta_ecn;
        }
        cubic_state->nb_ecn_backoff++;
    }
    else {
        cubic_state->nb_loss_backoff++;
    }
    double W_epoch;
    cubic_state->cwin_prior = path_x->cwin;
    /* Update similar to new reno, but different beta */
    cubic_state->W_max = (double)path_x->cwin / (double)path_x->send_mtu;
    if (cubic_state->is_rfc9438) {
        /* RFC 9438, section 4.6 and 4.7: the window restarts from
         * cwnd * beta, fast convergence only lowers W_max. */
        W_epoch = cubic_state->W_max * beta;
        if (cubic_state->W_max < cubic_state->W_last_max) {
            cubic_state->W_last_max = cubic_state->W_max;
            cubic_state->W_max = cubic_state->W_max * (1.0 + beta) / 2.0;
        }
        else {
            cubic_state->W_last_max = cubic_state->W_max;
        }
    }
    else {
        /* Apply fast convergence */
        if (cubic_state->W_max < cubic_state->W_last_max) {
            cubic_state->W_last_max = cubic_state->W_max;
            cubic_state->W_max = cubic_state->W_max * beta;
        }
        else {
            cubic_state->W_last_max = cubic_state->W_max;
        }
        W_epoch = cubic_state->W_max * beta;
    }
    /* Compute the new ssthresh */
    cubic_state->ssthresh = (uint64_t)(W_epoch * (double)path_x->send_mtu);
    if (cubic_state->ssthresh < PICOQUIC_CWIN_MINIMUM) {
        /* If things are that bad, fall back to slow start */

        cubic_state->alg_state = picoquic_cubic_alg_slow_start;
        if (notification == picoquic_congestion_notification_persistent_congestion) {
            /* A finite ssthresh keeps the bandwidth estimate from undoing the collapse. */
            cubic_state->ssthresh = PICOQUIC_CWIN_MINIMUM;
        }
        else {
            cubic_state->ssthresh = UINT64_MAX;
            path_x->is_ssthresh_initialized = 0;
            /* Only use peaks measured after the collapse: an old one would restore a large window */
            path_x->peak_bandwidth_estimate = 0;
        }
        cubic_state->previous_start_of_epoch = cubic_state->start_of_epoch;
        cubic_state->start_of_epoch = current_time;
        cubic_state->W_reno = PICOQUIC_CWIN_MINIMUM;
        path_x->cwin = PICOQUIC_CWIN_MINIMUM;
    }
    else {
        if (notification == picoquic_congestion_notification_persistent_congestion) {
            cubic_enter_persistent_congestion(path_x, cubic_state, current_time);
        }
        else {
            /* Enter congestion avoidance immediately */
            cubic_enter_avoidance(cubic_state, current_time);
            if (cubic_state->is_rfc9438) {
                /* K = cubic_root((W_max - cwnd_epoch)/C), RFC 9438 section 4.2,
                 * so that W_cubic(0) is the reduced window. */
                cubic_state->K = cubic_root((cubic_state->W_max - W_epoch) / PICOQUIC_CUBIC_C);
            }
            /* Compute the initial window for both Reno and Cubic */
            double W_cubic = cubic_W_cubic(cubic_state, current_time);
            uint64_t win_cubic = (uint64_t)(W_cubic * (double)path_x->send_mtu);
            if (cubic_state->is_rfc9438) {
                /* RFC 9438 section 4.3: W_est starts at cwnd_epoch and grows
                 * with alpha_cubic until it reaches the prior cwnd. */
                cubic_state->W_reno = W_epoch * (double)path_x->send_mtu;
                cubic_state->reno_alpha = 3.0 * (1.0 - beta) / (1.0 + beta);
            }
            else {
                cubic_state->W_reno = ((double)path_x->cwin) / 2.0;
            }

            /* The formulas that compute "W_cubic" at the beginning of congestion avoidance
            * guarantee that "w_cubic" is larger than "w_reno" even if "fast convergence"
            * is applied as long as "beta_cubic" is greater than
            * (-1 + sqrt(1+4))/2, about 0.618033988749895.
            * Since beta_cubic is set to 3/4, we do not need to compare "w_cubic" and
            * "w_reno" to pick the largest. */
            path_x->cwin = (cubic_state->is_rfc9438) ? (uint64_t)cubic_state->W_reno : win_cubic;
        }
    }
}

/* On spurious repeat notification, restore the previous congestion control.
 * If the previous state was slow start, we get back to slow start with
 * exactly the initial parameters. Otherwise,
 * we assume that K is still valid -- we only update it after exiting recovery.
 * Set cwin to the value of W_max before the recovery event
 * Set W_max to W_max_last, i.e. the value before the recovery event
 * Set the epoch back to where it was, by computing the inverse of the
 * W_cubic formula */
static void cubic_correct_spurious(picoquic_path_t* path_x,
    picoquic_cubic_state_t* cubic_state,
    uint64_t current_time)
{
    if (cubic_state->ssthresh != UINT64_MAX) {
        cubic_state->W_max = cubic_state->W_last_max;
        cubic_state->start_of_epoch = cubic_state->previous_start_of_epoch;
        cubic_state->alg_state = cubic_state->previous_alg_state;
        if (cubic_state->alg_state != picoquic_cubic_alg_slow_start) {
            cubic_enter_avoidance(cubic_state, cubic_state->previous_start_of_epoch);
            double W_cubic = cubic_W_cubic(cubic_state, current_time);
            cubic_state->W_reno = W_cubic * (double)path_x->send_mtu;
            cubic_state->ssthresh = (uint64_t)(cubic_state->W_max * ((cubic_state->is_rfc9438) ? cubic_state->beta_loss : PICOQUIC_CUBIC_BETA) * (double)path_x->send_mtu);
            path_x->cwin = (uint64_t)cubic_state->W_reno;
        }
        else {
            cubic_state->ssthresh = cubic_state->previous_ssthresh;
            path_x->cwin = cubic_state->previous_cwin;
            cubic_state->W_reno = (double)cubic_state->previous_cwin;
        }
    }
}

/* Back to the address used before a spurious reset. Slow start resumes at the old cwin and ssthresh;
 * congestion avoidance restarts the curve at the old cwin, as if it was the plateau W_max.
 * In both cases, losses of packets sent before the restore are ignored. */
static void cubic_reset_spurious(picoquic_cnx_t* cnx, picoquic_path_t* path_x,
    picoquic_cubic_state_t* cubic_state, uint64_t current_time)
{
    picoquic_cubic_alg_state_t pre_reset_alg_state = cubic_state->pre_reset_alg_state;
    uint64_t pre_reset_ssthresh = cubic_state->pre_reset_ssthresh;
    double pre_reset_W_max = cubic_state->pre_reset_W_max;
    double pre_reset_W_last_max = cubic_state->pre_reset_W_last_max;

    cubic_reset(cubic_state, path_x, current_time);
    if (path_x->pre_reset.is_valid && path_x->pre_reset.cwin > PICOQUIC_CWIN_INITIAL) {
        path_x->cwin = path_x->pre_reset.cwin;
        cubic_state->ssthresh = pre_reset_ssthresh;
        cubic_state->W_reno = (double)path_x->cwin;
        cubic_state->W_last_max = pre_reset_W_last_max;
        if (pre_reset_alg_state != picoquic_cubic_alg_slow_start) {
            cubic_state->W_max = (double)path_x->cwin / (double)path_x->send_mtu;
            cubic_enter_avoidance(cubic_state, current_time);
            cubic_state->K = 0;
        }
        else {
            /* Used when slow start reaches a finite ssthresh */
            cubic_state->W_max = pre_reset_W_max;
        }
        path_x->is_ssthresh_initialized = (cubic_state->ssthresh != UINT64_MAX);
        cubic_state->previous_alg_state = cubic_state->alg_state;
        cubic_state->previous_ssthresh = cubic_state->ssthresh;
        cubic_state->previous_cwin = path_x->cwin;
        cubic_state->recovery_sequence = picoquic_cc_get_sequence_number(cnx, path_x);
    }
}

/*
 * Properly implementing Cubic requires managing a number of
 * signals, such as packet losses or acknowledgements. We attempt
 * to condensate all that in a single API, which could be shared
 * by many different congestion control algorithms.
 */
static void cubic_notify(
    picoquic_cnx_t* cnx, picoquic_path_t* path_x,
    picoquic_congestion_notification_t notification,
    picoquic_per_ack_state_t * ack_state,
    uint64_t current_time)
{
    picoquic_cubic_state_t* cubic_state = (picoquic_cubic_state_t*)path_x->congestion_alg_state;
    path_x->is_cc_data_updated = 1;

    if (cubic_state != NULL) {
        switch (notification) {
            /* RTT measurements will happen before acknowledgement is signalled */
            case picoquic_congestion_notification_acknowledgement:
                switch (cubic_state->alg_state) {
                    case picoquic_cubic_alg_slow_start:
                        if (cubic_state->ssthresh == UINT64_MAX) {
                            /* Increase cwin based on bandwidth estimation. */
                            path_x->cwin = picoquic_cc_update_target_cwin_estimation(path_x);
                        }

                        if (path_x->last_time_acked_data_frame_sent > path_x->last_sender_limited_time) {
                            //if (path_x->bytes_in_transit > path_x->cwin) {
                                path_x->cwin += picoquic_cc_slow_start_increase_ex(path_x, ack_state->nb_bytes_acknowledged, 0);

                                /* if cnx->cwin exceeds SSTHRESH, exit and go to CA */
                                if (path_x->cwin >= cubic_state->ssthresh) {
                                    cubic_state->W_reno = ((double)path_x->cwin) / 2.0;
                                    path_x->is_ssthresh_initialized = 1;
                                    cubic_enter_avoidance(cubic_state, current_time);
                                }
                            //}
                        }
                        break;
                    /* TODO discuss
                     * picoquic_cubic_alg_recovery is not entered anyway
                     */
                    case picoquic_cubic_alg_recovery:
                        /* exit recovery, move to CA or SS, depending on CWIN */
                        cubic_state->alg_state = picoquic_cubic_alg_slow_start;
                        path_x->cwin += ack_state->nb_bytes_acknowledged;
                        /* if cnx->cwin exceeds SSTHRESH, exit and go to CA */
                        if (path_x->cwin >= cubic_state->ssthresh) {
                            cubic_state->alg_state = picoquic_cubic_alg_congestion_avoidance;
                        }
                        break;
                    case picoquic_cubic_alg_congestion_avoidance:
                        if (path_x->last_time_acked_data_frame_sent > path_x->last_sender_limited_time) {
                            double W_cubic;
                            uint64_t win_cubic;
                            /* Protection against limited senders. */
                            if (cubic_state->start_of_epoch < path_x->last_sender_limited_time) {
                                cubic_state->start_of_epoch = path_x->last_sender_limited_time;
                            }
                            /* Compute the cubic formula */
                            W_cubic = cubic_W_cubic(cubic_state, current_time);
                            win_cubic = (uint64_t)(W_cubic * (double)path_x->send_mtu);
                            /* Also compute the Reno formula */
                            cubic_state->W_reno += cubic_state->reno_alpha * ((double)ack_state->nb_bytes_acknowledged) * ((double)path_x->send_mtu) / cubic_state->W_reno;
                            if (cubic_state->W_reno >= (double)cubic_state->cwin_prior) {
                                cubic_state->reno_alpha = 1.0;
                            }

                            /* Pick the largest */
                            if ((double)win_cubic > cubic_state->W_reno) {
                                /* if cubic is larger than threshold, switch to cubic mode */
                                path_x->cwin = win_cubic;
                            }
                            else {
                                path_x->cwin = (uint64_t)cubic_state->W_reno;
                            }
                        }
                        break;
                }
                break;
            case picoquic_congestion_notification_repeat:
            case picoquic_congestion_notification_timeout:
            case picoquic_congestion_notification_ecn_ec:
                switch (cubic_state->alg_state) {
                    case picoquic_cubic_alg_slow_start:
                        /* For compatibility with Linux-TCP deployments, we implement a filter so
                         * Cubic will only back off after repeated losses, not just after a single loss.
                         */
                        if ((notification == picoquic_congestion_notification_ecn_ec ||
                            picoquic_cc_hystart_loss_test(&cubic_state->rtt_filter, notification, ack_state->lost_packet_number, PICOQUIC_SMOOTHED_LOSS_THRESHOLD)) &&
                            (current_time - cubic_state->start_of_epoch > path_x->smoothed_rtt ||
                                cubic_state->recovery_sequence <= picoquic_cc_get_ack_number(cnx, path_x))) {
                            path_x->is_ssthresh_initialized = 1;
                            cubic_enter_recovery(cnx, path_x, notification, cubic_state, current_time);
                        }
                        break;
                    case picoquic_cubic_alg_recovery:
                    case picoquic_cubic_alg_congestion_avoidance:
                        /* For compatibility with Linux-TCP deployments, we implement a filter so
                         * Cubic will only back off after repeated losses, not just after a single loss.
                         */
                        if (ack_state->lost_packet_number >= cubic_state->recovery_sequence &&
                            (notification == picoquic_congestion_notification_ecn_ec ||
                                picoquic_cc_hystart_loss_test(&cubic_state->rtt_filter, notification, ack_state->lost_packet_number, PICOQUIC_SMOOTHED_LOSS_THRESHOLD))) {
                            /* Re-enter recovery */
                            cubic_enter_recovery(cnx, path_x, notification, cubic_state, current_time);
                        }
                        break;
                }
                break;
            case picoquic_congestion_notification_persistent_congestion:
                /* Not filtered: if the losses of the same ACK entered recovery, keep their ssthresh and only collapse the window. */
                if (ack_state->lost_packet_number >= cubic_state->recovery_sequence) {
                    path_x->is_ssthresh_initialized = 1;
                    cubic_enter_recovery(cnx, path_x, notification, cubic_state, current_time);
                }
                else {
                    cubic_enter_persistent_congestion(path_x, cubic_state, current_time);
                }
                break;
            case picoquic_congestion_notification_spurious_repeat:
                /* Reset CWIN based on ssthresh, not based on current value. */
                cubic_correct_spurious(path_x, cubic_state, current_time);
                break;
            case picoquic_congestion_notification_rtt_measurement:
                if (cubic_state->alg_state == picoquic_cubic_alg_slow_start &&
                    cubic_state->ssthresh == UINT64_MAX) {

                    /* HyStart. */
                    /* Using RTT increases as signal to get out of initial slow start */
                    if (picoquic_cc_hystart_test(&cubic_state->rtt_filter, (cnx->is_time_stamp_enabled) ? ack_state->one_way_delay : ack_state->rtt_measurement,
                            cnx->path[0]->pacing.packet_time_microsec, current_time, cnx->is_time_stamp_enabled)) {
                        /* RTT increased too much, get out of slow start! */

                        if (cubic_state->rtt_filter.rtt_filtered_min > PICOQUIC_TARGET_RENO_RTT){
                            double correction;
                            if (cubic_state->rtt_filter.rtt_filtered_min > PICOQUIC_TARGET_SATELLITE_RTT) {
                                correction = (double)PICOQUIC_TARGET_SATELLITE_RTT / (double)cubic_state->rtt_filter.rtt_filtered_min;
                            }
                            else {
                                correction = (double)PICOQUIC_TARGET_RENO_RTT / (double)cubic_state->rtt_filter.rtt_filtered_min;
                            }
                            uint64_t base_window = (uint64_t)(correction * (double)path_x->cwin);
                            uint64_t delta_window = path_x->cwin - base_window;
                            path_x->cwin -= (delta_window / 2);
                        }
                        else {
                            /* In the general case, compensate for the growth of the window after the acknowledged packet was sent. */
                            path_x->cwin /= 2;
                        }

                        cubic_state->ssthresh = path_x->cwin;
                        cubic_state->W_max = (double)path_x->cwin / (double)path_x->send_mtu;
                        cubic_state->W_last_max = cubic_state->W_max;
                        cubic_state->W_reno = ((double)path_x->cwin);
                        path_x->is_ssthresh_initialized = 1;
                        /* enter recovery to ignore the losses expected if the window grew
                        * too large after the acknowleded packet was sent. */
                        cubic_enter_recovery(cnx, path_x, notification, cubic_state, current_time);
                        /* apply a correction to enter the test phase immediately */
                        uint64_t K_micro = (uint64_t)(cubic_state->K * 1000000.0);
                        if (K_micro > current_time) {
                            cubic_state->K = ((double)current_time) / 1000000.0;
                            cubic_state->start_of_epoch = 0;
                        }
                        else {
                            cubic_state->start_of_epoch = current_time - K_micro;
                        }
                    }
                }
                break;
            case picoquic_congestion_notification_seed_cwin:
                if (cubic_state->alg_state == picoquic_cubic_alg_slow_start) {
                    if (cubic_state->ssthresh == UINT64_MAX) {
                        if (path_x->cwin < ack_state->nb_bytes_acknowledged) {
                            path_x->cwin = ack_state->nb_bytes_acknowledged;
                        }
                        cubic_state->ssthresh = ack_state->nb_bytes_acknowledged;
                        cubic_state->W_max = (double)path_x->cwin / (double)path_x->send_mtu;
                        cubic_state->W_last_max = cubic_state->W_max;
                        cubic_state->W_reno = ((double)path_x->cwin);
                        path_x->is_ssthresh_initialized = 1;
                        cubic_enter_avoidance(cubic_state, current_time);
                    }
                }
                break;
            /*
             * cover cubic_reset().
             */
            case picoquic_congestion_notification_reset:
                cubic_reset(cubic_state, path_x, current_time);
                break;
            case picoquic_congestion_notification_spurious_reset:
                cubic_reset_spurious(cnx, path_x, cubic_state, current_time);
                break;
            default:
                break;

        }

        /* Compute pacing data */
        picoquic_update_pacing_data(path_x, cubic_state->alg_state == picoquic_cubic_alg_slow_start &&
            cubic_state->ssthresh == UINT64_MAX);
    }
}
/* Exit slow start on either long delay of high loss
 */
static void dcubic_exit_slow_start(
    picoquic_cnx_t* cnx, picoquic_path_t* path_x,
    picoquic_congestion_notification_t notification,
    picoquic_cubic_state_t* cubic_state,
    uint64_t current_time)
{
    if (cubic_state->ssthresh == UINT64_MAX) {
        path_x->is_ssthresh_initialized = 1;
        cubic_state->ssthresh = path_x->cwin;
        cubic_state->W_max = (double)path_x->cwin / (double)path_x->send_mtu;
        cubic_state->W_last_max = cubic_state->W_max;
        cubic_state->W_reno = ((double)path_x->cwin);
        cubic_enter_avoidance(cubic_state, current_time);
        /* apply a correction to enter the test phase immediately */
        uint64_t K_micro = (uint64_t)(cubic_state->K * 1000000.0);
        if (K_micro > current_time) {
            cubic_state->K = ((double)current_time) / 1000000.0;
            cubic_state->start_of_epoch = 0;
        }
        else {
            cubic_state->start_of_epoch = current_time - K_micro;
        }
    }
    else {
        if (current_time - cubic_state->start_of_epoch > path_x->smoothed_rtt ||
            cubic_state->recovery_sequence <= picoquic_cc_get_ack_number(cnx, path_x)) {
            /* re-enter recovery if this is a new event */
            cubic_enter_recovery(cnx, path_x, notification, cubic_state, current_time);
        }
    }
}

/*
 * Define delay-based Cubic, dcubic, and alternative congestion control protocol similar to Cubic but 
 * using delay measurements instead of reacting to packet losses. This is a quic hack, intended for
 * trials of a lossy satellite networks.
 */
static void dcubic_notify(
    picoquic_cnx_t* cnx, picoquic_path_t* path_x,
    picoquic_congestion_notification_t notification,
    picoquic_per_ack_state_t * ack_state,
    uint64_t current_time)
{
    picoquic_cubic_state_t* cubic_state = (picoquic_cubic_state_t*)path_x->congestion_alg_state;
    path_x->is_cc_data_updated = 1;
    if (cubic_state != NULL) {
        switch (notification) {
            case picoquic_congestion_notification_repeat:
            case picoquic_congestion_notification_timeout:
                switch (cubic_state->alg_state) {
                    case picoquic_cubic_alg_slow_start:
                        /* In contrast to Cubic, only exit on high losses */
                        if (picoquic_cc_hystart_loss_test(&cubic_state->rtt_filter, notification, ack_state->lost_packet_number, PICOQUIC_SMOOTHED_LOSS_THRESHOLD)) {
                            dcubic_exit_slow_start(cnx, path_x, notification, cubic_state, current_time);
                        }
                        break;
                    case picoquic_cubic_alg_recovery:
                        break;
                    case picoquic_cubic_alg_congestion_avoidance:
                        /* In contrast to Cubic, only exit on high losses */
                        if (picoquic_cc_hystart_loss_test(&cubic_state->rtt_filter, notification, ack_state->lost_packet_number, PICOQUIC_SMOOTHED_LOSS_THRESHOLD) &&
                            ack_state->lost_packet_number > cubic_state->recovery_sequence) {
                            /* re-enter recovery */
                            cubic_enter_recovery(cnx, path_x, notification, cubic_state, current_time);
                        }
                        break;
                }
                break;
            case picoquic_congestion_notification_rtt_measurement:
                switch (cubic_state->alg_state) {
                    case picoquic_cubic_alg_slow_start:
                        /* if in slow start, increase the window for long delay RTT */
                        if (path_x->rtt_min > PICOQUIC_TARGET_RENO_RTT && cubic_state->ssthresh == UINT64_MAX) {
                            path_x->cwin = picoquic_cc_update_cwin_for_long_rtt(path_x);
                        }

                        /* HyStart. */
                        /* Using RTT increases as congestion signal. This is used
                         * for getting out of slow start, but also for ending a cycle
                         * during congestion avoidance */
                        if (picoquic_cc_hystart_test(&cubic_state->rtt_filter, (cnx->is_time_stamp_enabled) ? ack_state->one_way_delay : ack_state->rtt_measurement,
                            cnx->path[0]->pacing.packet_time_microsec, current_time, cnx->is_time_stamp_enabled)) {
                            dcubic_exit_slow_start(cnx, path_x, notification, cubic_state, current_time);
                        }
                        break;
                    case picoquic_cubic_alg_recovery:
                        /* if in slow start, increase the window for long delay RTT */
                        if (path_x->rtt_min > PICOQUIC_TARGET_RENO_RTT && cubic_state->ssthresh == UINT64_MAX) {
                            path_x->cwin = picoquic_cc_update_cwin_for_long_rtt(path_x);
                        }
                        /* continue */
                    case picoquic_cubic_alg_congestion_avoidance:
                        /* Using RTT increases as congestion signal. This is used
                         * for getting out of slow start, but also for ending a cycle
                         * during congestion avoidance */
                        if (picoquic_cc_hystart_test(&cubic_state->rtt_filter, (cnx->is_time_stamp_enabled) ? ack_state->one_way_delay : ack_state->rtt_measurement,
                                cnx->path[0]->pacing.packet_time_microsec, current_time, cnx->is_time_stamp_enabled)) {
                            if (current_time - cubic_state->start_of_epoch > path_x->smoothed_rtt ||
                                cubic_state->recovery_sequence <= picoquic_cc_get_ack_number(cnx, path_x)) {
                                /* re-enter recovery */
                                cubic_enter_recovery(cnx, path_x, notification, cubic_state, current_time);
                            }
                        }
                        break;
                }
                break;
            case picoquic_congestion_notification_spurious_repeat:
                /* In contrast to Cubic, do nothing here */
                break;
            case picoquic_congestion_notification_ecn_ec:
                /* In contrast to Cubic, do nothing here */
                break;
            default:
                cubic_notify(cnx, path_x, notification, ack_state, current_time);
                /* return immediately to avoid calculation of pacing rate twice. */
                return;
        }

        /* Compute pacing data */
        picoquic_update_pacing_data(path_x, 
            cubic_state->alg_state == picoquic_cubic_alg_slow_start && cubic_state->ssthresh == UINT64_MAX);
    }
}


/* Release the state of the congestion control algorithm */
static void cubic_delete(picoquic_path_t* path_x)
{
    if (path_x->congestion_alg_state != NULL) {
        free(path_x->congestion_alg_state);
        path_x->congestion_alg_state = NULL;
    }
}

/* Observe the state of congestion control */

void cubic_observe(picoquic_path_t* path_x, uint64_t* cc_state, uint64_t* cc_param)
{
    picoquic_cubic_state_t* cubic_state = (picoquic_cubic_state_t*)path_x->congestion_alg_state;
    *cc_state = (uint64_t)cubic_state->alg_state;
    *cc_param = (uint64_t)cubic_state->W_max;
}


/* Definition record for the Cubic algorithm */

#define picoquic_cubic_ID "cubic" /* CBIC */
#define picoquic_dcubic_ID "dcubic" /* DBIC */

picoquic_congestion_algorithm_t picoquic_cubic_algorithm_struct = {
    picoquic_cubic_ID, PICOQUIC_CC_ALGO_NUMBER_CUBIC, PICOQUIC_ECN_ECT_0,
    cubic_init,
    cubic_notify,
    cubic_delete,
    cubic_observe
};

picoquic_congestion_algorithm_t picoquic_dcubic_algorithm_struct = {
    picoquic_dcubic_ID, PICOQUIC_CC_ALGO_NUMBER_DCUBIC, PICOQUIC_ECN_ECT_0,
    cubic_init,
    dcubic_notify,
    cubic_delete,
    cubic_observe
};

picoquic_congestion_algorithm_t* picoquic_cubic_algorithm = &picoquic_cubic_algorithm_struct;
picoquic_congestion_algorithm_t* picoquic_dcubic_algorithm = &picoquic_dcubic_algorithm_struct;
