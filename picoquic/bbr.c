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
#include "picoquic_utils.h"

#define RTTJitterBuffer On
#define RTTJitterBufferStartup On
#define RTTJitterBufferProbe On

/*
Implementation of the BBR3 algorithm, tuned for Picoquic.
Initially based on draft-cardwell-iccrg-bbr-congestion-control-02,
now being aligned with https://datatracker.ietf.org/doc/html/draft-ietf-ccwg-bbr-07.
The estimation of min_rtt, ProbeRTT, extra_acked and the offload budget follow
draft-07. The picoquic extensions, most of them described in
https://datatracker.ietf.org/doc/html/draft-huitema-ccwg-bbr-realtime-00,
can be turned off with the option "X", see BBRSetOptions.

Early testing showed that BBR startup phase requires several more RTT
than the Hystart process used in modern versions of Reno or Cubic. BBR
only ramps up the data rate after the first bandwidth measurement is
available, 2*RTT after start, while Reno or Cubic start ramping up
after just 1 RTT. BBR only exits startup if three consecutive RTT
pass without significant BW measurement increase, which not only
adds delay but also creates big queues as data is sent at 2.77 times
the bottleneck rate. This is a tradeoff: longer search for bandwidth in
slow start is less likely to stop too early because of transient
issues, but one high bandwidth and long delay links this translates
to long delays and a big batch of packet losses.

This BBR implementation addresses these issues by switching to
Hystart instead of startup if the RTT is above the Reno target of
250 ms. 
*/

/* Choices left open by the draft:
*
* - ECN: BBR sends ECT(0), and treats the CE marks as packet losses (RFC 3168).
*   The marks are counted from the ACK ECN counters, one MTU per mark. Direct
*   ECN notifications are intentionally not handled a second time. The losses
*   and marks are also checked on each ACK, not only when a packet is lost. More
*   than 20% of CE marks end startup, and count as excess losses when probing.
* - Careful resume: if a BDP is known from a previous connection, startup
*   begins at the corresponding rate and window, with a gain of 1.25. It moves
*   to the regular startup if the measured BDP exceeds the seed by 12.5%.
* - Rate samples: computed by the transport, which ignores the intervals below a
*   fixed minimum. The draft ignores those shorter than min_rtt.
* - ACK frequency: does not depend on the BBR state, except for startup. The
*   draft recommends more frequent ACKs when probing, and prompt ones in ProbeRTT.
*/

/* Timer losses, persistent congestion and spurious losses:
*
* A PTO is not a proof of congestion, BBR does not react to it. Persistent
* congestion (RFC 9002, section 7.6) maps to the RTO of the draft: the CWIN is
* reduced to "bytes in transit + 1 packet" for one round trip, then restored.
*
* The model is saved at the first loss of a round, and restored if all the
* losses since then are found spurious. Timer losses are part of the count,
* because persistent congestion may be based on them, but the model is only
* restored if BBR reacted to at least one of the losses.
*/

typedef enum {
    picoquic_bbr_alg_startup = 0,
    picoquic_bbr_alg_drain,
    /* picoquic_bbr_alg_probe_bw, */
    picoquic_bbr_alg_probe_bw_down,
    picoquic_bbr_alg_probe_bw_cruise,
    picoquic_bbr_alg_probe_bw_refill,
    picoquic_bbr_alg_probe_bw_up,
    picoquic_bbr_alg_probe_rtt,
    picoquic_bbr_alg_startup_long_rtt,
    picoquic_bbr_alg_startup_resume
} picoquic_bbr_alg_state_t;

typedef enum {
    picoquic_bbr_acks_probe_starting = 0,
    picoquic_bbr_acks_probe_stopping,
    picoquic_bbr_acks_refilling,
    picoquic_bbr_acks_probe_feedback,
} picoquic_bbr_ack_phase_t;

/* Constants in BBRv3 */
#define BBRPacingMarginPercent 1 /* discount factor of 1% used to scale BBR.bw to produce BBR.pacing_rate */

#define BBRLossThresh 0.02 /* maximum tolerated packet loss (default: 2%) */
#define BBRStartupFullLossCnt 6 /* losses, or as an extension discontiguous lost ranges, required for startup high-loss exit */
#define BBRBeta 0.7 /* Multiplicative decrease on packet loss (default: 0.7) */
#define BBRHeadroom 0.15 /* Realive amount of headroom left for other flows. (default: 0.15). (Erroneously set to 0.85 in draft-bbr-02) */
#define BBRMinPipeCwnd 4 /* Default to 4*SMSS, i.e, 4*PMTU */

#define BBRMaxBwFilterLen 2 /* record bw_max for previous cycle and for this one */
#define BBRExtraAckedFilterLen 10 /* to compute the extra acked parameter */

#define BBRMinRTTFilterLen 10000000 /* Length of min rtt filter -- 10 seconds. */
#define BBRRTTJitterBufferLen 7 /* Number of RTT amples retained to filter out jitter */
#define BBRProbeRTTCwndGain 0.5
#define BBRProbeRTTDuration 200000 /* 200msec, 200000 microsecs */

#define BBRInitialPacingRtt 1000 /* 1 ms, used for the initial pacing rate before the first RTT sample */
#define BBRStartupPacingGain 2.77 /* constant, 4*ln(2), approx 2.77 */
#define BBRStartupCwndGain 2.0 /* constant */
#define BBRStartupIncreaseThreshold 1.25

#define BBRDrainMaxRounds 3 /* exit drain after 3 rounds, even if the queue is not drained */

#define BBRStartupResumePacingGain 1.25 /* arbitrary */
#define BBRStartupResumeCwndGain 1.25 /* arbitrary */
#define BBRStartupResumeIncreaseThreshold 1.125

#define BBRProbeBwDownPacingGain 0.9
#define BBRProbeBwDownCwndGain 2.0
#define BBRProbeBwCruisePacingGain 1.0
#define BBRProbeBwCruiseCwndGain 2.0
#define BBRProbeBwRefillPacingGain 1.0
#define BBRProbeBwRefillCwndGain 2.0
#define BBRProbeBwUpPacingGain 1.25
#define BBRProbeBwUpCwndGain 2.25
#define BBRRenoProbeRoundLimit 63

#define BBRAppLimitedRoundsThreshold 3

#define BBRLongRttThreshold 250000

#define BBRExcessiveEcnCE 0.2

/* Flags that turn individual picoquic extensions on and off,
* mostly used to do "before/after" measurements.
 */

#define BBRExperiment on

#ifdef BBRExperiment
#define BBRExpGate(ctx, test, action) { if (!ctx->exp_flags.test) action; }
#define BBRExpTest(ctx, test) ( (ctx)->exp_flags.test )

 /* Control flags for BBR improvements */
typedef struct st_bbr_exp {
    unsigned int do_early_exit : 1;
    unsigned int do_rapid_start : 1;
    unsigned int do_control_lost : 1;
    unsigned int do_exit_probeBW_up_on_delay : 1;
    unsigned int do_enter_probeBW_after_limited : 1;
    unsigned int do_exit_on_path_saturated : 1;
    unsigned int do_long_rtt : 1;
    unsigned int do_bw_probe_ceiling : 1;
    unsigned int do_packet_conservation : 1;
    unsigned int do_ignore_few_losses : 1;
    unsigned int do_wait_full_drain : 1;
    unsigned int do_count_loss_ranges : 1;
    unsigned int do_slow_initial_pacing : 1;
} bbr_exp;
#else
#define BBRExpGate(ctx, test, action) { action; }
#define BBRExpTest(ctx, test) (1)
#endif

/* Model before the last reset, restored if the reset is spurious */
typedef struct st_bbr_pre_reset_t {
    picoquic_bbr_alg_state_t state;
    uint64_t max_bw;
    uint64_t max_bw_filter[BBRMaxBwFilterLen];
    uint64_t min_rtt;
    uint64_t full_bw;
    uint64_t inflight_longterm;
    unsigned int full_bw_reached : 1;
} bbr_pre_reset_t;

typedef struct st_picoquic_bbr_state_t {
    /* Algorithm state: */
    picoquic_bbr_alg_state_t state;
    uint64_t round_start_pn;
    int round_count;
    unsigned int round_start : 1;
    uint64_t next_round_delivered; /* packet delivered value at end of round trip */
    /* Output */
    //uint64_t cwnd; /* new in BBRv3 */
    double pacing_rate;
    uint64_t send_quantum;
    uint64_t prior_cwnd;
    /* Pacing state */
    double pacing_gain;
    uint64_t next_departure_time; /* earliest departure time of next packet, per pacing conditions -- new in BBRv3 */
    /* CWND state */
    double cwnd_gain;
    unsigned int packet_conservation : 1; /* whether BBR is using conservation dynamics */
    /*  Data Rate parameters: */
    uint64_t max_bw; /* windowed maximum recent bandwidth sample -- new in BBRv3 */
    uint64_t bw_shortterm; /* short term maximum -- new in BBRv3 */
    uint64_t bw; /* max bw for current cycle, min(max_bw, bw_shortterm) -- new in BBRv3 */

    /* RTT parameters */
    uint64_t min_rtt; /* minimum RTT measured over last 10sec */
#ifdef RTTJitterBuffer
    uint64_t rtt_jitter_buffer[BBRRTTJitterBufferLen];
    uint64_t rtt_jitter_cycle;
    uint64_t rtt_short_term_min;
    uint64_t last_rtt_sample_stamp;
#endif
    int nb_rtt_excess; /* Number of updates with recent RTT samples all well above min_rtt */
    /* Data volume parameters:*/
    uint64_t bdp; /* estimate of path BDP, bw* min_rtt  -- new part of state in BBRv3 */
    uint64_t extra_acked; /* estimate of ack aggregation on path -- new in BBRv3 */
    uint64_t offload_budget; /* data necessary for using TSO / GSO(or LRO, GRO) -- new in BBRv3 */
    uint64_t max_inflight; /* data necessary to fully use link, f(bdp, extra_acked, offload_budget, BBRMinPipeCwnd)  -- new in BBRv3 */
    uint64_t inflight_longterm; /* long term maximum inflight -- when packet losses are observed -- new in BBRv3 */
    uint64_t inflight_shortterm; /* short term maximum, generally lower than inflight_longterm -- new in BBRv3 */

    /* State for responding to congestion: */
    uint64_t bw_latest; /* 1 roundtrip max of delivered bw  -- new in BBRv3 */
    uint64_t inflight_latest; /* 1 roundtrip max of delivered volume -- new in BBRv3 */

    /* Estimate max_bw */
    uint64_t max_bw_filter[BBRMaxBwFilterLen]; /* filter tracking maximum of ack.delivery_rate, for estimate max_bw -- new in BBRv3 */
    unsigned int cycle_count; /* for estimating max_bw filter, rotating it. */

    /* estimate extra acked */
    uint64_t extra_acked_interval_start; /* start of interval for which extra acked is tracked,  -- new in BBRv3 */
    uint64_t extra_acked_delivered; /* data delivered since BBR.extra_acked_interval_start,  -- new in BBRv3 */
    uint64_t extra_acked_filter[BBRExtraAckedFilterLen]; /* max filter tracking aggregation, -- new in BBRv3 */

    /* startup parameters (only used in startup state) */
    unsigned int full_bw_reached : 1;
    int drain_start_round; /* value of round_count when entering drain */
    uint64_t full_bw; /* baseline max_bw if full_bw_reached is true */
    int full_bw_count; /* nb non-app-limited round trips without large increase of full_bw */

    /* probertt parameters */
    uint64_t min_rtt_stamp; /* when last min_rtt was obtained. -- new name in BBRv3 */
    uint64_t probe_rtt_cwnd; /* cap of the ProbeRTT cwnd, from the min_rtt known before it expired */
    uint64_t probe_rtt_done_stamp;
    unsigned int min_rtt_expired : 1; /* indicates whether min rtt is due for a refresh */
    unsigned int probe_rtt_round_done;
    unsigned int idle_restart : 1;

    /* probe BW parameters */
    unsigned int bw_probe_quickly : 1;
    uint64_t bw_probe_wait;
    uint64_t bw_probe_ceiling; /* If bandwidth grows more than ceiling in probe_bw states, redo startup */
    uint64_t cycle_stamp;
    uint32_t rounds_since_probe_up;
    uint32_t bw_probe_up_cnt;
    uint32_t bw_probe_up_rounds;
    uint32_t check_probe_loss;
    uint64_t bw_probe_up_acked;
    picoquic_bbr_ack_phase_t ack_phase;
    uint64_t probe_full_bw; /* baseline delivery rate when probing up */
    int probe_full_bw_count; /* nb non-app-limited probe up rounds without large increase of the delivery rate */
    unsigned int prev_probe_too_high : 1; /* the last probe ended with excess losses */
    unsigned int prev_probe_precautionary : 1; /* the last probe stopped when reaching inflight_longterm */
    unsigned int full_bw_now : 1; /* the delivery rate reached a plateau while probing up */
#ifdef RTTJitterBuffer
    /* Management of RTT checks */
    unsigned int rtt_too_high_in_round : 1;
#endif
    /* Management of packet losses and recovery */
    unsigned int is_loss_in_round : 1;
    unsigned int loss_round_start : 1;
    unsigned int is_ce_in_round : 1;
    uint64_t loss_events_in_round;
    unsigned int startup_inflight_too_high_in_round : 1;
    unsigned int startup_ce_in_round : 1;
    uint64_t startup_loss_ranges_in_round;
    uint64_t loss_round_delivered;

    unsigned int is_in_recovery;
    unsigned int is_rto_recovery;
    uint64_t recovery_packet_number;
    uint64_t recovery_delivered;

    /* State saved at the first loss, restored if all the losses since then were spurious */
    int undo_state; /* state exited because of the losses, or -1 */
    uint64_t undo_cwnd; /* cwnd before the losses. The draft uses prior_cwnd, but it is also updated when entering recovery */
    uint64_t undo_bw_shortterm;
    uint64_t undo_inflight_shortterm;
    uint64_t undo_inflight_longterm;
    uint64_t undo_first_lost; /* number of the first packet lost since the state was saved */
    uint64_t undo_nb_lost; /* number of losses since then, not found spurious yet */
    unsigned int is_undo_saved_in_round : 1; /* the state was already saved in this loss round */
    unsigned int is_undo_needed : 1; /* BBR reacted to losses since the state was saved */

    /* Management of lost feedback */
    unsigned int is_handling_lost_feedback : 1;
    unsigned int is_pacing_rate_from_rtt : 1; /* the initial pacing rate was computed from an RTT sample */
    uint64_t cwin_before_lost_feedback;

    /* Management of App limited and transition */
    int app_limited_round_count;
    int app_limited_this_round;

    /* Management of ECN marks */
    uint64_t ecn_ect0_last_round;
    uint64_t ecn_ect1_last_round;
    uint64_t ecn_ce_last_round;
    uint64_t ecn_ce_last_ack; /* CE count at the previous ACK, to find the newly marked packets */
    double ecn_alpha;

    /* Per connection random state.*/
    uint64_t random_context;
    uint64_t random_seed;
    unsigned int is_random_seed_set : 1;

    /* manage startup long_rtt */
    picoquic_min_max_rtt_t rtt_filter;
    uint64_t bdp_seed;
    unsigned int probe_bdp_seed;
    
    /* Experimental extensions, may or maynot be a good idea. */
    char const* option_string;
    uint64_t wifi_shadow_rtt; /* Shadow RTT used for wifi connections. */
    double quantum_ratio; /* allow application to use a different default than 0.1% of bandwidth (or 1ms of traffic) */
#ifdef BBRExperiment
    /* Control flags for BBR improvements */
    bbr_exp exp_flags;
#endif
    bbr_pre_reset_t pre_reset;
} picoquic_bbr_state_t;

/* BBR v3 assumes that there is state associated with the acknowledgements.
 * BBR assumes that upon reception of an ACK the code immediately
 * schedule transmission of packets that are deemed lost (code was
 * modifed to do that).
 * 
 * From draft-cheng-iccrg-delivery-rate-estimation:
 * data_acked = C.delivered - P.delivered
 *            = path->delivered - packet->delivered_prior;
 * ack_elapsed = C.delivered_time - P.delivered_time
 *            = current_time - packet->delivered_time_prior
 * ack_rate = data_acked / ack_elapsed
 * 
 * ack_elapsed is NOT equal to rtt_sample, because packet->delivered_time_prior
 * may be lower than packet->send_time.
 * 
 * The ack rate is imprecise, because of ACK compression, etc. The Cheng draft
 * suggests:
 * - Define "P.first_sent_time" as the time of the first send in a flight of data,
 * - and "P.sent_time" as the time the final send in that flight of data
 *   (the send that transmits packet "P").
 * The elapsed time for sending the flight is:
 * send_elapsed = (P.sent_time - P.first_sent_time)
 *               = packet->send_time - packet->delivered_sent_prior
 * The delay to receive packets should never be larger than the send rate,
 * so we can use a filter:
 *   delivery_elapsed = max(ack_elapsed, send_elapsed)
 *   delivery_rate = data_acked / delivery_elapsed
 *
 */
typedef struct st_bbr_per_ack_state_t {
    uint64_t delivered; /* volume delivered between acked packet and current time */
    uint64_t delivery_rate;  /* delivery rate sample when packet was just acked. */
    uint64_t rtt_sample;
    uint64_t newly_acked; /* volume of data acked by current ack */
    uint64_t newly_lost; /* volume of data marked lost on ack received */
    uint64_t newly_lost_ranges; /* discontiguous packet loss ranges marked lost on ack received */
    uint64_t tx_in_flight; /* estimate of in flight data at the time the packet was sent. */
    uint64_t lost; /* volume lost between transmission of packet and arrival of ACK */
    /* Tracking of ECN */
    uint64_t ecn_ce;
    uint64_t newly_ce; /* packets newly reported CE by this ACK, treated as losses (RFC 3168) */
    double ecn_frac;
    double ecn_alpha;
    /* Part of "RS" struct */
    unsigned int is_app_limited : 1; /* App marked limited at time of ACK? */
    unsigned int is_cwnd_limited : 1;
} bbr_per_ack_state_t;

/* Forward definition of key functions */
static int IsInAProbeBWState(picoquic_bbr_state_t* bbr_state);
static int BBRIsProbingBW(picoquic_bbr_state_t* bbr_state);
static void BBREnterProbeBW(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, uint64_t current_time);
static void BBREnterDrain(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x);
static int BBRHandleRestartFromIdle(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x,
    uint64_t inflight_prior, int is_app_limited, uint64_t current_time);
static void BBREnterProbeBW(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, uint64_t current_time);
static void BBRStartProbeBW_DOWN(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x, uint64_t current_time);
static void BBRStartProbeBW_CRUISE(picoquic_bbr_state_t* bbr_state);
static void BBRStartProbeBW_REFILL(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x);
static void BBREnterStartup(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x);
static void BBRReEnterStartup(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x);
static void BBRCheckStartupHighLoss(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t* rs);
static void BBRUpdateRound(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x);
static void BBRStartRound(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x);
static void BBRSetRsFromAckState(picoquic_path_t* path_x, picoquic_per_ack_state_t* ack_state, bbr_per_ack_state_t* rs);
static int IsInflightTooHigh(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x, bbr_per_ack_state_t* rs);
static void BBRHandleInflightTooHigh(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x, bbr_per_ack_state_t* rs, uint64_t current_time);
static uint64_t BBRTargetInflight(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x);
static void BBRInitRoundCounting(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x);
static void BBRCheckProbeRTT(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t* rs, uint64_t current_time);
static void BBRCheckProbeRTTDone(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, uint64_t current_time);
static void BBRUpdateMaxBw(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t* rs);
static void BBRInitPacingRate(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x);
static void BBRResetCongestionSignals(picoquic_bbr_state_t* bbr_state);
static void BBRResetShortTermModel(picoquic_bbr_state_t* bbr_state);
static uint64_t BBRInflightWithBw(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, double gain, uint64_t bw);
static void BBRUpdateMaxInflight(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x);
static uint64_t BBRInflightWithHeadroom(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x);
static uint64_t BBRBDPMultiple(picoquic_bbr_state_t* bbr_state, double gain);
static int InLossRecovery(picoquic_bbr_state_t* bbr_state);
static int BBRHasElapsedInPhase(picoquic_bbr_state_t* bbr_state, uint64_t interval, uint64_t current_time);
#ifdef RTTJitterBuffer
static void BBRUpdateRTTJitterBuffer(picoquic_bbr_state_t* bbr_state, bbr_per_ack_state_t* rs, uint64_t current_time);
static void BBRResetRTTJitterBuffer(picoquic_bbr_state_t* bbr_state, uint64_t rtt_init_value, uint64_t current_time);
static int IsRTTTooHigh(picoquic_bbr_state_t* bbr_state);
#endif
/* Init processes for BBRv3 */

/* Windowed max filter.
* Several parts of the BBR algorithm use "filters":
* max_bw_filter[BBRMaxBwFilterLen]: max delivery rate during the last two cycles.
* In the simple case, the value is updated at the end of the cycle (?)
 */

uint64_t update_windowed_max_filter(uint64_t* filter, uint64_t v, unsigned int cycle, unsigned int filterLen)
{
    if (filter[cycle % filterLen] < v) {
        filter[cycle % filterLen] = v;
    }
    for (unsigned int i = 0; i < filterLen; i++) {
        if (filter[i] > v) {
            v = filter[i];
        }
    }
    return v;
}

void start_windowed_max_filter_period(uint64_t* filter, unsigned int cycle, unsigned int filterLen)
{
    filter[cycle % filterLen] = 0;
}

#if 0
/* Not called anywhere: no windowed-minimum quantity is tracked in BBRv3, unlike its sibling
 * update_windowed_max_filter (max_bw_filter, extra_acked_filter). Kept as a reminder in case this
 * reflects a missing piece of the BBRv3 port rather than a genuinely unneeded helper. */
uint64_t update_windowed_min_filter(uint64_t* filter, uint64_t v, unsigned int cycle, unsigned int filterLen)
{
    filter[cycle % filterLen] = v;
    for (unsigned int i = 0; i < filterLen; i++) {
        if (filter[i] < v) {
            v = filter[i];
        }
    }
    return v;
}
#endif


/* Init per connection random state.
* Should be initialized to a constant when running in test, to
* something unique when running in production. We do that by
* mixing:
* - the "current time", unless tests request predictable randomization,
* - the connection type, 1 for client, 0 for server, so that even in tests
*   server and clients use different seeds,
* - the path unique number, so that different paths will use different seeds,
*   even in tests.
*/
static void BBRInitRandom(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, uint64_t current_time)
{
    uint64_t random_context = (bbr_state->is_random_seed_set) ?
        bbr_state->random_seed : 0xfedcba9876543210ull;

    if (!bbr_state->is_random_seed_set &&
        !path_x->cnx->quic->use_predictable_random) {
        random_context ^= current_time;
    }
    if (path_x->cnx->client_mode) {
        random_context += 0x0123456789abcdefull;
    }
    if (path_x->unique_path_id > 0 && path_x->unique_path_id != UINT64_MAX) {
        random_context *= (path_x->unique_path_id + 1);
    }
    bbr_state->random_context = random_context;
}

static void BBRInitFullPipe(picoquic_bbr_state_t* bbr_state)
{
    bbr_state->full_bw_reached = 0;
    bbr_state->full_bw = 0;
    bbr_state->full_bw_count = 0;
}

/* Initialization of optional variables defined in text string
* Syntax:
* - Single letter options that control the "BBR Experiment"
*   Extensions defined in draft-huitema-ccwg-bbr-realtime-00:
*   E: do_early_exit, exit startup if the RTT is too high (section 4.1)
*   R: do_rapid_start, probe bandwidth sooner after startup (4.2)
*   L: do_control_lost, stop sending if feedback is lost (4.4)
*   D: do_exit_probeBW_up_on_delay (4.5)
*   A: do_enter_probeBW_after_limited, instead of on new streams (4.6)
*   Other picoquic extensions, not described in a draft:
*   P: do_exit_on_path_saturated, drain if the delivery rate collapses
*   G: do_long_rtt, hystart and longer timers if the RTT is above 250 ms
*   C: do_bw_probe_ceiling, re-enter startup if the bandwidth grew by 50%
*   K: do_packet_conservation, reduce cwnd in recovery as in draft-cardwell-02
*   N: do_ignore_few_losses, no reaction to 3 packet losses or less
*   W: do_wait_full_drain, no limit of 3 rounds to the drain state
*   F: do_count_loss_ranges, exit startup on 6 discontiguous loss ranges instead of 6 losses in recovery
*   I: do_slow_initial_pacing, initial pacing rate assuming a 250 ms RTT, instead of 1 ms then the first RTT sample
*   X: turn off all the extensions above, to follow the BBR draft
* - Complex options, ends with ':'
*   T999999999: wifi_shadow_rtt, microseconds
*   Q99999.999: quantum_ratio, %
*   S999999999: deterministic random seed for tests
* 
* The "BBR Experiment" is an attempt to improve behavior of BBR for
* realtime support on some networks, mostly Wi-Fi. The experiment was a
* success, and the corresponding support is on by default, The individual
* option flags can be used to turn off some parts of the experiment,
* for example when doing before/after measurements.
*/
static void BBRSetOptions(picoquic_bbr_state_t* bbr_state)
{
    const char* x = bbr_state->option_string;
#ifdef BBRExperiment
    bbr_state->exp_flags.do_early_exit = 1;
    bbr_state->exp_flags.do_rapid_start = 1;
    bbr_state->exp_flags.do_control_lost = 1;
    bbr_state->exp_flags.do_exit_probeBW_up_on_delay = 1;
    bbr_state->exp_flags.do_enter_probeBW_after_limited = 1;
    bbr_state->exp_flags.do_exit_on_path_saturated = 1;
    bbr_state->exp_flags.do_long_rtt = 1;
    bbr_state->exp_flags.do_bw_probe_ceiling = 1;
    bbr_state->exp_flags.do_packet_conservation = 1;
    bbr_state->exp_flags.do_ignore_few_losses = 1;
    bbr_state->exp_flags.do_wait_full_drain = 1;
    bbr_state->exp_flags.do_count_loss_ranges = 1;
    bbr_state->exp_flags.do_slow_initial_pacing = 1;
#endif

    if (x != NULL) {
        char c;
        while ((c = *x) != 0) {
            x++;
            switch (c) {
#ifdef BBRExperiment
            case 'E':
                bbr_state->exp_flags.do_early_exit = 0;
                break;
            case 'R':
                bbr_state->exp_flags.do_rapid_start = 0;
                break;
            case 'L':
                bbr_state->exp_flags.do_control_lost = 0;
                break;
            case 'D':
                bbr_state->exp_flags.do_exit_probeBW_up_on_delay = 0;
                break;
            case 'A':
                bbr_state->exp_flags.do_enter_probeBW_after_limited = 0;
                break;
            case 'P':
                bbr_state->exp_flags.do_exit_on_path_saturated = 0;
                break;
            case 'G':
                bbr_state->exp_flags.do_long_rtt = 0;
                break;
            case 'C':
                bbr_state->exp_flags.do_bw_probe_ceiling = 0;
                break;
            case 'K':
                bbr_state->exp_flags.do_packet_conservation = 0;
                break;
            case 'N':
                bbr_state->exp_flags.do_ignore_few_losses = 0;
                break;
            case 'W':
                bbr_state->exp_flags.do_wait_full_drain = 0;
                break;
            case 'F':
                bbr_state->exp_flags.do_count_loss_ranges = 0;
                break;
            case 'I':
                bbr_state->exp_flags.do_slow_initial_pacing = 0;
                break;
            case 'X':
                memset(&bbr_state->exp_flags, 0, sizeof(bbr_exp));
                break;
#endif
            case 'T': {
                /* Reading digits into an uint64_t  */
                uint64_t u = 0;
                while ((c = *x) != 0) {
                    if (c >= '0' && c <= '9') {
                        u *= 10;
                        u += c - '0';
                        x++;
                    }
                    else {
                        break;
                    }
                }
                bbr_state->wifi_shadow_rtt = u;
                break;
            }
            case 'S': {
                /* Reading digits into an uint64_t. */
                uint64_t u = 0;
                int has_digits = 0;
                while ((c = *x) != 0) {
                    if (c >= '0' && c <= '9') {
                        u *= 10;
                        u += c - '0';
                        has_digits = 1;
                        x++;
                    }
                    else {
                        break;
                    }
                }
                if (has_digits) {
                    bbr_state->random_seed = u;
                    bbr_state->is_random_seed_set = 1;
                }
                break;
            }
            case 'Q': {
                /* Reading digits ad one dot into a double  */
                while ((c = *x) != 0) {
                    double d = 0;
                    double div = 1.0;
                    int dotted = 0;
                    while ((c = *x) != 0) {
                        if (c >= '0' && c <= '9') {
                            if (!dotted) {
                                d *= 10;
                                d += c - '0';
                            }
                            else {
                                div /= 10.0;
                                d += div * (c - '0');
                            }
                            x++;
                        }
                        else if (c == '.') {
                            if (dotted) {
                                break;
                            }
                            else {
                                dotted = 1;
                                x++;
                            }
                        }
                        else {
                            break;
                        }
                    }
                    bbr_state->quantum_ratio = d;
                    break;
                }
            }
            case ':':
                /* Ignore */
                break;
            default:
                break;
            }
        }
    }
}

/* Initialization of the BBR state */
static void BBROnInit(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, uint64_t current_time, char const * option_string)
{
    memset(bbr_state, 0, sizeof(picoquic_bbr_state_t));
    bbr_state->option_string = option_string;
    bbr_state->inflight_longterm = UINT64_MAX;
    /* The path keeps its ECN totals across a CC reset: count only the marks reported after it */
    bbr_state->ecn_ect0_last_round = path_x->ecn_ect0_total_remote;
    bbr_state->ecn_ect1_last_round = path_x->ecn_ect1_total_remote;
    bbr_state->ecn_ce_last_round = path_x->ecn_ce_total_remote;
    bbr_state->ecn_ce_last_ack = path_x->ecn_ce_total_remote;

    /* Support for the experimental options */
    BBRSetOptions(bbr_state);
    BBRInitRandom(bbr_state, path_x, current_time);
    /* If RTT was already sampled, use it, other wise set min RTT to infinity */
    if (path_x->smoothed_rtt == PICOQUIC_INITIAL_RTT
        && path_x->rtt_variant == 0) {
        bbr_state->min_rtt = UINT64_MAX;
    }
    else {
        bbr_state->min_rtt = path_x->smoothed_rtt;
    }
#ifdef RTTJitterBuffer
    BBRResetRTTJitterBuffer(bbr_state, bbr_state->min_rtt, current_time);
#endif
    bbr_state->min_rtt_stamp = current_time;
    bbr_state->probe_rtt_cwnd = UINT64_MAX;
    bbr_state->undo_state = -1;
    bbr_state->extra_acked_interval_start = current_time;
    bbr_state->extra_acked_delivered = 0;
    if (bbr_state->quantum_ratio == 0) {
        bbr_state->quantum_ratio = 0.001;
    }

    BBRResetCongestionSignals(bbr_state);
    BBRResetShortTermModel(bbr_state);
    BBRInitRoundCounting(bbr_state, path_x);
    BBRInitFullPipe(bbr_state);
    BBRInitPacingRate(bbr_state, path_x);
    BBREnterStartup(bbr_state, path_x);
}

static void picoquic_bbr_reset(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, uint64_t current_time)
{
    bbr_pre_reset_t pre_reset;

    memset(&pre_reset, 0, sizeof(bbr_pre_reset_t));
    pre_reset.state = bbr_state->state;
    pre_reset.max_bw = bbr_state->max_bw;
    memcpy(pre_reset.max_bw_filter, bbr_state->max_bw_filter, sizeof(pre_reset.max_bw_filter));
    pre_reset.min_rtt = bbr_state->min_rtt;
    pre_reset.full_bw = bbr_state->full_bw;
    pre_reset.inflight_longterm = bbr_state->inflight_longterm;
    pre_reset.full_bw_reached = bbr_state->full_bw_reached;
    BBROnInit(bbr_state, path_x, current_time, bbr_state->option_string);
    bbr_state->pre_reset = pre_reset;
}

static void picoquic_bbr_init(picoquic_path_t* path_x, char const* option_string, uint64_t current_time)
{
    /* Initialize the state of the congestion control algorithm */
    picoquic_bbr_state_t* bbr_state = (picoquic_bbr_state_t*)malloc(sizeof(picoquic_bbr_state_t));

    path_x->congestion_alg_state = (void*)bbr_state;
    if (bbr_state != NULL) {
        BBROnInit(bbr_state, path_x, current_time, option_string);
    }
}

/* End of init processes for BBr v3 */

/* Release the state of the congestion control algorithm */
static void picoquic_bbr_delete(picoquic_path_t* path_x)
{
    if (path_x->congestion_alg_state != NULL) {
        free(path_x->congestion_alg_state);
        path_x->congestion_alg_state = NULL;
    }
}

/* Path model functions */

/* Managing recovery.
 * The transport detects losses; BBR still owns cwnd packet-conservation
 * behavior after those loss signals are delivered.
 */
static void BBRModulateCwndForRecovery(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t * rs)
{
    if (BBRExpTest(bbr_state, do_packet_conservation)) {
        if (rs->newly_lost > 0) {
            if (path_x->cwin > rs->newly_lost + path_x->send_mtu) {
                path_x->cwin = path_x->cwin - rs->newly_lost;
            }
            else {
                path_x->cwin = path_x->send_mtu;
            }
        }
        if (bbr_state->packet_conservation && path_x->cwin < (path_x->bytes_in_transit + rs->newly_acked)) {
            path_x->cwin = path_x->bytes_in_transit + rs->newly_acked;
        }
    }
}
  

static void BBRBoundCwndForModel(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x)
{
    uint64_t cap = UINT64_MAX;
    if (IsInAProbeBWState(bbr_state) &&
        bbr_state->state != picoquic_bbr_alg_probe_bw_cruise) {
        if (bbr_state->inflight_longterm > 0) {
            cap = bbr_state->inflight_longterm;
        }
    }
    else if (bbr_state->state == picoquic_bbr_alg_probe_rtt ||
        bbr_state->state == picoquic_bbr_alg_probe_bw_cruise) {
        cap = BBRInflightWithHeadroom(bbr_state, path_x);
    }

    /* apply inflight_shortterm (possibly infinite): */
    if (cap > bbr_state->inflight_shortterm) {
        cap = bbr_state->inflight_shortterm;
    }
    if (cap < BBRMinPipeCwnd * path_x->send_mtu) {
        cap = BBRMinPipeCwnd * path_x->send_mtu;
    }
    if (path_x->cwin > cap) {
        path_x->cwin = cap;
    }
}

static uint64_t BBRProbeRTTCwnd(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x)
{
    uint64_t probe_rtt_cwnd = BBRBDPMultiple( bbr_state, BBRProbeRTTCwndGain);
    if (probe_rtt_cwnd > bbr_state->probe_rtt_cwnd) {
        probe_rtt_cwnd = bbr_state->probe_rtt_cwnd;
    }
    if (probe_rtt_cwnd < BBRMinPipeCwnd * path_x->send_mtu) {
        probe_rtt_cwnd = BBRMinPipeCwnd * path_x->send_mtu;
    }
    return probe_rtt_cwnd;
}

static void BBRBoundCwndForProbeRTT(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x)
{
    if (bbr_state->state == picoquic_bbr_alg_probe_rtt) {
        uint64_t cap = BBRProbeRTTCwnd(bbr_state, path_x);
        if (path_x->cwin > cap) {
            path_x->cwin = cap;
        }
    }
}

static void BBRSetCwnd(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t * rs)
{
    BBRUpdateMaxInflight(bbr_state, path_x);
    BBRModulateCwndForRecovery(bbr_state, path_x, rs);
    if (!bbr_state->packet_conservation) {
        if (bbr_state->full_bw_reached) {
            path_x->cwin += rs->newly_acked;
            if (path_x->cwin > bbr_state->max_inflight) {
                path_x->cwin = bbr_state->max_inflight;
            }
        }
        else if (bbr_state->state == picoquic_bbr_alg_startup_resume &&
            bbr_state->bdp_seed > path_x->cwin) {
            path_x->cwin = bbr_state->bdp_seed;
        }
        else if (path_x->cwin < bbr_state->max_inflight || path_x->delivered < PICOQUIC_CWIN_INITIAL) {
            path_x->cwin = path_x->cwin+ rs->newly_acked;
        }
        if (path_x->cwin < BBRMinPipeCwnd * path_x->send_mtu) {
            path_x->cwin = BBRMinPipeCwnd * path_x->send_mtu;
        }
    }
    BBRBoundCwndForProbeRTT(bbr_state, path_x);
    BBRBoundCwndForModel(bbr_state, path_x);
}


static uint64_t BBRSaveCwnd(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x)
{

    if ( !InLossRecovery(bbr_state) && bbr_state->state != picoquic_bbr_alg_probe_rtt) {
        return path_x->cwin;
    }
    else {
        if (bbr_state->prior_cwnd > path_x->cwin) {
            return bbr_state->prior_cwnd;
        }
        else {
            return path_x->cwin;
        }
    }
}

static uint64_t BBRRestoreCwnd(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x)
{
    if (bbr_state->prior_cwnd > path_x->cwin) {
        return bbr_state->prior_cwnd;
    }
    else {
        return path_x->cwin;
    }
}

/* 
* Entering recovery sets the "packet_conservation" bit on.
* It is reset to 0 after one round trip. 
 */
static void BBROnEnterFastRecovery(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t * rs)
{
    bbr_state->prior_cwnd = BBRSaveCwnd(bbr_state, path_x);
    if (BBRExpTest(bbr_state, do_packet_conservation)) {
        uint64_t additional_cwnd = path_x->send_mtu;
        if (rs->newly_acked > additional_cwnd) {
            additional_cwnd = rs->newly_acked;
        }
        path_x->cwin = path_x->bytes_in_transit + additional_cwnd;
        bbr_state->packet_conservation = 1;
    }
    bbr_state->recovery_packet_number = picoquic_cc_get_sequence_number(path_x->cnx, path_x);
    bbr_state->is_in_recovery = 1;
    bbr_state->is_rto_recovery = 0;
    bbr_state->recovery_delivered = path_x->delivered;
}

/* Handling of the "lost feedback" state.
 */
static void BBREnterLostFeedback(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x)
{
    if ((IsInAProbeBWState(bbr_state) || bbr_state->state == picoquic_bbr_alg_drain) &&
        !bbr_state->is_handling_lost_feedback &&
        path_x->cnx->cnx_state == picoquic_state_ready) {
        /* Remembering the old cwin, so the state can be restored when the
        * condition is lifted. */
        bbr_state->cwin_before_lost_feedback = path_x->cwin;
        /* setting the congestion window to exactly the bytes in transit, thus
         * preventing any further transmission until the condition is lifted */
        path_x->cwin = path_x->bytes_in_transit;
        bbr_state->is_handling_lost_feedback = 1;
    }
}

static void BBRExitLostFeedback(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x)
{
    if (bbr_state->is_handling_lost_feedback) {
        path_x->cwin = bbr_state->cwin_before_lost_feedback;
        bbr_state->is_handling_lost_feedback = 0;
    }
}

/* Save the state in case all the losses starting with this one are found spurious */
static void BBRSaveStateUponLoss(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, uint64_t lost_packet_number)
{
    bbr_state->prior_cwnd = BBRSaveCwnd(bbr_state, path_x);
    bbr_state->undo_cwnd = bbr_state->prior_cwnd;
    bbr_state->undo_state = -1;
    bbr_state->undo_bw_shortterm = bbr_state->bw_shortterm;
    bbr_state->undo_inflight_shortterm = bbr_state->inflight_shortterm;
    bbr_state->undo_inflight_longterm = bbr_state->inflight_longterm;
    bbr_state->undo_first_lost = lost_packet_number;
    bbr_state->undo_nb_lost = 0;
    bbr_state->is_undo_needed = 0;
    bbr_state->is_undo_saved_in_round = 1;
}

/* Count a loss that may be found spurious later, saving the state if it is the first in the round */
static void BBRCountLossForUndo(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, uint64_t lost_packet_number)
{
    if (!bbr_state->is_undo_saved_in_round) {
        BBRSaveStateUponLoss(bbr_state, path_x, lost_packet_number);
    }
    if (lost_packet_number < bbr_state->undo_first_lost) {
        bbr_state->undo_first_lost = lost_packet_number;
    }
    bbr_state->undo_nb_lost++;
}

/* React to persistent congestion. Its losses are notified first: keep the state saved at the first of them */
static void BBROnEnterRTO(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, uint64_t lost_packet_number)
{
    bbr_state->prior_cwnd = BBRSaveCwnd(bbr_state, path_x);
    if (!bbr_state->is_undo_saved_in_round) {
        BBRSaveStateUponLoss(bbr_state, path_x, lost_packet_number);
    }
    bbr_state->is_undo_needed = 1;
    path_x->cwin = path_x->bytes_in_transit + path_x->send_mtu;
    bbr_state->is_in_recovery = 1;
    bbr_state->is_rto_recovery = 1;
    bbr_state->recovery_packet_number = picoquic_cc_get_sequence_number(path_x->cnx, path_x);
    bbr_state->recovery_delivered = path_x->delivered;
}

/* Exit loss recovery at the end of the recovery period */
static void BBROnExitRecovery(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, uint64_t current_time)
{
    if (bbr_state->is_in_recovery) {
        path_x->bandwidth_estimate_max = 0;
        path_x->cwin = BBRRestoreCwnd(bbr_state, path_x);
        bbr_state->recovery_packet_number = UINT64_MAX;
        bbr_state->packet_conservation = 0;

        if (bbr_state->state == picoquic_bbr_alg_probe_bw_up && BBRExpTest(bbr_state, do_packet_conservation)) {
            /* Perform same processing as after encountering a high loss */
            BBRStartProbeBW_DOWN(bbr_state, path_x, current_time);
        }
        bbr_state->recovery_delivered = path_x->delivered;
        bbr_state->is_in_recovery = 0;
        bbr_state->is_rto_recovery = 0;
    }
}

/* All the losses since the state was saved were spurious: undo their effect */
static void BBRHandleSpuriousLossDetection(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x)
{
    path_x->cwin = BBRRestoreCwnd(bbr_state, path_x);
    if (path_x->cwin < bbr_state->undo_cwnd) {
        path_x->cwin = bbr_state->undo_cwnd;
    }
    if (bbr_state->is_rto_recovery) {
        /* There was no persistent congestion */
        bbr_state->recovery_packet_number = UINT64_MAX;
        bbr_state->is_in_recovery = 0;
        bbr_state->is_rto_recovery = 0;
    }
    bbr_state->is_loss_in_round = 0;
    bbr_state->loss_events_in_round = 0;
    bbr_state->full_bw_count = 0;
    bbr_state->probe_full_bw = 0;
    bbr_state->probe_full_bw_count = 0;
    bbr_state->full_bw_now = 0;
    if (bbr_state->bw_shortterm < bbr_state->undo_bw_shortterm) {
        bbr_state->bw_shortterm = bbr_state->undo_bw_shortterm;
    }
    if (bbr_state->inflight_shortterm < bbr_state->undo_inflight_shortterm) {
        bbr_state->inflight_shortterm = bbr_state->undo_inflight_shortterm;
    }
    if (bbr_state->inflight_longterm < bbr_state->undo_inflight_longterm) {
        bbr_state->inflight_longterm = bbr_state->undo_inflight_longterm;
    }
    if (bbr_state->undo_state == picoquic_bbr_alg_startup) {
        bbr_state->full_bw = 0;
        bbr_state->full_bw_reached = 0;
        if (bbr_state->state != picoquic_bbr_alg_probe_rtt) {
            BBREnterStartup(bbr_state, path_x);
        }
    }
    else if (bbr_state->undo_state == picoquic_bbr_alg_probe_bw_up &&
        bbr_state->state != picoquic_bbr_alg_probe_bw_up &&
        bbr_state->state != picoquic_bbr_alg_probe_rtt) {
        BBRStartProbeBW_REFILL(bbr_state, path_x);
    }
    bbr_state->undo_state = -1;
}

static void BBROnSpuriousLoss(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, uint64_t lost_packet_number)
{
    if (bbr_state->undo_nb_lost > 0 && lost_packet_number >= bbr_state->undo_first_lost) {
        bbr_state->undo_nb_lost--;
        if (bbr_state->undo_nb_lost == 0 && bbr_state->is_undo_needed) {
            BBRHandleSpuriousLossDetection(bbr_state, path_x);
        }
    }
}

static int InLossRecovery(picoquic_bbr_state_t* bbr_state)
{
    return (bbr_state->is_in_recovery);
}

static void BBRCheckRecovery(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t* rs, uint64_t current_time)
{
    if (InLossRecovery(bbr_state)) {
        /* Exit loss recovery if full roundtrip expired */
        if (picoquic_cc_get_ack_number(path_x->cnx, path_x) >= bbr_state->recovery_packet_number) {
            BBROnExitRecovery(bbr_state, path_x, current_time);
        }
    }
    else {
        /* Enter loss recovery if new losses, or as an extension only if there are many */
        if ((BBRExpTest(bbr_state, do_ignore_few_losses)) ? IsInflightTooHigh(bbr_state, path_x, rs) :
            (rs->newly_lost > 0 || rs->newly_ce > 0)) {
            BBROnEnterFastRecovery(bbr_state, path_x, rs);
        }
    }
}

/* Computing the congestion window */
static uint64_t BBRBDPMultipleWithBw(picoquic_bbr_state_t* bbr_state, double gain, uint64_t bw)
{
    if (bbr_state->min_rtt == UINT64_MAX) {
        return PICOQUIC_CWIN_INITIAL; /* no valid RTT samples yet */
    }
    bbr_state->bdp = PICOQUIC_BYTES_FROM_RATE(bbr_state->min_rtt, bw);
    return (uint64_t)(gain * (double)bbr_state->bdp);
}

static uint64_t BBRBDPMultiple(picoquic_bbr_state_t* bbr_state, double gain)
{
    return BBRBDPMultipleWithBw(bbr_state, gain, bbr_state->bw);
}

/* QUIC offload budget: one quantum, plus the data sent while the peer holds its ACK if we asked for fewer ACKs */
static void BBRUpdateOffloadBudget(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x)
{
    bbr_state->offload_budget = bbr_state->send_quantum;
    if (path_x->cnx->remote_parameters.min_ack_delay > 0) {
        uint64_t ack_threshold = path_x->cnx->ack_gap_local * path_x->send_mtu;
        uint64_t ack_delay_data = PICOQUIC_BYTES_FROM_RATE(path_x->cnx->ack_frequency_delay_local, bbr_state->max_bw);
        bbr_state->offload_budget += (ack_threshold < ack_delay_data) ? ack_threshold : ack_delay_data;
    }
}

static uint64_t BBRQuantizationBudget(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, uint64_t inflight)
{
    BBRUpdateOffloadBudget(bbr_state, path_x);
    if (inflight < bbr_state->offload_budget) {
        inflight = bbr_state->offload_budget;
    }
    if (inflight < BBRMinPipeCwnd * path_x->send_mtu) {
        inflight = BBRMinPipeCwnd * path_x->send_mtu;
    }
    if (bbr_state->state == picoquic_bbr_alg_probe_bw_up) {
        inflight += 2*path_x->send_mtu;
    }
    return inflight;
}

static uint64_t BBRInflightWithBw(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, double gain, uint64_t bw)
{
    uint64_t inflight = BBRBDPMultipleWithBw(bbr_state, gain, bw);
    return BBRQuantizationBudget(bbr_state, path_x, inflight);
}

static uint64_t BBRInflight(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, double gain)
{
    return BBRInflightWithBw(bbr_state, path_x, gain, bbr_state->bw);
}

static void BBRUpdateMaxInflight(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x)
{
    /*  The draft mentions here a call to BBRUpdateAggregationBudget(),
    * but does not define that function. Its purpose is apparently to set
    * `extra_acked`, but that variable is computed in
    * BBRUpdateACKAggregation(), which is called as part of 
    * BBRUpdateModelAndState(). There is probably no need to do an extra
    * call here. */
    uint64_t inflight = BBRBDPMultiple(bbr_state, bbr_state->cwnd_gain);

    inflight += bbr_state->extra_acked;

    if (bbr_state->min_rtt < bbr_state->wifi_shadow_rtt && bbr_state->min_rtt > 0){
        inflight = (uint64_t)(((double)inflight) * ((double)bbr_state->wifi_shadow_rtt) / ((double)bbr_state->min_rtt));
    }
    bbr_state->max_inflight = BBRQuantizationBudget(bbr_state, path_x, inflight);
}

/* Pacing rate functions */
static void BBRInitPacingRate(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x)
{
    /* nominal_bandwidth = InitialCwnd / (SRTT ? SRTT : 1ms), computed again after the first RTT sample */
    uint64_t initial_rtt = BBRExpTest(bbr_state, do_slow_initial_pacing) ? PICOQUIC_INITIAL_RTT : BBRInitialPacingRtt;
    bbr_state->is_pacing_rate_from_rtt = (path_x->smoothed_rtt != PICOQUIC_INITIAL_RTT || path_x->rtt_variant != 0);
    if (bbr_state->is_pacing_rate_from_rtt && path_x->smoothed_rtt > 0) {
        initial_rtt = path_x->smoothed_rtt;
    }
    double nominal_bandwidth = ((double)(1000000ull * PICOQUIC_CWIN_INITIAL)) / (double)initial_rtt;
    bbr_state->pacing_rate = BBRStartupPacingGain * nominal_bandwidth;
}

static void BBRSetPacingRateWithGain(picoquic_bbr_state_t* bbr_state, double pacing_gain)
{
    double rate = pacing_gain * ((double)(bbr_state->bw * (100 - BBRPacingMarginPercent))) / (double)100;

    if (bbr_state->state == picoquic_bbr_alg_startup_resume &&
        !bbr_state->full_bw_reached &&
        bbr_state->bdp_seed > 0) {
        double bdp_rate = (((double)bbr_state->bdp_seed*1000000.0) / (double)bbr_state->min_rtt);
        if (bdp_rate > rate) {
            rate = bdp_rate;
        }
    }

    if (bbr_state->full_bw_reached || rate > bbr_state->pacing_rate) {
        bbr_state->pacing_rate = rate;
    }
}

static void  BBRSetPacingRate(picoquic_bbr_state_t* bbr_state)
{
    BBRSetPacingRateWithGain(bbr_state, bbr_state->pacing_gain);
}

static void BBRSetSendQuantum(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x)
{
    /* 1.2 Mbps = 150 kBps = 150000Bps  */
    uint64_t floor = 2 * path_x->send_mtu;
    if (bbr_state->pacing_rate < 150000) {
        floor = 1 * path_x->send_mtu;
    }
    /* 1 ms = 1000000us/1000 */
    bbr_state->send_quantum = (uint64_t)(bbr_state->pacing_rate * bbr_state->quantum_ratio); 
    if (bbr_state->send_quantum > 0x10000) {
        bbr_state->send_quantum = 0x10000;
    }
    if (bbr_state->send_quantum < floor) {
        bbr_state->send_quantum = floor;
    }
}


/* Path model functions when not probing for bandwith */
  /* Near start of ACK processing: */
static void BBRUpdateLatestDeliverySignals(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t * rs)
{
    /* BBR.bw_latest = max(BBR.bw_latest, rs.delivery_rate) */
    bbr_state->loss_round_start = 0;
    if (bbr_state->bw_latest < rs->delivery_rate) {
        bbr_state->bw_latest = rs->delivery_rate;
    }
    /* BBR.inflight_latest = max(BBR.inflight_latest, rs.delivered) */
    if (bbr_state->inflight_latest < rs->delivered) {
        bbr_state->inflight_latest = rs->delivered;
    }
    
    uint64_t prior_delivered = path_x->delivered - rs->delivered;
    if (prior_delivered >= bbr_state->loss_round_delivered) {
        bbr_state->loss_round_delivered = path_x->delivered;
        bbr_state->loss_round_start = 1;
    }
}

  /* Near end of ACK processing: */
static void BBRAdvanceLatestDeliverySignals(picoquic_bbr_state_t* bbr_state, bbr_per_ack_state_t * rs) {
    if (bbr_state->loss_round_start) {
        bbr_state->bw_latest = rs->delivery_rate;
        bbr_state->inflight_latest = rs->delivered;
        bbr_state->loss_events_in_round = 0;
        bbr_state->is_ce_in_round = 0;
    }
}

static void BBRResetCongestionSignals(picoquic_bbr_state_t* bbr_state)
{
    bbr_state->is_loss_in_round = 0;
    bbr_state->loss_events_in_round = 0;
    bbr_state->is_ce_in_round = 0;
#ifdef RTTJitterBuffer
    bbr_state->rtt_too_high_in_round = 0;
#endif
    bbr_state->bw_latest = 0;
    bbr_state->inflight_latest = 0;
}

/* Handle the first congestion episode in this cycle */
static void BBRInitLowerBounds(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x)
{
    if (bbr_state->bw_shortterm == UINT64_MAX) {
        bbr_state->bw_shortterm = bbr_state->max_bw;
    }
    if (bbr_state->inflight_shortterm == UINT64_MAX) {
        bbr_state->inflight_shortterm = path_x->cwin;
    }
}

/* Adjust model once per round based on loss */
static void BBRLossLowerBounds(picoquic_bbr_state_t* bbr_state)
{
    /* set: bw_shortterm = max(bw_latest, bw_shortterm*BBRBeta) */
    bbr_state->bw_shortterm = (uint64_t)(BBRBeta * (double)bbr_state->bw_shortterm);
    if (bbr_state->bw_shortterm < bbr_state->bw_latest) {
        bbr_state->bw_shortterm = bbr_state->bw_latest;
    }
    /* Set: inflight_shortterm = max(inflight_latest, BBRBeta * bbr_state->inflight_shortterm) */
    bbr_state->inflight_shortterm = (uint64_t)(BBRBeta * (double)bbr_state->inflight_shortterm);
    if (bbr_state->inflight_shortterm < bbr_state->inflight_latest) {
        bbr_state->inflight_shortterm = bbr_state->inflight_latest;
    }
}

/* Once per round-trip respond to congestion */
static void BBRAdaptLowerBoundsFromCongestion(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x)
{
    if (BBRIsProbingBW(bbr_state)) {
        return;
    }
#ifdef RTTJitterBufferAdapt
    if (bbr_state->is_loss_in_round || bbr_state->rtt_too_high_in_round) {
#else
    if (bbr_state->is_loss_in_round) {
#endif
        BBRInitLowerBounds(bbr_state, path_x);
        BBRLossLowerBounds(bbr_state);
    }
}

/* Update congestion state on every ACK */
static void  BBRUpdateCongestionSignals(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t * rs)
{
    BBRUpdateMaxBw(bbr_state, path_x, rs);
    if (rs->newly_lost > 0 || rs->newly_ce > 0) {
        bbr_state->is_loss_in_round = 1;
    }
    if (rs->newly_ce > 0) {
        bbr_state->is_ce_in_round = 1;
    }
#ifdef RTTJitterBufferAdapt
    if (IsRTTTooHigh(bbr_state)) {
        bbr_state->rtt_too_high_in_round = 1;
    }
#endif
    if (!bbr_state->loss_round_start) {
        return;  /* wait until end of round trip */
    }
    BBRAdaptLowerBoundsFromCongestion(bbr_state, path_x);
    bbr_state->is_loss_in_round = 0;
    bbr_state->is_undo_saved_in_round = 0;
#ifdef RTTJitterBufferAdapt
    bbr_state->rtt_too_high_in_round = 0;
#endif
}

static void BBRResetShortTermModel(picoquic_bbr_state_t* bbr_state)
{
    bbr_state->bw_shortterm = UINT64_MAX;
    bbr_state->inflight_shortterm = UINT64_MAX;
}
        
static void  BBRBoundBWForModel(picoquic_bbr_state_t* bbr_state) {
    /* set bw = min(max_bw, bw_shortterm)  */
    bbr_state->bw = bbr_state->max_bw;
    if (bbr_state->bw > bbr_state->bw_shortterm) {
        bbr_state->bw = bbr_state->bw_shortterm;
    }
}


/* Path Model functions when probing for bandwidth */
static void BBRUpdateMaxBw(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t * rs)
{
    BBRUpdateRound(bbr_state, path_x);

    if (rs->delivery_rate >= bbr_state->max_bw || !rs->is_app_limited) {
        bbr_state->max_bw = update_windowed_max_filter(
            bbr_state->max_bw_filter, rs->delivery_rate, bbr_state->cycle_count, BBRMaxBwFilterLen);
    }
}

static void BBRAdvanceMaxBwFilter(picoquic_bbr_state_t* bbr_state)
{
    bbr_state->cycle_count++;
    bbr_state->ack_phase = picoquic_bbr_acks_probe_starting;

    /* Should the current cycle value be set to zero? Or do we simply rely on the
     * natural rythm of updates, keeping the old value if we only see app limited updates?
     */
    start_windowed_max_filter_period(bbr_state->max_bw_filter, bbr_state->cycle_count, BBRMaxBwFilterLen);
}

static void BBRUpdateACKAggregation(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x, bbr_per_ack_state_t* rs, uint64_t current_time)
{
    /* Find excess ACKed beyond expected amount over this interval */
    uint64_t interval = (current_time - bbr_state->extra_acked_interval_start);
    uint64_t expected_delivered = PICOQUIC_BYTES_FROM_RATE(interval, bbr_state->bw);
    /* Reset interval if ACK rate is below expected rate: */
    if (bbr_state->extra_acked_delivered <= expected_delivered) {
        bbr_state->extra_acked_delivered = 0;
        bbr_state->extra_acked_interval_start = current_time;
        expected_delivered = 0;
    }
    bbr_state->extra_acked_delivered += rs->newly_acked;
    uint64_t extra = bbr_state->extra_acked_delivered - expected_delivered;
    if (extra > path_x->cwin) {
        extra = path_x->cwin;
    }
    bbr_state->extra_acked =
        update_windowed_max_filter(bbr_state->extra_acked_filter, extra, bbr_state->round_count, BBRExtraAckedFilterLen);
}

/* Do loss signals suggest inflight is too high?
* If so, react.
* This test can trigger spuriously if there are too few packets in transit.
* For example, if there are two packets in transit and one is lost, the
* test assumes a loss rate of 50%, but this could be a random event that
* happens once every 50 RTT. Decisions made because of that would be wrong.
*/
static int IsInflightTooHigh(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x, bbr_per_ack_state_t* rs)
{
    int is_too_high = 0;

    if (rs->ecn_alpha > BBRExcessiveEcnCE) {
        is_too_high = 1;
    }
    else {
        /* BBR sends ECT(0): CE marks count as losses (RFC 3168), one MTU each since ECN counts carry no packet size */
        uint64_t rs_delivered = path_x->delivered - rs->delivered;
        uint64_t lost_or_ce = rs->ecn_ce * path_x->send_mtu;
        if (rs_delivered > bbr_state->recovery_delivered || !BBRExpTest(bbr_state, do_ignore_few_losses)) {
            lost_or_ce += rs->lost;
        }
        is_too_high = (lost_or_ce > (uint64_t)(((double)rs->tx_in_flight) * BBRLossThresh) &&
            (lost_or_ce > 3 * path_x->send_mtu || !BBRExpTest(bbr_state, do_ignore_few_losses)));
    }
    return is_too_high;
}

static void BBRHandleInflightTooHigh(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x, bbr_per_ack_state_t* rs, uint64_t current_time)
{
    /* The computation below compares the number of bytes in flight when the 
     * acked packet was sent to the current target */
    bbr_state->prev_probe_too_high = 1;
    bbr_state->check_probe_loss = 0;  /* only react once per bw probe */
    if (!rs->is_app_limited) {
        uint64_t beta_target = (uint64_t)(((double)BBRTargetInflight(bbr_state, path_x)) * BBRBeta);
        bbr_state->inflight_longterm = (rs->tx_in_flight > beta_target) ? rs->tx_in_flight : beta_target;
    }
    if(bbr_state->state == picoquic_bbr_alg_probe_bw_up) {
        bbr_state->undo_state = picoquic_bbr_alg_probe_bw_up;
        BBRStartProbeBW_DOWN(bbr_state, path_x, current_time);
    }
}

static int CheckInflightTooHigh(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t* rs, uint64_t current_time)
{
    if (IsInflightTooHigh(bbr_state, path_x, rs))
    {
        if (bbr_state->check_probe_loss)
        {
            BBRHandleInflightTooHigh(bbr_state, path_x, rs, current_time);
        }
        return 1;  /* inflight too high */
    }
    else {
        return 0;
    }
}

/* BBR Round counting functions */
static void BBRInitRoundCounting(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x)
{
    bbr_state->next_round_delivered = 0;
    bbr_state->round_start = 0;
    bbr_state->round_count = 0;
    bbr_state->round_start_pn = picoquic_cc_get_sequence_number(path_x->cnx, path_x);
}

static void BBRStartRound(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x)
{
    bbr_state->round_start_pn = picoquic_cc_get_sequence_number(path_x->cnx, path_x);

    bbr_state->next_round_delivered = path_x->delivered;
}

static void BBRUpdateRound(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x)
{
    if (picoquic_cc_get_ack_number(path_x->cnx, path_x) >= bbr_state->round_start_pn) {
        BBRStartRound(bbr_state, path_x);
        bbr_state->round_count++;
        bbr_state->rounds_since_probe_up++;
        bbr_state->round_start = 1;
        if (!bbr_state->full_bw_reached) {
            /* In Startup, just remember 1 round */
            memset(bbr_state->extra_acked_filter, 0, sizeof(bbr_state->extra_acked_filter));
        }
        start_windowed_max_filter_period(bbr_state->extra_acked_filter, bbr_state->round_count, BBRExtraAckedFilterLen);
    }
    else {
        bbr_state->round_start = 0;
    }
}


/* End of BBR round counting functions */

/* Restart from idle process. */
static int BBRHandleRestartFromIdle(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x,
    uint64_t inflight_prior, int is_app_limited, uint64_t current_time)
{
    int control_updated = 0;

    if (inflight_prior == 0 && is_app_limited) {
        bbr_state->idle_restart = 1;
        bbr_state->extra_acked_interval_start = current_time;
        if (IsInAProbeBWState(bbr_state)) {
            BBRSetPacingRateWithGain(bbr_state, 1.0);
            control_updated = 1;
        }
        else if (bbr_state->state == picoquic_bbr_alg_probe_rtt) {
            BBRCheckProbeRTTDone(bbr_state, path_x, current_time);
            control_updated = 1;
        }
    }

    return control_updated;
}


static int BBROnTransmit(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x,
    picoquic_per_ack_state_t* ack_state, uint64_t current_time)
{
    return BBRHandleRestartFromIdle(bbr_state, path_x, ack_state->inflight_prior,
        ack_state->is_app_limited, current_time);
}
/* End of idle functions */

/* ProbeRTT processes for BBv3 */

#ifdef RTTJitterBuffer
static void BBRUpdateRTTJitterBuffer(picoquic_bbr_state_t* bbr_state, bbr_per_ack_state_t * rs, uint64_t current_time)
{
    if (current_time > bbr_state->last_rtt_sample_stamp + 1000) {
        bbr_state->rtt_jitter_buffer[bbr_state->rtt_jitter_cycle % BBRRTTJitterBufferLen] = rs->rtt_sample;
        bbr_state->rtt_jitter_cycle++;
        bbr_state->last_rtt_sample_stamp = current_time;
        bbr_state->rtt_short_term_min = UINT64_MAX;
        for (unsigned int i = 0; i < BBRRTTJitterBufferLen; i++) {
            if (i >= bbr_state->rtt_jitter_cycle) {
                break;
            }
            if (bbr_state->rtt_jitter_buffer[i] < bbr_state->rtt_short_term_min) {
                bbr_state->rtt_short_term_min = bbr_state->rtt_jitter_buffer[i];
            }
        }
    }
}

static void BBRResetRTTJitterBuffer(picoquic_bbr_state_t* bbr_state,  uint64_t rtt_init_value, uint64_t current_time)
{
    bbr_state->rtt_jitter_cycle = 0;
    bbr_state->last_rtt_sample_stamp = current_time;
    bbr_state->rtt_short_term_min = rtt_init_value;
    bbr_state->nb_rtt_excess = 0;
}

/* Count the updates for which even the shortest of the last RTT samples is well above min_rtt: that is a queue, not jitter */
static void BBRUpdateRTTExcess(picoquic_bbr_state_t* bbr_state)
{
    if (bbr_state->rtt_short_term_min > bbr_state->min_rtt && bbr_state->min_rtt > PICOQUIC_MINRTT_THRESHOLD)
    {
        uint64_t delta_max = PICOQUIC_MINRTT_MARGIN + bbr_state->min_rtt / 4;
        if (bbr_state->rtt_short_term_min > bbr_state->min_rtt + delta_max) {
            bbr_state->nb_rtt_excess++;
        }
    }
    else
    {
        bbr_state->nb_rtt_excess = 0;
    }
}

static int IsRTTTooHigh(picoquic_bbr_state_t* bbr_state)
{
    return (bbr_state->nb_rtt_excess > BBRRTTJitterBufferLen);
}
#endif

/* As in the BBR specification, min_rtt is the minimum of the raw samples: filtering out jitter would let a delay spike lock a high value. */
static void BBRUpdateMinRTT(picoquic_bbr_state_t* bbr_state, bbr_per_ack_state_t * rs, uint64_t current_time)
{
    bbr_state->min_rtt_expired = 0;
    if (bbr_state->min_rtt < UINT64_MAX) {
        uint64_t filter_len = BBRMinRTTFilterLen;

        if (BBRExpTest(bbr_state, do_long_rtt) && bbr_state->min_rtt > BBRLongRttThreshold) {
            /* Extension: spend at most a few percent of the time in ProbeRTT on long delay paths */
            filter_len = 100 * bbr_state->min_rtt;
        }
        bbr_state->min_rtt_expired = current_time > bbr_state->min_rtt_stamp + filter_len;
    }
    if (bbr_state->min_rtt_expired) {
        /* Use the old min_rtt, because the next sample may include a queue */
        bbr_state->probe_rtt_cwnd = BBRBDPMultiple(bbr_state, BBRProbeRTTCwndGain);
    }
    if (rs->rtt_sample > 0 && (rs->rtt_sample < bbr_state->min_rtt || bbr_state->min_rtt_expired)) {
        bbr_state->min_rtt = rs->rtt_sample;
        bbr_state->min_rtt_stamp = current_time;
    }
#ifdef RTTJitterBuffer
    BBRUpdateRTTJitterBuffer(bbr_state, rs, current_time);
    BBRUpdateRTTExcess(bbr_state);
#endif
}

static void BBRExitProbeRTT(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x, uint64_t current_time)
{
    BBRResetShortTermModel(bbr_state);
    path_x->rtt_min = bbr_state->min_rtt;
    if (bbr_state->full_bw_reached) {
        BBREnterProbeBW(bbr_state, path_x, current_time);
        BBRStartProbeBW_CRUISE(bbr_state);
    }
    else {
        BBREnterStartup(bbr_state, path_x);
    }
}

static void BBRCheckProbeRTTDone(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x, uint64_t current_time)
{
    if (bbr_state->probe_rtt_done_stamp != 0 &&
        current_time > bbr_state->probe_rtt_done_stamp)
    {
        /* schedule next ProbeRTT: */
        bbr_state->min_rtt_stamp = current_time;
        path_x->cwin = BBRRestoreCwnd(bbr_state, path_x);
        BBRExitProbeRTT(bbr_state, path_x, current_time);
    }
}

static void BBRHandleProbeRTT(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x, uint64_t current_time)
{
    /* Ignore low rate samples during ProbeRTT.*/
    picoquic_mark_path_app_limited(path_x);
    if (bbr_state->probe_rtt_done_stamp == 0 &&
        path_x->bytes_in_transit <= BBRProbeRTTCwnd(bbr_state, path_x)) {
        /* Wait for at least ProbeRTTDuration to elapse: */
        bbr_state->probe_rtt_done_stamp =
            current_time + BBRProbeRTTDuration;
        /* Wait for at least one round to elapse: */
        bbr_state->probe_rtt_round_done = 0;
        BBRStartRound(bbr_state, path_x);
    }
    else if (bbr_state->probe_rtt_done_stamp != 0) {
        if (bbr_state->round_start) {
            bbr_state->probe_rtt_round_done = 1;
        }
        if (bbr_state->probe_rtt_round_done) {
            BBRCheckProbeRTTDone(bbr_state, path_x, current_time);
        }
    }
}

static void BBREnterProbeRTT(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x)
{
    bbr_state->state = picoquic_bbr_alg_probe_rtt;
    bbr_state->pacing_gain = 1.0;
    bbr_state->cwnd_gain = BBRProbeRTTCwndGain;  /* 0.5 */
    path_x->is_cca_probing_up = 0;
}

static void BBRCheckProbeRTT(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x, bbr_per_ack_state_t * rs, uint64_t current_time)
{
    if (bbr_state->state != picoquic_bbr_alg_probe_rtt &&
        bbr_state->min_rtt_expired &&
        !bbr_state->idle_restart) {
        bbr_state->prior_cwnd = BBRSaveCwnd(bbr_state, path_x);
        BBREnterProbeRTT(bbr_state, path_x);
        bbr_state->probe_rtt_done_stamp = 0;
        bbr_state->ack_phase = picoquic_bbr_acks_probe_stopping;
        BBRStartRound(bbr_state, path_x);
    }
    if (bbr_state->state == picoquic_bbr_alg_probe_rtt) {
        BBRHandleProbeRTT(bbr_state, path_x, current_time);
    }
    if (rs->delivered > 0) {
        bbr_state->idle_restart = 0;
    }
}

/* ProbeBW specific processes for BBRv3
* There are actually four states: DOWN, CRUISE, REFILL, and UP.
* On high-BDP paths, the Reno-coexistence trigger uses a capped round count
* so a large packet BDP does not suppress bandwidth probing for thousands of
* RTTs. Wall-clock and app-limited triggers remain independent safeguards.
*/

static int IsInAProbeBWState(picoquic_bbr_state_t* bbr_state)
{
    picoquic_bbr_alg_state_t state = bbr_state->state;

    return (state == picoquic_bbr_alg_probe_bw_down ||
        state == picoquic_bbr_alg_probe_bw_cruise ||
        state == picoquic_bbr_alg_probe_bw_refill ||
        state == picoquic_bbr_alg_probe_bw_up);
}

static int BBRIsProbingBW(picoquic_bbr_state_t* bbr_state)
{
    picoquic_bbr_alg_state_t state = bbr_state->state;

    return (state == picoquic_bbr_alg_probe_bw_down ||
        state == picoquic_bbr_alg_probe_bw_cruise ||
        state == picoquic_bbr_alg_drain ||
        state == picoquic_bbr_alg_probe_rtt) ? 0 : 1;
}

/* 
* Return a volume of data that tries to leave free
* headroom in the bottleneck buffer or link for
* other flows, for fairness convergence and lower
* RTTs and loss */
static uint64_t BBRInflightWithHeadroom(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x)
{
    if (bbr_state->inflight_longterm == UINT64_MAX) {
        return UINT64_MAX;
    }

    /* This diverges from draft-bbr-02, but is correct per feedback from BBR authors. */
    uint64_t inflight_with_headroom = (uint64_t)((1.0-BBRHeadroom) * ((double)bbr_state->inflight_longterm));
    if (inflight_with_headroom + path_x->send_mtu > bbr_state->inflight_longterm) {
        /* Leave room for at least one packet */
        inflight_with_headroom = (bbr_state->inflight_longterm > path_x->send_mtu) ? bbr_state->inflight_longterm - path_x->send_mtu : 0;
    }
    if (inflight_with_headroom < (BBRMinPipeCwnd*path_x->send_mtu)) {
        inflight_with_headroom = BBRMinPipeCwnd*path_x->send_mtu;
    }
    return inflight_with_headroom;
}

/* Detect a plateau of the delivery rate while probing up, same test as in startup */
static void BBRResetProbeFullBW(picoquic_bbr_state_t* bbr_state, bbr_per_ack_state_t* rs)
{
    bbr_state->probe_full_bw = rs->delivery_rate;
    bbr_state->probe_full_bw_count = 0;
    bbr_state->full_bw_now = 0;
}

static void BBRCheckProbeFullBW(picoquic_bbr_state_t* bbr_state, bbr_per_ack_state_t* rs)
{
    if (!bbr_state->full_bw_now && bbr_state->round_start && !rs->is_app_limited) {
        if (4 * rs->delivery_rate >= 5 * bbr_state->probe_full_bw) {
            BBRResetProbeFullBW(bbr_state, rs); /* still growing */
        }
        else {
            bbr_state->probe_full_bw_count++;
            bbr_state->full_bw_now = (bbr_state->probe_full_bw_count >= 3);
        }
    }
}

/* Time to transition from UP to DOWN? */
static int BBRIsTimeToGoDown(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t* rs, uint64_t current_time)
{
    int is_time = 0;

    BBRCheckProbeFullBW(bbr_state, rs);
    if (bbr_state->prev_probe_too_high && path_x->bytes_in_transit >= bbr_state->inflight_longterm) {
        /* The previous probe caused excess losses at that level, do not stay there */
        bbr_state->prev_probe_precautionary = 1;
        is_time = 1;
    }
    else if (rs->is_cwnd_limited && path_x->cwin >= bbr_state->inflight_longterm) {
        BBRResetProbeFullBW(bbr_state, rs); /* the delivery rate is limited by inflight_longterm */
    }
    else if (bbr_state->full_bw_now) {
        is_time = 1;
    }
    if (!is_time &&
        BBRExpTest(bbr_state, do_exit_probeBW_up_on_delay) &&
        BBRHasElapsedInPhase(bbr_state, bbr_state->min_rtt, current_time) &&
        bbr_state->min_rtt > PICOQUIC_MINRTT_THRESHOLD &&
        (bbr_state->nb_rtt_excess > 0 ||
            path_x->bytes_in_transit > BBRInflightWithBw(bbr_state, path_x, 1.25, bbr_state->max_bw))) {
        is_time = 1;
    }
    return is_time;
}

/* Raise inflight_longterm slope if appropriate. */
static void BBRRaiseInflightLongtermSlope(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x)
{
    uint64_t growth_this_round = path_x->send_mtu << bbr_state->bw_probe_up_rounds;
    bbr_state->bw_probe_up_rounds = (bbr_state->bw_probe_up_rounds + 1 < 30) ? bbr_state->bw_probe_up_rounds + 1 : 30;
    uint32_t up_cnt = (uint32_t)(path_x->cwin / growth_this_round);
    bbr_state->bw_probe_up_cnt = (up_cnt > 1) ? up_cnt : 1;
}

/* Increase inflight_longterm if appropriate. */
static void BBRProbeInflightLongtermUpward(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x, bbr_per_ack_state_t * rs)
{
    if (!rs->is_cwnd_limited || path_x->cwin < bbr_state->inflight_longterm)
    {
        return;  /* not fully using inflight_longterm, so don't grow it */
    }
    bbr_state->bw_probe_up_acked += rs->newly_acked;
    if (bbr_state->bw_probe_up_acked >= bbr_state->bw_probe_up_cnt*path_x->send_mtu) {
        uint64_t delta = (bbr_state->bw_probe_up_acked / bbr_state->bw_probe_up_cnt);
        bbr_state->bw_probe_up_acked -= delta * bbr_state->bw_probe_up_cnt;
        bbr_state->inflight_longterm += delta;
    }

    if (bbr_state->round_start){
        BBRRaiseInflightLongtermSlope(bbr_state, path_x);
    }
}

/* Track ACK state and update BBR.max_bw window and BBR.inflight_longterm.
 * Returns 1 if it decided a state transition. */
static int BBRAdaptLongTermModel(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t* rs, uint64_t current_time)
{
    /*
    picoquic_bbr_acks_probe_starting = 0,
    picoquic_bbr_acks_probe_stopping,
    picoquic_bbr_acks_refilling,
    */
    if (bbr_state->ack_phase == picoquic_bbr_acks_probe_starting && bbr_state->round_start) {
        /* starting to get bw probing samples */
        bbr_state->ack_phase = picoquic_bbr_acks_probe_feedback;
    }
    if (bbr_state->ack_phase == picoquic_bbr_acks_probe_stopping && bbr_state->round_start) {
        /* end of samples from bw probing phase */
        bbr_state->check_probe_loss = 0;
        bbr_state->ack_phase = picoquic_bbr_acks_probe_feedback;
        if (IsInAProbeBWState(bbr_state)) {
            if (!rs->is_app_limited) {
                BBRAdvanceMaxBwFilter(bbr_state);
            }
            if (bbr_state->prev_probe_precautionary && !bbr_state->prev_probe_too_high) {
                /* The cautious probe caused no excess losses: probe again, for longer */
                BBRStartProbeBW_REFILL(bbr_state, path_x);
                return 1;
            }
        }
    }
    if (!CheckInflightTooHigh(bbr_state, path_x, rs, current_time)) {
        /* Loss rate is safe. Adjust upper bounds upward. */
        if (bbr_state->inflight_longterm == UINT64_MAX) {
            return 0; /* no upper bounds to raise */
        }
        if (rs->tx_in_flight > bbr_state->inflight_longterm) {
            /* the bytes in flight at the time the packet was sent did not create a queue. */
            bbr_state->inflight_longterm = rs->tx_in_flight;
        }
        if (bbr_state->state == picoquic_bbr_alg_probe_bw_up) {
            BBRProbeInflightLongtermUpward(bbr_state, path_x, rs);
        }
    }
    return 0;
}

/* Time to transition from DOWN to CRUISE? */
static int BBRIsTimeToCruise(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x)
{
    if (path_x->bytes_in_transit > BBRInflightWithHeadroom(bbr_state, path_x)) {
        return 0; /* not enough headroom */
    }
    if (path_x->bytes_in_transit <= BBRInflightWithBw(bbr_state, path_x, 1.0, bbr_state->max_bw)) {
        return 1;  /* inflight <= estimated BDP */
    }
    return 0;
}


/* Randomized decision about how long to wait until probing for bandwidth. */
static uint64_t BBRRandomIntBetween(picoquic_bbr_state_t* bbr_state, uint64_t low, uint64_t high)
{
    return (low + picoquic_test_uniform_random(&bbr_state->random_context, (high - low) + 1));
}

static void BBRPickProbeWait(picoquic_bbr_state_t* bbr_state) 
{
    /* Decide random round-trip bound for wait: */
    bbr_state->rounds_since_probe_up =
        (uint32_t)BBRRandomIntBetween(bbr_state, 0, 1); /* 0 or 1 */
    
    /* Decide the random wall clock bound for wait: */
    if (bbr_state->min_rtt < BBRLongRttThreshold || !BBRExpTest(bbr_state, do_long_rtt)) {
        bbr_state->bw_probe_wait =
            2000000 + BBRRandomIntBetween(bbr_state, 0, 1000000); /* 0..1 sec, in usec */
    }
    else {
        bbr_state->bw_probe_wait =
            8*bbr_state->min_rtt + BBRRandomIntBetween(bbr_state, 0, 4*bbr_state->min_rtt); /* 0..1 sec, in usec */
    }
}

static void BBRPickProbeWaitEarly(picoquic_bbr_state_t* bbr_state)
{
    /* Decide random round-trip bound for wait: */
    bbr_state->rounds_since_probe_up =
        (uint32_t)BBRRandomIntBetween(bbr_state, 0, 1); /* 0 or 1 */

    /* Decide the random wall clock bound for wait: */
    if (bbr_state->min_rtt < BBRLongRttThreshold) {
        bbr_state->bw_probe_wait =
            bbr_state->min_rtt + BBRRandomIntBetween(bbr_state, 0, BBRLongRttThreshold);
    }
    else {
        bbr_state->bw_probe_wait =
            bbr_state->min_rtt + BBRRandomIntBetween(bbr_state, 0, bbr_state->min_rtt);
    }
}
/* How much data do we want in flight?
* Our estimated BDP, unless congestion cut cwnd. */
static uint64_t BBRTargetInflight(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x)
{
    return (bbr_state->bdp < path_x->cwin) ? bbr_state->bdp : path_x->cwin;
}

#ifdef RTTJitterBufferProbe
static int BBRCheckPathSaturated(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t * rs)
{
    if (BBRExpTest(bbr_state, do_exit_on_path_saturated) &&
        IsInAProbeBWState(bbr_state) &&
        rs->rtt_sample > 2*bbr_state->min_rtt &&
        bbr_state->rounds_since_probe_up >= 1 &&
        bbr_state->pacing_rate > 3 * rs->delivery_rate &&
        bbr_state->wifi_shadow_rtt == 0) {
        bbr_state->prior_cwnd = rs->delivered;
        bbr_state->probe_rtt_done_stamp = 0;
        bbr_state->ack_phase = picoquic_bbr_acks_probe_stopping;
        bbr_state->max_bw_filter[0] = rs->delivery_rate;
        bbr_state->max_bw_filter[1] = rs->delivery_rate;
        bbr_state->max_bw = rs->delivery_rate;
        bbr_state->full_bw = rs->delivery_rate;
        BBREnterDrain(bbr_state, path_x);
        BBRStartRound(bbr_state, path_x);
        return 1;
    }
    else {
        return 0;
    }
}
#endif


/* Additional code for managing transition out of "app limited"
* If the application remained in "app limited" state for a long time, the
* interaction between application adaptation and bandwidth measurement may
* cause the measured bottleneck rate to drift down. If the application
* starts pushing more data, we will see a transition "out of app limited".
* In this case, we should accelerate the transition to "ProbeBW UP", and
* let the rate quickly adapt to the new requirements of the application
* and the current state of the network.
*
* The potential downside is that an application alternating between
* high activity and silence might probe for bandwidth more quickly
* than an application that steadily sends data. This may or may not be an
* issue if "steady" and "bumpy" share the same bottleneck -- the bumpy
* application will probe more often, but the steady application will
* defend its sending rate more effectively.
*
* We defined an "app limited state" as "being app limited for more
* than BBRAppLimitedRoundsThreshold" rounds. The code maintains the
* "limited rounds" counter, incremented when a round concludes
* in app limited state, and reset when the congestion limit is
* reached. If reset happens in a Probe BW Cruise state, we force
* and immediate transition to Refill.
*/
static int BBRCheckAppLimitedEnded(picoquic_bbr_state_t* bbr_state, bbr_per_ack_state_t* rs)
{
    int app_limited_ended = 0;
    if (bbr_state->round_start) {
        if (bbr_state->app_limited_this_round) {
            bbr_state->app_limited_round_count++;
        }
        else
        {
            app_limited_ended =
                (bbr_state->app_limited_round_count > BBRAppLimitedRoundsThreshold);
            bbr_state->app_limited_round_count = 0;
        }
        bbr_state->app_limited_this_round = 0;
    }
    else {
        bbr_state->app_limited_this_round |= rs->is_app_limited;
    }
    return app_limited_ended;
}

static int BBRIsRenoCoexistenceProbeTime(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x)
{
    uint64_t reno_rounds = (BBRTargetInflight(bbr_state, path_x)/path_x->send_mtu);
    uint64_t rounds = (reno_rounds < BBRRenoProbeRoundLimit) ? reno_rounds : BBRRenoProbeRoundLimit;
    return (bbr_state->rounds_since_probe_up >= rounds);
}

/* Is it time to transition from DOWN or CRUISE to REFILL? */
static int BBRHasElapsedInPhase(picoquic_bbr_state_t* bbr_state, uint64_t interval, uint64_t current_time) {
    return current_time > bbr_state->cycle_stamp + interval;
}

static int BBRIsTimeToProbeBW(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x, bbr_per_ack_state_t* rs, uint64_t current_time)
{
    if (BBRHasElapsedInPhase(bbr_state, bbr_state->bw_probe_wait, current_time) ||
        BBRIsRenoCoexistenceProbeTime(bbr_state, path_x) ||
        (BBRExpTest(bbr_state, do_enter_probeBW_after_limited) && BBRCheckAppLimitedEnded(bbr_state, rs))) {
        BBRStartProbeBW_REFILL(bbr_state, path_x);
        return 1;
    }
    else {
        return 0;
    }
}

static void BBRStartProbeBW_DOWN(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x, uint64_t current_time)
{
    bbr_state->pacing_gain = BBRProbeBwDownPacingGain;  /* pace a bit slowly */
    bbr_state->cwnd_gain = BBRProbeBwDownCwndGain;   /* maintain cwnd */
    BBRResetCongestionSignals(bbr_state);
    bbr_state->bw_probe_up_cnt = UINT32_MAX; /* not growing inflight_longterm */
    if (bbr_state->bw_probe_quickly && BBRExpTest(bbr_state, do_rapid_start)) {
        BBRPickProbeWaitEarly(bbr_state);
    }
    else {
        BBRPickProbeWait(bbr_state);
    }
    bbr_state->cycle_stamp = current_time;  /* start wall clock */
    bbr_state->ack_phase = picoquic_bbr_acks_probe_stopping;
    BBRStartRound(bbr_state, path_x);
    bbr_state->state = picoquic_bbr_alg_probe_bw_down;
    bbr_state->nb_rtt_excess = 0;
    bbr_state->app_limited_round_count = 0;
    bbr_state->app_limited_this_round = 0;

    path_x->is_cca_probing_up = 0;
}

static void BBRStartProbeBW_CRUISE(picoquic_bbr_state_t* bbr_state)
{
    bbr_state->pacing_gain = BBRProbeBwCruisePacingGain;  /* pace at rate */
    bbr_state->cwnd_gain = BBRProbeBwCruiseCwndGain;   /* maintain cwnd */
    bbr_state->state = picoquic_bbr_alg_probe_bw_cruise;
}

static void BBRStartProbeBW_REFILL(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x)
{
    bbr_state->pacing_gain = BBRProbeBwRefillPacingGain;  /* pace at rate */
    bbr_state->cwnd_gain = BBRProbeBwRefillCwndGain;   /* maintain cwnd */
    BBRResetShortTermModel(bbr_state);
    bbr_state->bw_probe_up_rounds = 0;
    bbr_state->bw_probe_up_acked = 0;
    bbr_state->prev_probe_precautionary = 0;
    bbr_state->full_bw = bbr_state->max_bw;
    bbr_state->ack_phase = picoquic_bbr_acks_refilling;
    BBRStartRound(bbr_state, path_x);
    bbr_state->state = picoquic_bbr_alg_probe_bw_refill;
    path_x->is_cca_probing_up = 1;
}

static void BBRStartProbeBW_UP(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x, bbr_per_ack_state_t * rs, uint64_t current_time)
{
    BBRResetProbeFullBW(bbr_state, rs);
    bbr_state->nb_rtt_excess = 0;
    bbr_state->pacing_gain = BBRProbeBwUpPacingGain;  /* pace at rate */
    bbr_state->cwnd_gain = BBRProbeBwUpCwndGain;   /* maintain cwnd */
    bbr_state->ack_phase = picoquic_bbr_acks_probe_starting;
    BBRStartRound(bbr_state, path_x);
    bbr_state->cycle_stamp = current_time; /* start wall clock */
    bbr_state->state = picoquic_bbr_alg_probe_bw_up;
    BBRRaiseInflightLongtermSlope(bbr_state, path_x);
    path_x->is_cca_probing_up = 1;
}

/* The core state machine logic for ProbeBW: */
static void BBRUpdateProbeBWCyclePhase(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x, bbr_per_ack_state_t * rs, uint64_t current_time)
{
    if (!bbr_state->full_bw_reached) {
        return;  /* only handling steady-state behavior here */
    }
    if (BBRAdaptLongTermModel(bbr_state, path_x, rs, current_time)) {
        return; /* already decided state transition */
    }

    switch (bbr_state->state) {
    case picoquic_bbr_alg_probe_bw_down:
        if (BBRIsTimeToProbeBW(bbr_state, path_x, rs, current_time))
            return; /* already decided state transition */
#ifdef RTTJitterBufferProbe
        if (BBRCheckPathSaturated(bbr_state, path_x, rs)) {
            return;
        }
#endif
        if (BBRIsTimeToCruise(bbr_state, path_x)) {
            if (15 * bbr_state->max_bw >= 16 * bbr_state->full_bw &&
                rs->ecn_alpha <= BBRExcessiveEcnCE) {
                /* still growing? */
                bbr_state->full_bw = bbr_state->max_bw;    /* record new baseline level */
                bbr_state->full_bw_count = 0;
                bbr_state->bw_probe_quickly = 1;
            }
            else {
                bbr_state->full_bw_count++;
                if (bbr_state->full_bw_count > 3 ||
                    rs->ecn_alpha > BBRExcessiveEcnCE) {
                    bbr_state->bw_probe_quickly = 0;
                    bbr_state->full_bw_count = 0;
                }
            }
            BBRStartProbeBW_CRUISE(bbr_state);
        }
        break;

    case picoquic_bbr_alg_probe_bw_cruise:
#ifdef RTTJitterBufferProbe
        if (BBRCheckPathSaturated(bbr_state, path_x, rs)) {
            return;
        }
#endif
        if (BBRIsTimeToProbeBW(bbr_state, path_x, rs, current_time))
            return; /* already decided state transition */
        break;

    case picoquic_bbr_alg_probe_bw_refill:
        /* After one round of REFILL, start UP */
        if (bbr_state->round_start) {
            bbr_state->check_probe_loss = 1;
            BBRStartProbeBW_UP(bbr_state, path_x, rs, current_time);
        }
        break;

    case picoquic_bbr_alg_probe_bw_up:
        if (BBRIsTimeToGoDown(bbr_state, path_x, rs, current_time)) {
            bbr_state->prev_probe_too_high = 0; /* no high loss yet */
            BBRStartProbeBW_DOWN(bbr_state, path_x, current_time);
        }
        break;

    default:
        /* In non probe BW states, do nothing. */
        return;
    }
    /* Only in probe BW states, if BW > ceiling, enter startup */
    if (BBRExpTest(bbr_state, do_bw_probe_ceiling) && bbr_state->bw > bbr_state->bw_probe_ceiling) {
        BBRReEnterStartup(bbr_state, path_x);
    }
}

static void BBREnterProbeBW(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, uint64_t current_time)
{
    bbr_state->bw_probe_ceiling = bbr_state->bw + bbr_state->bw / 2;
    BBRStartProbeBW_DOWN(bbr_state, path_x, current_time);
}
/* End of probe BW specific algorithms */

/* Drain specific processes for BBRv3 */
static void BBREnterDrain(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x)
{
    path_x->is_ssthresh_initialized = 1; /* Picoquic specific: notify transport that the startup phase is complete */
    bbr_state->state = picoquic_bbr_alg_drain;
    bbr_state->pacing_gain = 1.0 / BBRStartupCwndGain;  /* pace slowly */
    bbr_state->cwnd_gain = BBRStartupCwndGain;   /* maintain cwnd */
    bbr_state->drain_start_round = bbr_state->round_count;

    path_x->is_cca_probing_up = 0;
}

static void BBRCheckDrain(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, uint64_t current_time)
{
    if (bbr_state->state == picoquic_bbr_alg_drain &&
        (path_x->bytes_in_transit <= BBRInflight(bbr_state, path_x, 1.0) ||
            (!BBRExpTest(bbr_state, do_wait_full_drain) &&
                bbr_state->round_count > bbr_state->drain_start_round + BBRDrainMaxRounds))) {
        BBREnterProbeBW(bbr_state, path_x, current_time);  /* we estimate that the queue is drained, or give up */
    }
}
/* End of drain specific algorithms */

/* Startup extension to support careful resume */
static void BBRCheckStartupFullBandwidthGeneric(picoquic_bbr_state_t* bbr_state,
    bbr_per_ack_state_t * rs, double threshold)
{
    if (bbr_state->full_bw_reached ||
        !bbr_state->round_start || rs->is_app_limited) {
        return;  /* no need to check for a full pipe now */
    }

    if ((double)bbr_state->max_bw >= threshold*((double)bbr_state->full_bw)) {
        /* still growing? */
        bbr_state->full_bw = bbr_state->max_bw;    /* record new baseline level */
        bbr_state->full_bw_count = 0;
        return;
    }
    bbr_state->full_bw_count++; /* another round w/o much growth */
    if (bbr_state->full_bw_count >= 3) {
        bbr_state->full_bw_reached = 1;
    }
}

static void BBREnterStartupResume(picoquic_bbr_state_t* bbr_state)
{
    /* This code is called either when the "bdp seed" is set, or
     * upon "Enter Startup"
     */
    bbr_state->state = picoquic_bbr_alg_startup_resume;
    bbr_state->pacing_gain = BBRStartupResumePacingGain;
    bbr_state->cwnd_gain = BBRStartupResumeCwndGain;
}

static void BBRCheckStartupResume(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t* rs)
{
    if (bbr_state->state == picoquic_bbr_alg_startup_resume) {
        uint64_t min_rtt = (bbr_state->min_rtt == UINT64_MAX) ? path_x->rtt_sample : bbr_state->min_rtt;
        BBRCheckStartupHighLoss(bbr_state, path_x, rs);
        if (!bbr_state->full_bw_reached && PICOQUIC_BYTES_FROM_RATE(min_rtt, bbr_state->max_bw) > 
            (uint64_t)(BBRStartupResumeIncreaseThreshold * bbr_state->bdp_seed)) {
            BBREnterStartup(bbr_state, path_x);
        }
        else {
            BBRCheckStartupFullBandwidthGeneric(bbr_state, rs, BBRStartupResumeIncreaseThreshold);
            if (bbr_state->full_bw_reached) {
                if (bbr_state->full_bw_count > 0) {
                    bbr_state->bw_probe_quickly = 1;
                    bbr_state->full_bw_count = 0;
                }
                BBREnterDrain(bbr_state, path_x);
            }
        }
    }
}

/* Startup specific processes for BBRv3 */
static void BBRCheckStartupHighLoss(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x, bbr_per_ack_state_t * rs)
{
    if (BBRExpTest(bbr_state, do_count_loss_ranges)) {
        /* ECN counts cannot tell adjacent marks from scattered ones: CE marks count as one range per round, however ACKs group them */
        bbr_state->startup_loss_ranges_in_round += rs->newly_lost_ranges;
        if (rs->newly_ce > 0) {
            bbr_state->startup_ce_in_round = 1;
        }
        if (IsInflightTooHigh(bbr_state, path_x, rs)) {
            bbr_state->startup_inflight_too_high_in_round = 1;
        }
        if (bbr_state->round_start) {
            if (bbr_state->startup_inflight_too_high_in_round &&
                bbr_state->startup_loss_ranges_in_round + bbr_state->startup_ce_in_round >= BBRStartupFullLossCnt) {
                bbr_state->full_bw_reached = 1;
            }
            bbr_state->startup_inflight_too_high_in_round = 0;
            bbr_state->startup_ce_in_round = 0;
            bbr_state->startup_loss_ranges_in_round = 0;
        }
    }
    else {
        /* Exit startup if in recovery, with a loss rate above BBRLossThresh and at least
         * BBRStartupFullLossCnt losses in the round.
         * ECN counts cannot tell adjacent marks from scattered ones: CE marks count as one loss per round, however ACKs group them */
        if (!bbr_state->full_bw_reached && bbr_state->loss_round_start && InLossRecovery(bbr_state) &&
            bbr_state->loss_events_in_round + bbr_state->is_ce_in_round >= BBRStartupFullLossCnt &&
            IsInflightTooHigh(bbr_state, path_x, rs)) {
            bbr_state->full_bw_reached = 1;
            bbr_state->undo_state = picoquic_bbr_alg_startup;
            bbr_state->inflight_longterm = (bbr_state->bdp > bbr_state->inflight_latest) ? bbr_state->bdp : bbr_state->inflight_latest;
        }
    }
}

static void BBRCheckStartupFullBandwidth(picoquic_bbr_state_t* bbr_state,
    bbr_per_ack_state_t * rs)
{
    if (bbr_state->full_bw_reached ||
        !bbr_state->round_start || rs->is_app_limited) {
        return;  /* no need to check for a full pipe now */
    }
    /* Using here 5/4 test instead of double 1.25 */
    if (4*rs->delivery_rate >= 5*bbr_state->full_bw) {
        /* still growing? */
        bbr_state->full_bw = rs->delivery_rate;    /* record new baseline level */
        bbr_state->full_bw_count = 0;
        if (rs->ecn_frac < 0.2) {
            return;
        }
    }
    bbr_state->full_bw_count++; /* another round w/o much growth */
    if (bbr_state->full_bw_count >= 3 || rs->ecn_frac >= BBRExcessiveEcnCE) {
        bbr_state->full_bw_reached = 1;
    }
}

static void BBRCheckStartupDone(picoquic_bbr_state_t* bbr_state,
    picoquic_path_t * path_x, bbr_per_ack_state_t * rs)
{
    if (bbr_state->state == picoquic_bbr_alg_startup) {
        BBRCheckStartupFullBandwidth(bbr_state, rs);
        BBRCheckStartupHighLoss(bbr_state, path_x, rs);
#ifdef RTTJitterBufferStartup
        if (BBRExpTest(bbr_state, do_early_exit) && bbr_state->min_rtt > PICOQUIC_MINRTT_THRESHOLD && IsRTTTooHigh(bbr_state)) {
            bbr_state->full_bw_reached = 1;
        }
#endif
        if (bbr_state->full_bw_reached) {
            bbr_state->bw_probe_quickly = 1;
            bbr_state->full_bw_count = 0;
            BBREnterDrain(bbr_state, path_x);
        }
    }
}

static void BBREnterStartup(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x)
{
    bbr_state->state = picoquic_bbr_alg_startup;
    bbr_state->pacing_gain = BBRStartupPacingGain;
    bbr_state->cwnd_gain = BBRStartupCwndGain;
    path_x->is_cca_probing_up = 1;
}

static void BBRReEnterStartup(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x)
{
    bbr_state->full_bw = 0;
    bbr_state->full_bw_reached = 0;
    bbr_state->full_bw_count = 0;
    bbr_state->bw_probe_quickly = 1;
    if (bbr_state->bdp_seed > 0) {
        BBREnterStartupResume(bbr_state);
        path_x->is_cca_probing_up = 1;
    } else {
        BBREnterStartup(bbr_state, path_x);
    }
}

/* End of BBRv3 startup specific */

/* Startup long RTT -- in that state, the code uses Hystart rather than BBR Startup */
void BBREnterStartupLongRTT(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x)
{
    uint64_t cwnd = PICOQUIC_CWIN_INITIAL;
    bbr_state->state = picoquic_bbr_alg_startup_long_rtt;

    if (path_x->rtt_min > PICOQUIC_TARGET_RENO_RTT) {
        if (path_x->rtt_min > PICOQUIC_TARGET_SATELLITE_RTT) {
            cwnd = (uint64_t)((double)cwnd * (double)PICOQUIC_TARGET_SATELLITE_RTT / (double)PICOQUIC_TARGET_RENO_RTT);
        }
        else {
            cwnd = (uint64_t)((double)cwnd * (double)path_x->rtt_min / (double)PICOQUIC_TARGET_RENO_RTT);
        }
    }
    if (cwnd < bbr_state->bdp_seed) {
        cwnd = bbr_state->bdp_seed;
    }
    if (cwnd > path_x->cwin) {
        path_x->cwin = cwnd;
    }
    path_x->is_cca_probing_up = 1;
}

static void BBRExitStartupLongRtt(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, uint64_t current_time)
{
    /* Reset the round filter so it will start at current time */
    BBRStartRound(bbr_state, path_x);
    bbr_state->round_count++;
    bbr_state->rounds_since_probe_up++;
    bbr_state->round_start = 1;
    /* Set the filled pipe indicator */
    bbr_state->full_bw_reached = 1;
    /* Check the RTT measurement for pathological cases */
    if ((bbr_state->rtt_filter.is_init || bbr_state->rtt_filter.sample_current > 0) &&
        bbr_state->min_rtt > 30000000 &&
        bbr_state->rtt_filter.sample_max < bbr_state->min_rtt) {
        bbr_state->min_rtt = bbr_state->rtt_filter.sample_max;
        bbr_state->min_rtt_stamp = current_time;
    }
#ifdef RTTJitterBuffer_maybe
    BBRResetRTTJitterBuffer(bbr_state, bbr_state->min_rtt, current_time);
#endif
    /* Enter drain */
    BBREnterDrain(bbr_state, path_x);
    /* If there were just few bytes in transit, enter probe */
    BBRCheckDrain(bbr_state, path_x, current_time);
}

void BBRCheckStartupLongRtt(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t* rs, uint64_t current_time)
{
    if ((bbr_state->state == picoquic_bbr_alg_startup ||
        bbr_state->state == picoquic_bbr_alg_startup_resume) &&
        BBRExpTest(bbr_state, do_long_rtt) &&
        path_x->rtt_min > BBRLongRttThreshold) {
        BBREnterStartupLongRTT(bbr_state, path_x);
    }
    else if (bbr_state->state != picoquic_bbr_alg_startup_long_rtt) {
        return;
    }

    if (picoquic_cc_hystart_test(&bbr_state->rtt_filter, rs->rtt_sample,
        path_x->pacing.packet_time_microsec, current_time, 0)) {
        BBRExitStartupLongRtt(bbr_state, path_x, current_time);
    }
    else if (rs->ecn_alpha > BBRExcessiveEcnCE) {
        BBRExitStartupLongRtt(bbr_state, path_x, current_time);
    }
    else {
        /* CE marked packets count as lost bytes, one MTU each, moved out of the acked bytes */
        uint64_t ce_bytes = rs->newly_ce * path_x->send_mtu;
        int excessive_loss;
        if (ce_bytes > rs->newly_acked) {
            ce_bytes = rs->newly_acked;
        }
        excessive_loss = picoquic_cc_hystart_loss_volume_test(&bbr_state->rtt_filter, picoquic_congestion_notification_repeat,
            rs->newly_acked - ce_bytes, rs->newly_lost + ce_bytes);
        if (excessive_loss) {
            BBRExitStartupLongRtt(bbr_state, path_x, current_time);
        }
    }
}

void BBRUpdateStartupLongRtt(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t* rs)
{
    if (path_x->last_time_acked_data_frame_sent > path_x->last_sender_limited_time) {
        path_x->cwin += picoquic_cc_slow_start_increase(path_x, rs->newly_acked);
    }

    uint64_t max_win = PICOQUIC_BYTES_FROM_RATE(bbr_state->min_rtt, path_x->peak_bandwidth_estimate);
    if (max_win < bbr_state->bdp_seed) {
        max_win = bbr_state->bdp_seed;
    }

    uint64_t min_win = max_win /= 2;

    if (path_x->cwin < min_win) {
        path_x->cwin = min_win;
    }
}

void BBRSetBdpSeed(picoquic_bbr_state_t* bbr_state, uint64_t bdp_seed)
{
    bbr_state->bdp_seed = bdp_seed;
    if (bbr_state->state == picoquic_bbr_alg_startup &&
        bbr_state->bdp_seed > PICOQUIC_BYTES_FROM_RATE(bbr_state->min_rtt, bbr_state->max_bw)){
        BBREnterStartupResume(bbr_state);
    }
}

/* BBRv3 per loss steps. */

/* At what prefix of packet did losses exceed BBRLossThresh? */
static uint64_t BBRInflightAtLoss(bbr_per_ack_state_t * rs, picoquic_per_ack_state_t* packet_state)
{
    uint64_t packet_size = packet_state->nb_bytes_newly_lost;
    /* What was in flight before this packet? */
    uint64_t inflight_prev = (rs->tx_in_flight > packet_size) ? rs->tx_in_flight - packet_size : 0;
    /* What was lost before this packet? */
    uint64_t lost_prev = (rs->lost > packet_size) ? rs->lost - packet_size : 0;
    double lost_prefix = (BBRLossThresh * (double)inflight_prev - (double)lost_prev) / (1.0 - BBRLossThresh);
    if (lost_prefix < 0) {
        lost_prefix = 0; /* the threshold was already crossed before this packet */
    }
    /* At what inflight value did losses cross BBRLossThresh? */
    uint64_t inflight = inflight_prev + (uint64_t)lost_prefix;
    return inflight;
}
/* RTO recovery has no fresh ACK rate sample when a repeated loss is declared.
 * Keep this direct cwnd guard scoped to RTO recovery; normal repeat losses
 * still flow through BBRHandleLostPacket() and the inflight_longterm model.
 */
static void BBRUpdateRtoRecoveryOnRepeatLoss(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x, uint64_t newly_lost)
{
    if (BBRExpTest(bbr_state, do_packet_conservation) &&
        path_x->nb_retransmit >= 1 && bbr_state->is_in_recovery && bbr_state->is_rto_recovery) {
        if (path_x->cwin > newly_lost) {
            path_x->cwin -= newly_lost;
            if (path_x->cwin < 2 * path_x->send_mtu) {
                path_x->cwin = 2 * path_x->send_mtu;
            }
        }
    }
}

/* This is the handling specified in the draft.
* There is no reaction to timeout losses; repeat losses use the
* packet snapshot populated by loss declaration.
 */
static void BBRHandleLostPacket(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x, picoquic_per_ack_state_t* packet_state, uint64_t current_time)
{
    if (bbr_state->check_probe_loss == 0) {
        return; /* not a packet sent while probing bandwidth */
    }
    bbr_per_ack_state_t rs = { 0 };
    BBRSetRsFromAckState(path_x, packet_state, &rs);

    if (IsInflightTooHigh(bbr_state, path_x, &rs)) {
        rs.tx_in_flight = BBRInflightAtLoss(&rs, packet_state);
        BBRHandleInflightTooHigh(bbr_state, path_x, &rs, current_time);
    }
}

/* Start a loss round at the first loss, count the losses in the round */
static void BBRNoteLoss(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, uint64_t lost_packet_number)
{
    if (!bbr_state->is_loss_in_round) {
        bbr_state->loss_round_delivered = path_x->delivered;
    }
    BBRCountLossForUndo(bbr_state, path_x, lost_packet_number);
    bbr_state->is_undo_needed = 1;
    bbr_state->is_loss_in_round = 1;
    bbr_state->loss_events_in_round++;
}

static void BBRUpdateOnLoss(picoquic_bbr_state_t* bbr_state, picoquic_path_t * path_x, picoquic_per_ack_state_t* packet_state, uint64_t current_time)
{
    BBRNoteLoss(bbr_state, path_x, packet_state->lost_packet_number);
    BBRUpdateRtoRecoveryOnRepeatLoss(bbr_state, path_x, packet_state->nb_bytes_newly_lost);
    BBRHandleLostPacket(bbr_state, path_x, packet_state, current_time);
}

static void BBRComputeEcnFrac(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t * rs)
{
    uint64_t ecn_ect0_total_remote = path_x->ecn_ect0_total_remote;
    uint64_t ecn_ect1_total_remote = path_x->ecn_ect1_total_remote;
    uint64_t ecn_ce_total_remote = path_x->ecn_ce_total_remote;
    uint64_t delta_ect0 = 0;
    uint64_t delta_ect1 = 0;
    uint64_t delta_ce = 0;
    rs->ecn_frac = 0.0;

    if (ecn_ect0_total_remote >= bbr_state->ecn_ect0_last_round &&
        ecn_ect1_total_remote >= bbr_state->ecn_ect1_last_round &&
        ecn_ce_total_remote >= bbr_state->ecn_ce_last_round) {
        delta_ect0 = ecn_ect0_total_remote - bbr_state->ecn_ect0_last_round;
        delta_ect1 = ecn_ect1_total_remote - bbr_state->ecn_ect1_last_round;
        delta_ce = ecn_ce_total_remote - bbr_state->ecn_ce_last_round;

        if (delta_ect0 + delta_ect1 + delta_ce > 0) {
            rs->ecn_ce = delta_ce;
            rs->ecn_frac = (double)delta_ce / (double)(delta_ect0 + delta_ect1 + delta_ce);
            rs->ecn_alpha = (rs->ecn_frac + 15.0 * bbr_state->ecn_alpha) / 16.0;
        }
    }
    if (ecn_ce_total_remote > bbr_state->ecn_ce_last_ack) {
        rs->newly_ce = ecn_ce_total_remote - bbr_state->ecn_ce_last_ack;
    }
    bbr_state->ecn_ce_last_ack = ecn_ce_total_remote;
}

static void BBRAdvanceEcnFrac(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t* rs)
{
    if (bbr_state->round_start) {
        uint64_t ecn_ect0_total_remote = path_x->ecn_ect0_total_remote;
        uint64_t ecn_ect1_total_remote = path_x->ecn_ect1_total_remote;
        uint64_t ecn_ce_total_remote = path_x->ecn_ce_total_remote;

        if (ecn_ect0_total_remote < bbr_state->ecn_ect0_last_round ||
            ecn_ect1_total_remote < bbr_state->ecn_ect1_last_round ||
            ecn_ce_total_remote < bbr_state->ecn_ce_last_round) {
            bbr_state->ecn_alpha = 0;
        }
        else {
            bbr_state->ecn_alpha = (rs->ecn_frac + 15.0 * bbr_state->ecn_alpha) / 16;
        }
        bbr_state->ecn_ect0_last_round = ecn_ect0_total_remote;
        bbr_state->ecn_ect1_last_round = ecn_ect1_total_remote;
        bbr_state->ecn_ce_last_round = ecn_ce_total_remote;
    }
}

/* BBRv3 per ACK steps
* The function BBRUpdateOnACK is executed for each ACK notification on the API 
*/
static void BBRUpdateModelAndState(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t * rs, uint64_t current_time)
{
    BBRUpdateLatestDeliverySignals(bbr_state, path_x, rs);
    BBRUpdateCongestionSignals(bbr_state, path_x, rs);
    BBRUpdateACKAggregation(bbr_state, path_x, rs, current_time);
    BBRCheckStartupLongRtt(bbr_state, path_x, rs, current_time);
    BBRCheckStartupResume(bbr_state, path_x, rs);
    BBRCheckStartupDone(bbr_state, path_x, rs);
    BBRCheckRecovery(bbr_state, path_x, rs, current_time);
    BBRCheckDrain(bbr_state, path_x, current_time);
    BBRUpdateProbeBWCyclePhase(bbr_state, path_x, rs, current_time);
    BBRUpdateMinRTT(bbr_state, rs, current_time);
    BBRCheckProbeRTT(bbr_state, path_x, rs, current_time);
    BBRAdvanceLatestDeliverySignals(bbr_state, rs);
    BBRAdvanceEcnFrac(bbr_state, path_x, rs);
    BBRBoundBWForModel(bbr_state);
}

static void BBRUpdateControlParameters(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t * rs)
{
    BBRSetPacingRate(bbr_state);
    BBRSetSendQuantum(bbr_state, path_x);
    BBRSetCwnd(bbr_state, path_x, rs);
}

void  BBRUpdateOnACK(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, bbr_per_ack_state_t * rs, uint64_t current_time)
{
    BBRUpdateModelAndState(bbr_state, path_x, rs, current_time);
    if (bbr_state->state == picoquic_bbr_alg_startup_long_rtt) {
        BBRUpdateStartupLongRtt(bbr_state, path_x, rs);
    }
    else {
        BBRUpdateControlParameters(bbr_state, path_x, rs);
    }
}

/* First step of BBR ACK processing:
* convert the discrete arguments of "picoquic_bbr_notify"
* into the "rs" structure used in the BBRv3 draft. We do
* that so that it is easy to compare the code to the draft.
* 
* 
 * Code maintains the following counters per path
 * - total_bytes_lost -- number of bytes deemed lost from beginning of path
 * - delivered -- amount delivered so far
 * - rtt_sample -- last rtt sample
 * - bytes_in_transit -- bytes currently in flight
 * 
 * It does not contain `data_lost`, but that could be inferred if
 * we keep a variable `nb_bytes_lost_since_packet_sent`.
 * The packet data contains: delivered_prior, so that the BBR variable
 * "delivered" can be computed = path->delivered - packet->delivered_prior.
 */
static void BBRSetRsFromAckState(picoquic_path_t* path_x, picoquic_per_ack_state_t* ack_state, bbr_per_ack_state_t* rs)
{
    /* Need to compute the delivery rate */
    if (path_x->bandwidth_estimate > 0) {
        rs->delivery_rate = path_x->bandwidth_estimate;
    }
    else if (ack_state->rtt_measurement > 0) {
        rs->delivery_rate = PICOQUIC_RATE_FROM_BYTES(ack_state->nb_bytes_delivered_since_packet_sent, ack_state->rtt_measurement);
    }
    else
    {
        rs->delivery_rate = 40000;
    }
    rs->delivered = ack_state->nb_bytes_delivered_since_packet_sent;
    /* variable in path */
    rs->rtt_sample = path_x->rtt_sample;
    /* variables from call */
    rs->newly_acked = ack_state->nb_bytes_acknowledged; /* volume of data acked by current ack */
    rs->newly_lost = ack_state->nb_bytes_newly_lost; /* volume of data marked lost on ack received */
    rs->newly_lost_ranges = ack_state->nb_loss_ranges_newly_lost;
    rs->lost = ack_state->nb_bytes_lost_since_packet_sent;
    rs->tx_in_flight = ack_state->inflight_prior;
    rs->is_app_limited = ack_state->is_app_limited; /*Checked that this is properly implemented */   
    rs->is_cwnd_limited = ack_state->is_cwnd_limited;
}

static void picoquic_bbr_notify_ack(
    picoquic_bbr_state_t* bbr_state,
    picoquic_path_t* path_x,
    picoquic_per_ack_state_t* ack_state,
    uint64_t current_time)
{
    bbr_per_ack_state_t rs = { 0 };
    BBRSetRsFromAckState(path_x, ack_state, &rs);
    BBRComputeEcnFrac(bbr_state, path_x, &rs);
    if (!bbr_state->is_pacing_rate_from_rtt && !BBRExpTest(bbr_state, do_slow_initial_pacing)) {
        BBRInitPacingRate(bbr_state, path_x);
    }
    BBRUpdateOnACK(bbr_state, path_x, &rs, current_time);
}

/* Back to the address used before a spurious reset: restore min_rtt and cwin. If the pipe was
 * filled, also restore the bandwidth model and resume in probe BW from the current time.
 * Packets sent before the restore are excluded by the path's cc_reset_pn. */
static void picoquic_bbr_reset_spurious(picoquic_bbr_state_t* bbr_state, picoquic_path_t* path_x, uint64_t current_time)
{
    bbr_pre_reset_t pre_reset = bbr_state->pre_reset;

    picoquic_bbr_reset(bbr_state, path_x, current_time);
    if (path_x->pre_reset.is_valid && pre_reset.min_rtt != UINT64_MAX && pre_reset.min_rtt > 0) {
        bbr_state->min_rtt = pre_reset.min_rtt;
        bbr_state->min_rtt_stamp = current_time;
        if (pre_reset.full_bw_reached && pre_reset.max_bw > 0 && pre_reset.state != picoquic_bbr_alg_startup &&
            pre_reset.state != picoquic_bbr_alg_startup_long_rtt && pre_reset.state != picoquic_bbr_alg_startup_resume) {
            bbr_state->max_bw = pre_reset.max_bw;
            memcpy(bbr_state->max_bw_filter, pre_reset.max_bw_filter, sizeof(pre_reset.max_bw_filter));
            bbr_state->bw = pre_reset.max_bw;
            bbr_state->full_bw = pre_reset.full_bw;
            bbr_state->inflight_longterm = pre_reset.inflight_longterm;
            bbr_state->full_bw_reached = 1;
            path_x->is_ssthresh_initialized = 1;
            BBREnterProbeBW(bbr_state, path_x, current_time);
            BBRSetPacingRate(bbr_state);
        }
        BBRUpdateMaxInflight(bbr_state, path_x);
        BBRSetSendQuantum(bbr_state, path_x);
        if (path_x->pre_reset.cwin > path_x->cwin) {
            path_x->cwin = path_x->pre_reset.cwin;
        }
        if (bbr_state->pacing_rate > 0) {
            picoquic_update_pacing_rate(path_x, bbr_state->pacing_rate, bbr_state->send_quantum);
        }
    }
}

/*
 * In order to implement BBR, we map generic congestion notification
 * signals to the corresponding BBR actions.
 */
static void picoquic_bbr_notify(
    picoquic_cnx_t* UNUSED(cnx),
    picoquic_path_t* path_x,
    picoquic_congestion_notification_t notification,
    picoquic_per_ack_state_t * ack_state,
    uint64_t current_time)
{
#ifdef _WINDOWS
    UNREFERENCED_PARAMETER(cnx);
#endif
    picoquic_bbr_state_t* bbr_state = (picoquic_bbr_state_t*)path_x->congestion_alg_state;

    if (bbr_state != NULL) {
        switch (notification) {
        case picoquic_congestion_notification_ecn_ec:
            /* Already handled as part of ACK ECN accounting in BBRComputeEcnFrac(). */
            break;
        case picoquic_congestion_notification_repeat:
            BBRUpdateOnLoss(bbr_state, path_x, ack_state, current_time);
            break;
        case picoquic_congestion_notification_timeout:
            BBRExitLostFeedback(bbr_state, path_x);
            /* No reaction to a PTO, but the loss counts if persistent congestion is found spurious */
            BBRCountLossForUndo(bbr_state, path_x, ack_state->lost_packet_number);
            break;
        case picoquic_congestion_notification_persistent_congestion:
            BBRExitLostFeedback(bbr_state, path_x);
            BBROnEnterRTO(bbr_state, path_x, ack_state->lost_packet_number);
            break;
        case picoquic_congestion_notification_spurious_repeat:
            BBROnSpuriousLoss(bbr_state, path_x, ack_state->lost_packet_number);
            break;
        case picoquic_congestion_notification_lost_feedback:
            /* Feedback has been lost. It will be restored at the next notification. */
            if (BBRExpTest(bbr_state, do_control_lost)) {
                BBREnterLostFeedback(bbr_state, path_x);
            }
            break;
        case picoquic_congestion_notification_rtt_measurement:
            /* BBR consumes RTT samples through the acknowledgement notification. */
            break;
        case picoquic_congestion_notification_acknowledgement:
            BBRExitLostFeedback(bbr_state, path_x);
            picoquic_bbr_notify_ack(bbr_state, path_x, ack_state, current_time);
            if (bbr_state->state == picoquic_bbr_alg_startup_long_rtt) {
                picoquic_update_pacing_data(path_x, 1);
            }
            else if (bbr_state->pacing_rate > 0) {
                /* Set the pacing rate in picoquic sender */
                picoquic_update_pacing_rate(path_x, bbr_state->pacing_rate, bbr_state->send_quantum);
            }
            break;
        case picoquic_congestion_notification_restart_from_idle:
            if (BBROnTransmit(bbr_state, path_x, ack_state, current_time) && bbr_state->pacing_rate > 0) {
                path_x->is_cc_data_updated = 1;
                picoquic_update_pacing_rate(path_x, bbr_state->pacing_rate, bbr_state->send_quantum);
            }
            break;
        case picoquic_congestion_notification_cwin_blocked:
            break;
        case picoquic_congestion_notification_reset:
            picoquic_bbr_reset(bbr_state, path_x, current_time);
            /* The reset sets the startup pacing rate, apply it to the path */
            BBRSetSendQuantum(bbr_state, path_x);
            picoquic_update_pacing_rate(path_x, bbr_state->pacing_rate, bbr_state->send_quantum);
            break;
        case picoquic_congestion_notification_spurious_reset:
            picoquic_bbr_reset_spurious(bbr_state, path_x, current_time);
            break;
        case picoquic_congestion_notification_seed_cwin:
            BBRSetBdpSeed(bbr_state, ack_state->nb_bytes_acknowledged);
            break;
        default:
            /* ignore */
            break;
        }

        if (notification != picoquic_congestion_notification_restart_from_idle) {
            path_x->is_cc_data_updated = 1;
        }
    }
}

/* Observe the state of congestion control */

void picoquic_bbr_observe(picoquic_path_t* path_x, uint64_t* cc_state, uint64_t* cc_param)
{
    picoquic_bbr_state_t* bbr_state = (picoquic_bbr_state_t*)path_x->congestion_alg_state;
    uint64_t observed_state = ((uint64_t)bbr_state->state) & 0xff;

    /* Low 8 bits keep the primary BBR state. Higher bits add stable BBR
     * substate flags for qlog/memlog/perflog diagnostics. */
    observed_state |= (((uint64_t)bbr_state->ack_phase) & 0xff) << 8;
    observed_state |= ((uint64_t)bbr_state->full_bw_reached) << 16;
    observed_state |= ((uint64_t)bbr_state->is_in_recovery) << 17;
    observed_state |= ((uint64_t)bbr_state->is_rto_recovery) << 18;
    observed_state |= ((uint64_t)bbr_state->packet_conservation) << 19;
    observed_state |= ((uint64_t)bbr_state->idle_restart) << 20;

    *cc_state = observed_state;
    *cc_param = bbr_state->bw;
}

#define picoquic_bbr_ID "bbr" /* BBR */

picoquic_congestion_algorithm_t picoquic_bbr_algorithm_struct = {
    picoquic_bbr_ID, PICOQUIC_CC_ALGO_NUMBER_BBR, PICOQUIC_ECN_ECT_0,
    picoquic_bbr_init,
    picoquic_bbr_notify,
    picoquic_bbr_delete,
    picoquic_bbr_observe
};

picoquic_congestion_algorithm_t* picoquic_bbr_algorithm = &picoquic_bbr_algorithm_struct;
