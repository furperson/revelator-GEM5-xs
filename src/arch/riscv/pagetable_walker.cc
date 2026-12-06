/*
 * Copyright (c) 2012 ARM Limited
 * Copyright (c) 2020 Barkhausen Institut
 * All rights reserved.
 *
 * The license below extends only to copyright in the software and shall
 * not be construed as granting a license to any other intellectual
 * property including but not limited to intellectual property relating
 * to a hardware implementation of the functionality of the software
 * licensed hereunder.  You may use the software subject to the license
 * terms below provided that you ensure that this notice is replicated
 * unmodified and in its entirety in all distributions of the software,
 * modified or unmodified, in source code or in binary form.
 *
 * Copyright (c) 2007 The Hewlett-Packard Development Company
 * All rights reserved.
 *
 * The license below extends only to copyright in the software and shall
 * not be construed as granting a license to any other intellectual
 * property including but not limited to intellectual property relating
 * to a hardware implementation of the functionality of the software
 * licensed hereunder.  You may use the software subject to the license
 * terms below provided that you ensure that this notice is replicated
 * unmodified and in its entirety in all distributions of the software,
 * modified or unmodified, in source code or in binary form.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met: redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer;
 * redistributions in binary form must reproduce the above copyright
 * notice, this list of conditions and the following disclaimer in the
 * documentation and/or other materials provided with the distribution;
 * neither the name of the copyright holders nor the names of its
 * contributors may be used to endorse or promote products derived from
 * this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "arch/riscv/pagetable_walker.hh"

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <numeric>

#include "arch/riscv/faults.hh"
#include "arch/riscv/page_size.hh"
#include "arch/riscv/pagetable.hh"
#include "arch/riscv/tlb.hh"
#include "base/bitfield.hh"
#include "base/logging.hh"
#include "base/trace.hh"
#include "base/trie.hh"
#include "base/types.hh"
#include "cpu/base.hh"
#include "cpu/thread_context.hh"
#include "debug/PageTableWalker.hh"
#include "debug/PageTableWalker2.hh"
#include "debug/PageTableWalker3.hh"
#include "debug/PageTableWalkerTwoStage.hh"
#include "debug/RevelatorTiming.hh"
#include "mem/packet_access.hh"
#include "mem/request.hh"
#include "mem/revelator_bandwidth.hh"
#include "mem/revelator_speculation.hh"

namespace gem5
{

namespace RiscvISA {

namespace
{
enum LatencyOutcome { Ok, Failed, Squashed, Stale };
enum CandidateSkip { InvalidCandidate, Policy, UnsafeLine, PortRejected };

void
kindCount(statistics::Vector &stat, unsigned kind)
{
    ++stat[0];
    ++stat[kind];
}

unsigned accessClass(BaseMMU::Mode mode) { return mode == BaseMMU::Write; }
}

Walker::LatencyStats::LatencyStats(
    statistics::Group *parent, const char *name,
    std::initializer_list<const char *> classes)
    : statistics::Group(parent, name),
      ADD_STAT(count, statistics::units::Count::get(), "Completed samples"),
      ADD_STAT(sum, statistics::units::Tick::get(), "Sum of sample latency")
{
    count.init(classes.size());
    sum.init(classes.size());
    histogram.reserve(classes.size());
    unsigned index = 0;
    for (const char *label : classes) {
        count.subname(index, label);
        sum.subname(index++, label);
        auto hist = std::make_unique<statistics::Histogram>(
            this, label, statistics::units::Tick::get(), "Latency histogram");
        hist->init(32).flags(statistics::nozero);
        histogram.push_back(std::move(hist));
    }
}

void
Walker::LatencyStats::sample(unsigned index, Tick ticks)
{
    ++count[index];
    sum[index] += ticks;
    histogram[index]->sample(ticks);
}

// Keep the outcome ordering identical across all latency components.
#define MEMORY_LATENCY_CLASSES \
    {"read_ok", "read_fault", "read_squash", "read_stale", \
     "write_ok", "write_fault", "write_squash", "write_stale"}
#define MISS_LATENCY_CLASSES \
    {"root_read_ok", "root_read_fault", "root_read_squash", "root_read_stale", \
     "root_write_ok", "root_write_fault", "root_write_squash", \
     "root_write_stale", \
     "nonleaf_read_ok", "nonleaf_read_fault", "nonleaf_read_squash", \
     "nonleaf_read_stale", "nonleaf_write_ok", "nonleaf_write_fault", \
     "nonleaf_write_squash", "nonleaf_write_stale"}

Walker::WalkerStats::WalkerStats(statistics::Group *parent)
    : statistics::Group(parent),
      ADD_STAT(ptwMemCount, statistics::units::Count::get(),
               "Number of PTW memory requests sent"),
      ADD_STAT(ptwMemCycle, statistics::units::Cycle::get(),
               "Cycles with at least one PTW memory request in flight"),
      ADD_STAT(ptwAvgMemLatency,
               statistics::units::Rate<
                   statistics::units::Cycle,
                   statistics::units::Count>::get(),
               "Average PTW memory latency",
               ptwMemCycle / ptwMemCount),
      ADD_STAT(revelatorEligibleMisses, statistics::units::Count::get(),
               "Eligible direct one-stage misses"),
      ADD_STAT(revelatorIssuedData, statistics::units::Count::get(),
               "Issued Revelator data-line reads"),
      ADD_STAT(revelatorIssuedPt, statistics::units::Count::get(),
               "Issued Revelator final-PTE reads"),
      ADD_STAT(revelatorSkips, statistics::units::Count::get(),
               "Skipped Revelator candidates"),
      ADD_STAT(revelatorFullMatches, statistics::units::Count::get(),
               "Exact Revelator physical matches"),
      ADD_STAT(revelatorLineMatches, statistics::units::Count::get(),
               "Revelator cache-line matches"),
      ADD_STAT(revelatorCancellations, statistics::units::Count::get(),
               "Wrong outstanding reads whose private fill was suppressed"),
      ADD_STAT(revelatorInvalidations, statistics::units::Count::get(),
               "Wrong predictions marked for private L2 line removal"),
      ADD_STAT(revelatorJournalOverflow, statistics::units::Count::get(),
               "Revelator journal overflows"),
      ADD_STAT(revelatorFaults, statistics::units::Count::get(),
               "Faulted Revelator walks"),
      ADD_STAT(revelatorNoContext, statistics::units::Count::get(),
               "Eligible misses without active context"),
      ADD_STAT(revelatorDuplicateCandidates, statistics::units::Count::get(),
               "Duplicate Revelator candidate lines"),
      ADD_STAT(revelatorResponseErrors, statistics::units::Count::get(),
               "Errors returned by speculative requests"),
      ADD_STAT(revelatorPeerSupplied, statistics::units::Count::get(),
               "Candidate reads answered authoritatively by a peer cache"),
      ADD_STAT(revelatorEarlyMatches, statistics::units::Count::get(),
               "Matching candidate responses before demand resolution"),
      ADD_STAT(revelatorLateMatches, statistics::units::Count::get(),
               "Matching candidate responses after demand resolution"),
      ADD_STAT(revelatorBeforePtw, statistics::units::Count::get(),
               "Speculative reads sent before first authoritative PTW read"),
      ADD_STAT(revelatorMissToPtwCycles, statistics::units::Cycle::get(),
               "Sum of miss-to-first-authoritative-read cycles"),
      ADD_STAT(revelatorMissToIssueCycles, statistics::units::Cycle::get(),
               "Sum of miss-to-speculative-issue cycles"),
      ADD_STAT(revelatorAbortedBeforeIssue, statistics::units::Count::get(),
               "Reserved candidates discarded before walker port issue"),
      ADD_STAT(revelatorLeafAlreadyRequested, statistics::units::Count::get(),
               "Final PTE candidates skipped after the authoritative read"),
      ADD_STAT(revelatorPlacementWindows, statistics::units::Count::get(),
               "Closed placement windows of successful data allocations"),
      ADD_STAT(revelatorPlacementEmpty, statistics::units::Count::get(),
               "Observations with no new successful data allocations"),
      ADD_STAT(revelatorPlacementPartial, statistics::units::Count::get(),
               "Observations below the configured placement window"),
      ADD_STAT(revelatorPlacementSamples, statistics::units::Count::get(),
               "Successful data allocations in closed placement windows"),
      ADD_STAT(revelatorPlacementTier1, statistics::units::Count::get(),
               "Tier 1 allocations in closed placement windows"),
      ADD_STAT(revelatorPlacementTier2, statistics::units::Count::get(),
               "Tier 2 allocations in closed placement windows"),
      ADD_STAT(revelatorPlacementTier3, statistics::units::Count::get(),
               "Tier 3 allocations in closed placement windows"),
      ADD_STAT(revelatorPlacementRegressions, statistics::units::Count::get(),
               "Placement counter regressions or rebinds"),
      ADD_STAT(revelatorDecisions, statistics::units::Count::get(),
               "Revelator data-filter decisions at eligible misses"),
      ADD_STAT(revelatorDecisionMaskedTiers, statistics::units::Count::get(),
               "Tiers selected by the placement/accuracy mask"),
      ADD_STAT(revelatorDecisionBudget, statistics::units::Count::get(),
               "Bandwidth budget observed at Revelator decisions"),
      ADD_STAT(revelatorDecisionPlannedData, statistics::units::Count::get(),
               "Data candidates planned before journal and safety limits"),
      ADD_STAT(revelatorDataSuppressedByPlacement,
               statistics::units::Count::get(),
               "Configured data tiers rejected by the placement mask"),
      ADD_STAT(revelatorDataSuppressedByBandwidth,
               statistics::units::Count::get(),
               "Masked data tiers beyond the bandwidth budget"),
      ADD_STAT(revelatorAccuracyCompletions, statistics::units::Count::get(),
               "Authoritative data walks sampled by accuracy-only"),
      ADD_STAT(revelatorAccuracyEpochs, statistics::units::Count::get(),
               "Completed 256-walk accuracy epochs"),
      ADD_STAT(revelatorAccuracyTested1, statistics::units::Count::get(),
               "Tier 1 candidates tested by accuracy-only"),
      ADD_STAT(revelatorAccuracyTested2, statistics::units::Count::get(),
               "Tier 2 candidates tested by accuracy-only"),
      ADD_STAT(revelatorAccuracyTested3, statistics::units::Count::get(),
               "Tier 3 candidates tested by accuracy-only"),
      ADD_STAT(revelatorAccuracyTier1, statistics::units::Count::get(),
               "Tier 1 line matches in closed accuracy epochs"),
      ADD_STAT(revelatorAccuracyTier2, statistics::units::Count::get(),
               "Tier 2 line matches in closed accuracy epochs"),
      ADD_STAT(revelatorAccuracyTier3, statistics::units::Count::get(),
               "Tier 3 line matches in closed accuracy epochs"),
      ADD_STAT(revelatorAccuracyMaskedTiers, statistics::units::Count::get(),
               "Tiers published by closed accuracy epochs"),
      ADD_STAT(revelatorEligibleGroups, statistics::units::Count::get(),
               "Eligible distinct native translation miss groups"),
      ADD_STAT(revelatorEligibleBoundGroups, statistics::units::Count::get(),
               "Eligible groups with an active matching BIND"),
      ADD_STAT(revelatorEligibleReadGroups, statistics::units::Count::get(),
               "Eligible distinct read miss groups"),
      ADD_STAT(revelatorEligibleBoundReadGroups, statistics::units::Count::get(),
               "Eligible distinct bound read miss groups"),
      ADD_STAT(revelatorJoinedWalk, statistics::units::Count::get(),
               "Eligible requestors joining a live walk"),
      ADD_STAT(revelatorMissWithoutWalk, statistics::units::Count::get(),
               "Eligible requestors finished without starting or joining PTW"),
      ADD_STAT(revelatorMissRelookupHit, statistics::units::Count::get(),
               "Eligible requestors resolved by relookup instead of PTW"),
      ADD_STAT(revelatorStaleWalks, statistics::units::Count::get(),
               "Shared walks retried after a stale result"),
      ADD_STAT(revelatorDecisionsWithIssue, statistics::units::Count::get(),
               "Groups with at least one candidate accepted at walker port"),
      ADD_STAT(revelatorGroupsExactMatch, statistics::units::Count::get(),
               "Groups with an issued candidate matching the exact address"),
      ADD_STAT(revelatorGroupsLineMatch, statistics::units::Count::get(),
               "Groups with an issued candidate matching the cache line"),
      ADD_STAT(revelatorGroupsReused, statistics::units::Count::get(),
               "Groups whose candidate actually supplied isolated bytes"),
      ADD_STAT(revelatorIssuedGroupsNoPtw, statistics::units::Count::get(),
               "Groups that issued without sending an authoritative PTW read"),
      ADD_STAT(revelatorCandidatesEvaluable, statistics::units::Count::get(),
               "Issued candidates with an authoritative comparison address"),
      ADD_STAT(revelatorCandidatesExactMatch, statistics::units::Count::get(),
               "Issued candidates matching the exact authoritative address"),
      ADD_STAT(revelatorCandidatesLineMatch, statistics::units::Count::get(),
               "Issued candidates matching the authoritative cache line"),
      ADD_STAT(revelatorAuthorized, statistics::units::Count::get(),
               "Candidates attached to an authoritative request"),
      ADD_STAT(revelatorAckFilled, statistics::units::Count::get(),
               "Terminal successful isolated-fill acknowledgements"),
      ADD_STAT(revelatorAckError, statistics::units::Count::get(),
               "Terminal speculative error acknowledgements by candidate kind"),
      ADD_STAT(revelatorAckPeer, statistics::units::Count::get(),
               "Terminal peer-served acknowledgements by candidate kind"),
      ADD_STAT(revelatorCandidateSkips, statistics::units::Count::get(),
               "Other candidate skips by cause"),
      ADD_STAT(revelatorJournalAdmissionAttempts, statistics::units::Count::get(),
               "Decisions that requested a journal slot"),
      ADD_STAT(revelatorJournalAdmitted, statistics::units::Count::get(),
               "Journal slots reserved"),
      ADD_STAT(revelatorJournalReleased, statistics::units::Count::get(),
               "Journal slots released"),
      ADD_STAT(revelatorJournalOpenStart, statistics::units::Count::get(),
               "Live journal slots at stats reset"),
      ADD_STAT(revelatorJournalOpenEnd, statistics::units::Count::get(),
               "Live journal slots at stats dump"),
      ADD_STAT(revelatorJournalPeak, statistics::units::Count::get(),
               "Peak live journal slots since reset"),
      ADD_STAT(revelatorJournalOccupancyTicks, statistics::units::Tick::get(),
               "Integral of journal occupancy (slot-ticks)"),
      ADD_STAT(revelatorJournalLifetimeTicks, statistics::units::Tick::get(),
               "Sum of released slots' reservation-to-release ticks"),
      ADD_STAT(revelatorPendingStart, statistics::units::Count::get(),
               "Walker-issued candidates awaiting ACK at reset"),
      ADD_STAT(revelatorPendingEnd, statistics::units::Count::get(),
               "Walker-issued candidates awaiting ACK at dump"),
      ADD_STAT(revelatorReadDecisions, statistics::units::Count::get(),
               "Revelator decisions on read misses"),
      ADD_STAT(revelatorReadBudget, statistics::units::Count::get(),
               "Read decision counts by data budget"),
      ADD_STAT(revelatorReadMaskedTiers, statistics::units::Count::get(),
               "Read decision counts by masked tier count"),
      ADD_STAT(revelatorReadPlannedDegree, statistics::units::Count::get(),
               "Read decision counts by planned data degree"),
      ADD_STAT(revelatorReadIssuedDegree, statistics::units::Count::get(),
               "Read decision resolutions by issued data degree"),
      ADD_STAT(revelatorPtwStartedGroups, statistics::units::Count::get(),
               "Journal groups that sent their first authoritative PTW read"),
      ADD_STAT(demandTranslationStarts, statistics::units::Count::get(),
               "Started timing data translation fragments"),
      ADD_STAT(demandL2MissStarts, statistics::units::Count::get(),
               "Timing data fragments observing their first final TLB miss"),
      ADD_STAT(ptwWalkStarts, statistics::units::Count::get(),
               "Shared timing demand walks started, including retried attempts"),
      ADD_STAT(ptwPacketServiceStarts, statistics::units::Count::get(),
               "Accepted ordinary PTW packets (reads, prefetches and writes)"),
      ADD_STAT(latencyCohortStartTick, statistics::units::Tick::get(),
               "Stats-reset tick opening admissions to the latency cohort"),
      ADD_STAT(latencyCohortEndTick, statistics::units::Tick::get(),
               "First stats-dump tick closing admissions to the latency cohort"),
      ADD_STAT(revelatorProvisionalMisses, statistics::units::Count::get(),
               "Individually eligible first misses before native grouping"),
      ADD_STAT(demandTranslationPreEpochCompletions,
               statistics::units::Count::get(),
               "Completed demand translations started before reset"),
      ADD_STAT(ptwWalkPreEpochCompletions, statistics::units::Count::get(),
               "Completed shared walks started before reset"),
      ADD_STAT(ptwReadPreEpochCompletions, statistics::units::Count::get(),
               "PTW packet replies to sends before reset"),
      // WalkerStats is merged into the Walker. Named subgroups must be
      // attached there directly so the stats output traversal can see them.
      demandTranslationLatencyTicks(
          parent, "demandTranslationLatencyTicks", MEMORY_LATENCY_CLASSES),
      demandL2MissToFinishTicks(
          parent, "demandL2MissToFinishTicks", MISS_LATENCY_CLASSES),
      ptwWalkLatencyTicks(parent, "ptwWalkLatencyTicks", MISS_LATENCY_CLASSES),
      ptwMissToAdmissionTicks(
          parent, "ptwMissToAdmissionTicks", MISS_LATENCY_CLASSES),
      ptwAdmissionToFirstReadTicks(
          parent, "ptwAdmissionToFirstReadTicks", MISS_LATENCY_CLASSES),
      ptwFirstReadToFinishTicks(
          parent, "ptwFirstReadToFinishTicks", MISS_LATENCY_CLASSES),
      ptwReadLatencyTicks(parent, "ptwReadLatencyTicks",
          {"demand_ok", "demand_fault", "demand_squash", "demand_stale",
           "pte_reuse_ok", "pte_reuse_fault", "pte_reuse_squash",
           "pte_reuse_stale",
           "prefetch_ok", "prefetch_fault", "prefetch_squash", "prefetch_stale",
           "ad_write_ok", "ad_write_fault", "ad_write_squash", "ad_write_stale"})
{
    for (auto *stat : {&revelatorDecisionsWithIssue, &revelatorGroupsExactMatch,
            &revelatorGroupsLineMatch, &revelatorGroupsReused,
            &revelatorIssuedGroupsNoPtw, &revelatorCandidatesEvaluable,
            &revelatorCandidatesExactMatch, &revelatorCandidatesLineMatch,
            &revelatorAuthorized, &revelatorAckFilled, &revelatorAckError,
            &revelatorAckPeer, &revelatorPendingStart, &revelatorPendingEnd}) {
        stat->init(3).subname(0, "any").subname(1, "data").subname(2, "pte");
    }
    revelatorCandidateSkips.init(4)
        .subname(InvalidCandidate, "invalid")
        .subname(Policy, "policy")
        .subname(UnsafeLine, "ram_pma_pmp")
        .subname(PortRejected, "port");
    for (auto *stat : {&revelatorReadBudget, &revelatorReadMaskedTiers,
            &revelatorReadPlannedDegree, &revelatorReadIssuedDegree}) {
        stat->init(4).subname(0, "0").subname(1, "1")
            .subname(2, "2").subname(3, "3");
    }
}

#undef MEMORY_LATENCY_CLASSES
#undef MISS_LATENCY_CLASSES

void
Walker::beginTimingTranslation(const RequestPtr &req)
{
    req->translationLatencyEpoch = activeLatencyEpoch();
    if (req->translationLatencyEpoch)
        ++stats.demandTranslationStarts;
    req->translationStartedAt = curTick();
    req->translationLeafMissAt = MaxTick;
    req->translationMissLatencyEpoch = 0;
    req->translationMissNonleaf = req->revelatorEligible =
        req->revelatorBoundMiss = req->revelatorGroupAssigned =
        req->translationWalkAttached = false;
}

void
Walker::markTranslationLeafMiss(const RequestPtr &req, bool nonleaf)
{
    if (req->translationStartedAt != MaxTick &&
        req->translationLeafMissAt == MaxTick) {
        req->translationLeafMissAt = curTick();
        req->translationMissNonleaf = nonleaf;
        req->translationMissLatencyEpoch = activeLatencyEpoch();
        if (req->translationMissLatencyEpoch)
            ++stats.demandL2MissStarts;
    }
}

void
Walker::countEligibleGroup(const RequestPtr &req, BaseMMU::Mode mode)
{
    ++stats.revelatorEligibleGroups;
    if (req->revelatorBoundMiss)
        ++stats.revelatorEligibleBoundGroups;
    if (mode == BaseMMU::Read) {
        ++stats.revelatorEligibleReadGroups;
        if (req->revelatorBoundMiss)
            ++stats.revelatorEligibleBoundReadGroups;
    }
}

void
Walker::finishTimingTranslation(Fault fault, const RequestPtr &req,
                                ThreadContext *tc, BaseMMU::Mode mode,
                                BaseMMU::Translation *translation)
{
    if (req->translationStartedAt != MaxTick) {
        const bool squashed = translation->squashed();
        const unsigned outcome = squashed ? Squashed :
            fault != NoFault ? Failed : Ok;
        const unsigned index = accessClass(mode) * 4 + outcome;
        if (req->translationLatencyEpoch == latencyEpoch) {
            stats.demandTranslationLatencyTicks.sample(
                index, curTick() - req->translationStartedAt);
        } else if (req->translationStartedAt < statsEpochStart) {
            ++stats.demandTranslationPreEpochCompletions;
        }
        if (req->translationMissLatencyEpoch == latencyEpoch) {
            stats.demandL2MissToFinishTicks.sample(
                index + 8 * req->translationMissNonleaf,
                curTick() - req->translationLeafMissAt);
        }
        if (req->revelatorEligible && !req->translationWalkAttached) {
            countEligibleGroup(req, mode);
            req->revelatorGroupAssigned = true;
            ++stats.revelatorMissWithoutWalk;
            if (outcome == Ok)
                ++stats.revelatorMissRelookupHit;
        }
        req->translationStartedAt = MaxTick;
    }
    translation->finish(fault, req, tc, mode);
}

void
Walker::observeRevelatorMiss(ThreadContext *tc,
                            BaseMMU::Translation *translation,
                            const RequestPtr &req, BaseMMU::Mode mode)
{
    if (!enableRevelator || !revelatorPort.isConnected() ||
        drainState() != DrainState::Running || !sys->isTimingMode() ||
        !translation || translation->squashed() || req->isPrefetch() ||
        mode == BaseMMU::Execute || req->get_two_stage_state() ||
        tc->readMiscRegNoEffect(MISCREG_PRV) != PrivilegeMode::PRV_U ||
        (tc->readMiscRegNoEffect(MISCREG_MENVCFG) & (1ULL << 62)) ||
        revelatorPageShift != RevelatorPageShift ||
        revelatorLineSize != RevelatorLineSize)
        return;

    auto ctx = tlb->captureTranslationContext(tc, req, mode);
    if (ctx.twoStage || ctx.virt || ctx.pmode != PrivilegeMode::PRV_U ||
        ctx.satp.mode != AddrXlateMode::SV48)
        return;

    const Addr vpn = req->getVaddr() >> RevelatorPageShift;
    const bool active = revelatorActiveWalk(tc, req, mode, ctx);
    RevelatorContext bound;
    const bool hasBound = revelatorGetContext(tc, bound) &&
        bound.satp == static_cast<RegVal>(ctx.satp);
    if (!req->revelatorEligible) {
        req->revelatorEligible = true;
        // Until native attachment or a no-walk completion, a queue entry
        // owns no group: even two same-page entries can start distinct walks.
        req->revelatorBoundMiss = hasBound;
        ++stats.revelatorProvisionalMisses;
    }
    if (active)
        return;
    for (const auto &walk : revelatorJournal) {
        if (walk.id && !walk.resolved && walk.tc == tc && walk.mode == mode &&
            walk.context == ctx && walk.context.status == ctx.status &&
            (!walk.owner || (!walk.owner->finishing &&
                             !walk.owner->resultStale)) &&
            walk.req->get_virt() == req->get_virt() &&
            walk.req->get_twoStageTranslateMode() ==
                req->get_twoStageTranslateMode() &&
            walk.req->get_vsatp_0_mode() == req->get_vsatp_0_mode() &&
            walk.req->getVaddr() >> RevelatorPageShift == vpn) {
            return; // The live walk, not a global VPN filter, owns issuance.
        }
    }

    ++stats.revelatorEligibleMisses;
    if (!hasBound) {
        ++stats.revelatorNoContext;
        return;
    }
    const uint64_t decisionId = ++nextRevelatorDecisionId;
    const Addr va = req->getVaddr();
    const unsigned tiers = (mode == BaseMMU::Read && revelatorPredictData) ?
        std::min(revelatorDataTiers, 3U) : 0;
    std::array<bool, 3> mask{};
    std::array<bool, 3> issueMask{};
    unsigned budget = 0;
    unsigned maskedTiers = 0;
    unsigned planned = 0;
    bool estimateValid = true;
    const char *modeName = "fixed-budget";

    // The filter decision is made before journal admission: a full journal
    // suppresses issuance but must not hide the observed placement/bandwidth
    // decision or disturb the authoritative walk.
    if (revelatorFilterMode == RevelatorFilterMode::FixedBudget) {
        const double total = revelatorPlacementThreshold == 0 ? 0.0 :
            std::accumulate(bound.dataCounters.begin(),
                            bound.dataCounters.end(), 0.0);
        budget = std::min(revelatorDataBudget, 3U);
        for (unsigned seed = 1; seed <= tiers; ++seed) {
            if (planned >= budget ||
                (total > 0.0 && total >= revelatorWindowSize &&
                 100.0 * bound.dataCounters[seed] <
                    total * revelatorPlacementThreshold)) {
                ++stats.revelatorSkips;
                ++stats.revelatorCandidateSkips[Policy];
                continue;
            }
            mask[seed - 1] = true;
            issueMask[seed - 1] = true;
            ++maskedTiers;
            ++planned;
        }
    } else {
        if (revelatorFilterMode == RevelatorFilterMode::Dynamic) {
            modeName = "dynamic";
            const auto placement = revelatorPlacement.observe(
                bound, revelatorWindowSize, revelatorPlacementThreshold);
            if (placement.windowClosed) {
                ++stats.revelatorPlacementWindows;
                stats.revelatorPlacementSamples += placement.samples;
                stats.revelatorPlacementTier1 += placement.delta[1];
                stats.revelatorPlacementTier2 += placement.delta[2];
                stats.revelatorPlacementTier3 += placement.delta[3];
            } else if (placement.empty) {
                ++stats.revelatorPlacementEmpty;
            } else if (placement.regressed) {
                ++stats.revelatorPlacementRegressions;
            } else if (!placement.estimateValid) {
                ++stats.revelatorPlacementPartial;
            }
            estimateValid = placement.estimateValid;
            if (estimateValid)
                mask = placement.mask;
            else
                mask[0] = true; // conservative start: tier 1 only
            budget = revelatorBandwidth ? revelatorBandwidth->budget() : 0;
        } else {
            modeName = "accuracy-only";
            mask = revelatorAccuracy.currentMask();
            budget = tiers; // no bandwidth adaptation in this control
        }
        for (unsigned i = tiers; i < mask.size(); ++i)
            mask[i] = false;

        const auto selection = revelatorSelectData(mask, tiers, budget);
        issueMask = selection.issue;
        maskedTiers = selection.maskedTiers;
        planned = selection.planned;
        stats.revelatorDataSuppressedByPlacement +=
            selection.suppressedByPlacement;
        stats.revelatorDataSuppressedByBandwidth +=
            selection.suppressedByBandwidth;
    }

    ++stats.revelatorDecisions;
    stats.revelatorDecisionMaskedTiers += maskedTiers;
    stats.revelatorDecisionBudget += budget;
    stats.revelatorDecisionPlannedData += planned;
    if (mode == BaseMMU::Read) {
        ++stats.revelatorReadDecisions;
        ++stats.revelatorReadBudget[std::min(budget, 3U)];
        ++stats.revelatorReadMaskedTiers[maskedTiers];
        ++stats.revelatorReadPlannedDegree[planned];
    }

    if (planned == 0 && !revelatorPredictPt) {
        if (mode == BaseMMU::Read)
            ++stats.revelatorReadIssuedDegree[0];
        DPRINTF(RevelatorTiming,
                "decision decision=%llu id=0 mode=%s b=%u mask=%u%u%u "
                "D=0 estimate=%u pte=0 empty=1\n", decisionId, modeName,
                budget, mask[0], mask[1], mask[2], estimateValid);
        return;
    }

    ++stats.revelatorJournalAdmissionAttempts;
    const auto slot = std::find_if(revelatorJournal.begin(),
        revelatorJournal.end(),
        [](const RevelatorWalk &entry) { return entry.id == 0; });
    if (slot == revelatorJournal.end()) {
        ++stats.revelatorJournalOverflow;
        if (mode == BaseMMU::Read)
            ++stats.revelatorReadIssuedDegree[0];
        DPRINTF(RevelatorTiming,
                "decision decision=%llu id=0 mode=%s b=%u mask=%u%u%u "
                "D=%u estimate=%u pte=%u overflow=1\n", decisionId, modeName,
                budget, mask[0], mask[1], mask[2], planned, estimateValid,
                revelatorPredictPt ? 1 : 0);
        return;
    }

    slot->id = ++nextRevelatorWalkId;
    updateRevelatorJournalStats();
    ++stats.revelatorJournalAdmitted;
    ++revelatorActiveWalks;
    if (revelatorActiveWalks > stats.revelatorJournalPeak.value())
        stats.revelatorJournalPeak = revelatorActiveWalks;
    slot->decisionId = decisionId;
    slot->generation = bound.generation;
    slot->tc = tc;
    slot->req = req;
    slot->mode = mode;
    slot->context = ctx;
    slot->translation = translation;
    slot->missedAt = curTick();
    if (revelatorMissTime)
        slot->hashReady = clockEdge(revelatorHashLatency);
    DPRINTF(RevelatorTiming, "miss id=%llu decision=%llu va=%#lx\n",
            slot->id, decisionId, req->getVaddr());
    const auto add = [&](const RevelatorCandidate &candidate) {
        if (!candidate.valid) {
            ++stats.revelatorSkips;
            ++stats.revelatorCandidateSkips[InvalidCandidate];
            return;
        }
        slot->records[slot->count++].candidate = candidate;
    };

    // Reserve the independent final-PTE request before spending the data
    // budget; priority among data requests remains in tier order.
    if (revelatorPredictPt) {
        add(bound.candidate(va, true, 1, revelatorRamBase,
                            revelatorRamEnd, RevelatorLineSize));
    }
    for (unsigned seed = 1; seed <= tiers; ++seed) {
        if (issueMask[seed - 1])
            add(bound.candidate(va, false, seed, revelatorRamBase,
                                revelatorRamEnd, RevelatorLineSize));
    }

    DPRINTF(RevelatorTiming,
            "decision decision=%llu id=%llu mode=%s b=%u mask=%u%u%u "
            "D=%u estimate=%u pte=%u\n", decisionId, slot->id, modeName,
            budget, mask[0], mask[1], mask[2], planned, estimateValid,
            revelatorPredictPt ? 1 : 0);
    wakeRevelator(clockEdge(Cycles(1)));
}

bool
Walker::revelatorActiveWalk(ThreadContext *tc, const RequestPtr &req,
                            BaseMMU::Mode mode,
                            const TLB::TranslationContext &context) const
{
    for (const auto *state : currStates) {
        if (!state || !state->timing || state->mode != mode ||
            state->functional)
            continue;
        if (!(state->walkContext == context) ||
            state->walkContext.status != context.status)
            continue;
        for (const auto &requestor : state->requestors) {
            if (requestor.fromForwardPreReq || requestor.fromBackPreReq ||
                requestor.tc != tc || !requestor.req)
                continue;
            if (requestor.req->get_virt() != req->get_virt() ||
                requestor.req->get_twoStageTranslateMode() !=
                    req->get_twoStageTranslateMode() ||
                requestor.req->get_vsatp_0_mode() !=
                    req->get_vsatp_0_mode() ||
                requestor.req->getVaddr() >> RevelatorPageShift !=
                    req->getVaddr() >> RevelatorPageShift)
                continue;
            return true;
        }
    }
    return false;
}

Walker::RevelatorWalk *
Walker::findRevelator(const RequestPtr &req)
{
    if (!revelatorActiveWalks)
        return nullptr;
    for (auto &walk : revelatorJournal) {
        if (walk.id && !walk.resolved && walk.req == req)
            return &walk;
    }
    return nullptr;
}

void
Walker::abandonRevelatorMiss(const RequestPtr &req)
{
    if (auto *walk = findRevelator(req); walk && !walk->owner)
        resolveRevelator(*walk, "no_walk", false);
}

void
Walker::invalidateRevelator()
{
    if (!enableRevelator)
        return;
    for (auto &walk : revelatorJournal) {
        if (walk.id && !walk.resolved)
            resolveRevelator(walk, "context", false);
    }
    revelatorPlacement.reset();
    revelatorAccuracy.reset();
    revelatorEpoch->advance();
}

void
Walker::revelatorPublish(const RevelatorContext &context, bool bind)
{
    if (!enableRevelator)
        return;
    if (bind) {
        revelatorPlacement.reset();
        revelatorAccuracy.reset();
    }
    // REFRESH moves only the latest endpoint.  The placement window handles
    // duplicate, partial, empty, and regressing snapshots itself.
    auto decision = revelatorPlacement.observe(
        context, revelatorWindowSize, revelatorPlacementThreshold);
    if (decision.windowClosed) {
        ++stats.revelatorPlacementWindows;
        stats.revelatorPlacementSamples += decision.samples;
        stats.revelatorPlacementTier1 += decision.delta[1];
        stats.revelatorPlacementTier2 += decision.delta[2];
        stats.revelatorPlacementTier3 += decision.delta[3];
    } else if (decision.empty) {
        ++stats.revelatorPlacementEmpty;
    } else if (decision.regressed) {
        ++stats.revelatorPlacementRegressions;
    } else if (!decision.estimateValid) {
        ++stats.revelatorPlacementPartial;
    }
}

void
Walker::startRevelatorPtw(WalkerState &state)
{
    auto *walk = state.revelator;
    if (!walk || walk->ptwStarted)
        return;
    walk->ptwStarted = true;
    walk->firstPtwReadAt = curTick();
    for (const auto &record : walk->records) {
        if (record.token)
            record.token->firstPtwReadAt = curTick();
    }
    stats.revelatorMissToPtwCycles += ticksToCycles(curTick() - walk->missedAt);
    ++stats.revelatorPtwStartedGroups;
    DPRINTF(RevelatorTiming, "ptw_start id=%llu level=%d\n",
            walk->id, state.level);
    if (!revelatorMissTime) {
        walk->hashReady = clockEdge(revelatorHashLatency);
        wakeRevelator(walk->hashReady);
    }
}

void
Walker::wakeRevelator(Tick when)
{
    if (!revelatorIssueEvent.scheduled())
        schedule(revelatorIssueEvent, when);
    else if (when < revelatorIssueEvent.when())
        reschedule(revelatorIssueEvent, when);
}

void
Walker::serviceRevelator()
{
    bool live = false;
    for (auto &walk : revelatorJournal) {
        if (!walk.id || walk.resolved)
            continue;
        if (walk.translation->squashed())
            resolveRevelator(walk, "squash", false);
        else if (!revelatorContextValid(walk))
            resolveRevelator(walk, "context", false);
        else
            live = true;
    }
    if (!live)
        return;

    unsigned budget = revelatorIssueWidth;
    for (size_t idle = 0; idle < revelatorJournal.size() && budget &&
         !revelatorPortBlocked;) {
        auto &walk = revelatorJournal[revelatorIssueCursor];
        if (++revelatorIssueCursor == revelatorJournal.size())
            revelatorIssueCursor = 0;
        if (!walk.id || walk.resolved || walk.hashReady > curTick() ||
            walk.nextCandidate == walk.count) {
            ++idle;
            continue;
        }
        idle = 0;
        issueRevelator(walk, walk.nextCandidate++);
        --budget;
    }
    // Also observe squashes of queued entries and of live walks without
    // remaining candidates; no callback from the ISA-independent ROB needed.
    wakeRevelator(clockEdge(Cycles(1)));
}

bool
Walker::safeRevelatorLine(Addr line, PrivilegeMode mode) const
{
    if (line > MaxAddr - RevelatorLineSize)
        return false;
    const Addr end = line + RevelatorLineSize;
    return std::any_of(revelatorRamRanges.begin(), revelatorRamRanges.end(),
        [&](const AddrRange &ram) {
            return !ram.interleaved() && line >= ram.start() && end <= ram.end();
        }) &&
        std::none_of(revelatorRomRanges.begin(), revelatorRomRanges.end(),
        [&](const AddrRange &rom) {
            return line < rom.end() && rom.start() < end;
        }) &&
        pma->allowRevelatorRead(line, RevelatorLineSize) &&
        pmp->allowRevelatorRead(line, RevelatorLineSize, mode);
}

void
Walker::issueRevelator(RevelatorWalk &walk, unsigned index)
{
    auto &record = walk.records[index];
    const bool table = record.candidate.table;
    const Addr line = record.candidate.lineAddress;
    if (table && walk.leafRequested) {
        ++stats.revelatorLeafAlreadyRequested;
        return;
    }
    if (!safeRevelatorLine(line, table ? PrivilegeMode::PRV_S :
                                       PrivilegeMode::PRV_U)) {
        ++stats.revelatorSkips;
        ++stats.revelatorCandidateSkips[UnsafeLine];
        return;
    }
    for (unsigned i = 0; i < index; ++i) {
        if (walk.records[i].token &&
            walk.records[i].candidate.lineAddress == line) {
            ++stats.revelatorDuplicateCandidates;
            return;
        }
    }

    auto req = std::make_shared<Request>(line, RevelatorLineSize,
                                         Request::PHYSICAL, revelatorRequestorId);
    if (!walk.groupUse) {
        walk.groupUse = std::make_shared<RevelatorGroupUse>(RevelatorGroupUse{
            this, [](void *walker, unsigned kind) {
                ++static_cast<Walker *>(walker)->stats.revelatorGroupsReused[kind];
            }});
    }
    record.token = std::make_shared<RevelatorSpeculation>(
        revelatorEpoch, revelatorEpoch->value(), walk.id, table, index,
        walk.groupUse);
    record.token->firstPtwReadAt = walk.firstPtwReadAt;
    record.token->issuedAt = curTick();
    req->revelator = record.token;
    auto *pkt = new Packet(req, MemCmd::ReadReq);
    pkt->allocate();
    pkt->pushSenderState(new RevelatorSenderState(walk, index));
    if (!revelatorPort.sendTimingReq(pkt)) {
        revelatorPortBlocked = true;
        delete pkt->popSenderState();
        delete pkt;
        record.token.reset();
        ++stats.revelatorSkips;
        ++stats.revelatorCandidateSkips[PortRejected];
        return;
    }
    record.pending = true;
    ++walk.pending;
    const unsigned kind = table ? 2 : 1;
    ++revelatorPending[0];
    ++revelatorPending[kind];
    for (unsigned k : {0U, kind}) {
        if (!walk.issuedKinds[k]) {
            walk.issuedKinds[k] = true;
            ++stats.revelatorDecisionsWithIssue[k];
        }
    }
    walk.issuedData += !table;
    if (table)
        ++stats.revelatorIssuedPt;
    else
        ++stats.revelatorIssuedData;
    if (!walk.ptwStarted)
        ++stats.revelatorBeforePtw;
    stats.revelatorMissToIssueCycles += ticksToCycles(curTick() - walk.missedAt);
    DPRINTF(RevelatorTiming, "metrics_issue id=%llu candidate=%u tick=%llu\n",
            walk.id, index, curTick());
    DPRINTF(RevelatorTiming,
            "issue id=%llu decision=%llu kind=%s seed=%llu addr=%#lx\n",
            walk.id, walk.decisionId, table ? "pte" : "data",
            record.candidate.seed, line);
}

bool
Walker::revelatorContextValid(const RevelatorWalk &walk)
{
    if (walk.tc->readMiscRegNoEffect(MISCREG_MENVCFG) & (1ULL << 62))
        return false;
    if (!tlb->translationContextValid(walk.context, walk.tc, walk.req,
                                      walk.mode))
        return false;

    return walk.tc->readMiscRegNoEffect(MISCREG_REVELATOR_ACTIVE) &&
           walk.tc->readMiscRegNoEffect(MISCREG_REVELATOR_GENERATION) ==
               walk.generation;
}

bool
Walker::revelatorTrainingSample(ThreadContext *tc, const RequestPtr &req,
                                BaseMMU::Mode mode,
                                RevelatorContext &out) const
{
    if (!enableRevelator ||
        revelatorFilterMode != RevelatorFilterMode::AccuracyOnly ||
        !tc || !req || mode != BaseMMU::Read || req->isPrefetch() ||
        req->get_two_stage_state() ||
        tc->readMiscRegNoEffect(MISCREG_PRV) != PrivilegeMode::PRV_U ||
        (tc->readMiscRegNoEffect(MISCREG_MENVCFG) & (1ULL << 62)))
        return false;

    const auto context = tlb->captureTranslationContext(tc, req, mode);
    if (context.twoStage || context.virt ||
        context.pmode != PrivilegeMode::PRV_U ||
        context.satp.mode != AddrXlateMode::SV48)
        return false;

    RevelatorContext bound;
    if (!revelatorGetContext(tc, bound) ||
        bound.satp != static_cast<RegVal>(context.satp))
        return false;
    out = bound;
    return true;
}

void
Walker::observeRevelatorAccuracy(WalkerState &state,
                                 WalkerState::RequestorState *authority)
{
    if (!enableRevelator || drainState() != DrainState::Running ||
        revelatorFilterMode != RevelatorFilterMode::AccuracyOnly ||
        !state.revelatorTrainingEligible || !authority ||
        state.mainFault != NoFault || !state.revelatorLeafReady ||
        !revelatorEpoch ||
        revelatorEpoch->value() != state.revelatorTrainingEpoch ||
        state.entry.level != 0 || state.entry.logBytes != PageShift ||
        authority->req->isUncacheable() ||
        authority->req->isStrictlyOrdered())
        return;

    RevelatorContext current;
    const auto &captured = state.revelatorTrainingContext;
    if (!revelatorGetContext(authority->tc, current) ||
        current.mmId != captured.mmId ||
        current.generation != captured.generation ||
        current.satp != captured.satp)
        return;

    const auto decision = revelatorAccuracy.observe(
        captured, authority->req->getVaddr(), authority->req->getPaddr(),
        revelatorAccuracyMinMatches, std::min(revelatorDataTiers, 3U),
        revelatorRamBase, revelatorRamEnd, RevelatorLineSize);
    ++stats.revelatorAccuracyCompletions;
    // The control tests the full public data-tier set; the configured tier
    // prefix only limits the published mask.
    ++stats.revelatorAccuracyTested1;
    ++stats.revelatorAccuracyTested2;
    ++stats.revelatorAccuracyTested3;
    if (!decision.epochClosed)
        return;

    ++stats.revelatorAccuracyEpochs;
    stats.revelatorAccuracyTier1 += decision.matches[0];
    stats.revelatorAccuracyTier2 += decision.matches[1];
    stats.revelatorAccuracyTier3 += decision.matches[2];
    unsigned masked = 0;
    for (bool selected : decision.mask)
        masked += selected ? 1 : 0;
    stats.revelatorAccuracyMaskedTiers += masked;
    DPRINTF(RevelatorTiming,
            "accuracy_epoch epoch=%llu matches=%llu,%llu,%llu "
            "mask=%u%u%u\n", decision.epoch, decision.matches[0],
            decision.matches[1], decision.matches[2], decision.mask[0],
            decision.mask[1], decision.mask[2]);
}

void
Walker::updateRevelatorJournalStats()
{
    stats.revelatorJournalOccupancyTicks +=
        (curTick() - revelatorJournalUpdatedAt) * revelatorActiveWalks;
    revelatorJournalUpdatedAt = curTick();
}

void
Walker::releaseRevelator(RevelatorWalk &walk)
{
    assert(walk.resolved && walk.pending == 0);
    updateRevelatorJournalStats();
    ++stats.revelatorJournalReleased;
    stats.revelatorJournalLifetimeTicks += curTick() - walk.missedAt;
    DPRINTF(RevelatorTiming, "release id=%llu\n", walk.id);
    walk = RevelatorWalk{};
    assert(revelatorActiveWalks);
    --revelatorActiveWalks;
}

DrainState
Walker::drain()
{
    if (revelatorIssueEvent.scheduled())
        deschedule(revelatorIssueEvent);
    for (auto &walk : revelatorJournal) {
        if (walk.id && !walk.resolved)
            resolveRevelator(walk, "drain", false);
    }
    if (enableRevelator)
        revelatorEpoch->advance();
    if (enableRevelator)
        DPRINTF(RevelatorTiming, "drain outstanding=%u\n", revelatorActiveWalks);
    return revelatorActiveWalks ? DrainState::Draining : DrainState::Drained;
}

void
Walker::recvRevelator(PacketPtr pkt, RevelatorSenderState &sender)
{
    auto &walk = sender.walk;
    auto &record = walk.records[sender.candidate];
    assert(walk.id && walk.pending && record.pending);
    record.pending = false;
    --walk.pending;
    const unsigned kind = record.candidate.table ? 2 : 1;
    --revelatorPending[0];
    --revelatorPending[kind];
    DPRINTF(RevelatorTiming,
            "ack id=%llu kind=%s addr=%#lx pending=%u cmd=%s err=%u\n", walk.id,
            record.candidate.table ? "pte" : "data",
            record.candidate.lineAddress, walk.pending, pkt->cmd.toString(),
            pkt->isError());
    if (pkt->isError()) {
        ++stats.revelatorResponseErrors;
        kindCount(stats.revelatorAckError, kind);
        // A late error can arrive after resolveRevelator() confirmed a
        // still-pending candidate and passed its token to demand.  Revoke it
        // so no consumer can authorize reuse from this failed request.
        if (record.token)
            record.token->revoke();
    } else if (pkt->cmd == MemCmd::UpgradeResp) {
        record.arrived = true;
        kindCount(stats.revelatorAckFilled, kind);
        if (walk.resolved && record.lineMatch)
            ++stats.revelatorLateMatches;
    } else if (pkt->cmd == MemCmd::ReadResp) {
        // The XBar served the read from a peer cache that holds the line
        // dirty. The bytes are authoritative, but they never entered the
        // private L2 isolated slot, so this candidate cannot authorize reuse.
        ++stats.revelatorPeerSupplied;
        kindCount(stats.revelatorAckPeer, kind);
        if (record.token)
            record.token->revoke();
        DPRINTF(RevelatorTiming, "peer id=%llu kind=%s addr=%#lx\n", walk.id,
                record.candidate.table ? "pte" : "data",
                record.candidate.lineAddress);
    }
    delete pkt;
    if (walk.resolved && walk.pending == 0) {
        releaseRevelator(walk);
        if (revelatorActiveWalks == 0)
            signalDrainDone();
    }
}

void
Walker::WalkerState::authorizeRevelatorPte(PacketPtr pkt)
{
    pkt->req->revelatorUse.reset();
    if (!revelator || level != 0 || nextline ||
        pkt->getSize() != RevelatorLineSize ||
        revelator->translation->squashed() ||
        !walker->revelatorContextValid(*revelator))
        return;

    // Ordinary PTW has calculated the exact PTE address from a validated
    // nonleaf PTE (or nonleaf TLB entry); these bytes are still parsed by PTW.
    const Addr line = pkt->getAddr();
    const Addr exact = line +
        ((entry.vaddr >> PageShift) & VADDR_CHOOSE_MASK) * sizeof(PTE);
    revelator->measuredLeafPte = exact;
    walker->measureRevelatorAddress(*revelator, true, exact);
    for (unsigned i = 0; i < revelator->count; ++i) {
        auto &record = revelator->records[i];
        if (record.candidate.table && record.token &&
            record.candidate.address == exact &&
            walker->safeRevelatorLine(line, PrivilegeMode::PRV_S)) {
            pkt->req->revelatorUse = record.token;
            if (!record.authorized) {
                record.authorized = true;
                record.token->authorizedAt = curTick();
                kindCount(walker->stats.revelatorAuthorized, 2);
                DPRINTF(RevelatorTiming, "authorize id=%llu kind=pte addr=%#lx\n",
                        revelator->id, line);
            }
            return;
        }
    }
}

void
Walker::WalkerState::finishRevelator(Fault fault, bool squashed)
{
    if (!revelator)
        return;
    if (fault != NoFault)
        ++walker->stats.revelatorFaults;
    const bool valid = !squashed && fault == NoFault && entry.level == 0 &&
        entry.logBytes == PageShift && revelator->leafPte &&
        !mainReq->isUncacheable() && !mainReq->isStrictlyOrdered() &&
        walker->revelatorContextValid(*revelator);
    walker->resolveRevelator(*revelator, valid ? "success" :
        (squashed ? "squash" : fault != NoFault ? "fault" :
         entry.level != 0 || entry.logBytes != PageShift ? "upper_leaf" :
         "context"),
        valid, valid ? mainReq->getPaddr() : 0);
}

void
Walker::WalkerState::finishNativeRequestors()
{
    const uint64_t id = revelator ? revelator->id : 0;
    RequestorState *authority = nullptr;
    for (auto &r : requestors) {
        if (r.fromForwardPreReq || r.fromBackPreReq)
            continue;
        r.fault = mainFault;
        if (mainFault == NoFault) {
            Addr va = VADDR_SEXT(satp.mode, r.req->getVaddr());
            r.req->setPaddr(
                walker->tlb->translateWithTLB(va, satp.asid, mode, direct));
            walker->pma->check(r.req);
            r.fault = walker->pmp->pmpCheck(r.req, mode, pmode, r.tc);
            if (revelator && r.req == revelator->req &&
                !r.translation->squashed() && r.fault == NoFault &&
                !r.req->isUncacheable() && !r.req->isStrictlyOrdered() &&
                walker->revelatorContextValid(*revelator)) {
                walker->measureRevelatorAddress(
                    *revelator, false, r.req->getPaddr());
            }
            if (!r.translation->squashed() && r.fault == NoFault && !authority)
                authority = &r;
        } else {
            r.fault = pageFaultOnRequestor(r, false);
        }
    }
    if (walkStartedAt != MaxTick)
        finishWalkLatency(authority ? Ok :
            allRequestorSquashed() ? Squashed : Failed);
    if (revelatorTrainingEligible && !revelatorTrainingCounted) {
        revelatorTrainingCounted = true;
        walker->observeRevelatorAccuracy(*this, authority);
    }
    std::shared_ptr<RevelatorSpeculation> token;
    Addr confirmedLine = 0;
    if (revelator && (mainFault != NoFault || !authority))
        ++walker->stats.revelatorFaults;
    if (revelator) {
        const bool usable = authority && entry.level == 0 &&
            entry.logBytes == PageShift && revelator->leafPte &&
            !authority->req->isUncacheable() &&
            !authority->req->isStrictlyOrdered() &&
            walker->revelatorContextValid(*revelator);
        if (usable) {
            confirmedLine = authority->req->getPaddr() &
                ~(static_cast<Addr>(RevelatorLineSize) - 1);
            // Keep the token across journal release, not the journal address.
            for (unsigned i = 0; i < revelator->count; ++i) {
                const auto &record = revelator->records[i];
                if (!record.candidate.table && record.token &&
                    record.candidate.lineAddress == confirmedLine)
                    token = record.token;
            }
        }
        walker->resolveRevelator(*revelator, usable ? "success" :
            mainFault != NoFault || (!authority && !allRequestorSquashed()) ?
                "fault" : allRequestorSquashed() ? "squash" :
            entry.level != 0 || entry.logBytes != PageShift ? "upper_leaf" :
                "context", usable, usable ? authority->req->getPaddr() : 0);
    }
    for (auto &r : requestors) {
        if (r.fromForwardPreReq || r.fromBackPreReq)
            continue;
        if (token && token->state() == RevelatorSpeculation::State::Confirmed &&
            r.fault == NoFault && !r.translation->squashed() &&
            !r.req->isUncacheable() && !r.req->isStrictlyOrdered() &&
            (r.req->getPaddr() &
                ~(static_cast<Addr>(RevelatorLineSize) - 1)) == confirmedLine) {
            if (token->authorizedAt == MaxTick) {
                token->authorizedAt = token->translationFinishedAt = curTick();
                kindCount(walker->stats.revelatorAuthorized, 1);
            }
            r.req->revelatorUse = token;
        }
        if (id) {
            DPRINTF(RevelatorTiming,
                    "requestor_done id=%llu va=%#lx paddr=%#lx final=%s "
                    "reuse=%u main=%u\n", id, r.req->getVaddr(),
                    r.req->hasPaddr() ? r.req->getPaddr() : 0,
                    r.translation->squashed() ? "squash" :
                    r.fault != NoFault ?
                        (mainFault == NoFault ? "pmp" : "walk_fault") : "ok",
                    bool(r.req->revelatorUse), r.req == mainReq);
        }
        walker->finishTimingTranslation(r.fault, r.req, r.tc, mode,
                                        r.translation);
    }
}

void
Walker::measureRevelatorAddress(RevelatorWalk &walk, bool table, Addr actual)
{
    const unsigned kind = table ? 2 : 1;
    const Addr line = actual & ~(static_cast<Addr>(RevelatorLineSize) - 1);
    for (auto &record : walk.records) {
        if (!record.token || record.candidate.table != table ||
            record.addressMeasured)
            continue;
        record.addressMeasured = true;
        kindCount(stats.revelatorCandidatesEvaluable, kind);
        if (record.candidate.address == actual) {
            kindCount(stats.revelatorCandidatesExactMatch, kind);
            for (unsigned k : {0U, kind}) {
                if (!walk.exactKinds[k]) {
                    walk.exactKinds[k] = true;
                    ++stats.revelatorGroupsExactMatch[k];
                }
            }
        }
        if (record.candidate.lineAddress == line) {
            kindCount(stats.revelatorCandidatesLineMatch, kind);
            for (unsigned k : {0U, kind}) {
                if (!walk.lineKinds[k]) {
                    walk.lineKinds[k] = true;
                    ++stats.revelatorGroupsLineMatch[k];
                }
            }
        }
    }
}

void
Walker::resolveRevelator(RevelatorWalk &walk, const char *reason,
                         bool usable, Addr data)
{
    const bool owned = walk.owner != nullptr;
    if (walk.owner)
        walk.owner->revelator = nullptr;
    walk.owner = nullptr;
    walk.translation = nullptr;
    walk.resolved = true;
    stats.revelatorAbortedBeforeIssue += walk.count - walk.nextCandidate;
    if (!walk.ptwStarted) {
        for (unsigned kind = 0; kind < walk.issuedKinds.size(); ++kind) {
            if (walk.issuedKinds[kind])
                ++stats.revelatorIssuedGroupsNoPtw[kind];
        }
    }
    if (walk.mode == BaseMMU::Read)
        ++stats.revelatorReadIssuedDegree[walk.issuedData];
    if (walk.measuredLeafPte)
        measureRevelatorAddress(walk, true, walk.measuredLeafPte);
    DPRINTF(RevelatorTiming,
            "resolve id=%llu reason=%s queued=%u owner=%u ptw=%u "
            "pending=%u va=%#lx\n", walk.id, reason, walk.queued, owned,
            walk.ptwStarted, walk.pending, walk.req->getVaddr());
    for (unsigned i = 0; i < walk.count; ++i) {
        auto &record = walk.records[i];
        if (!record.token)
            continue;
        const bool table = record.candidate.table;
        if (usable) {
            const Addr actual = table ? walk.leafPte : data;
            const Addr line = table ? walk.leafLine :
                (data & ~(static_cast<Addr>(RevelatorLineSize) - 1));
            if (record.candidate.address == actual)
                ++stats.revelatorFullMatches;
            record.lineMatch = record.candidate.lineAddress == line;
            if (record.lineMatch)
                ++stats.revelatorLineMatches;
        }
        if (record.arrived && record.lineMatch)
            ++stats.revelatorEarlyMatches;
        if (record.lineMatch && (record.arrived || record.pending)) {
            record.token->resolve(true);
        } else {
            if (record.arrived)
                ++stats.revelatorInvalidations;
            else if (record.pending)
                ++stats.revelatorCancellations;
            record.token->revoke();
        }
    }
    if (walk.pending == 0)
        releaseRevelator(walk);
}

bool
Walker::ptwLevelAvailable(WalkerState *state, int level) const
{
    if (!enablePtwLevelLimit || !state->usePtwLevelLimit())
        return true;

    panic_if(level < 0 || level >= static_cast<int>(ptwLevelLimit.size()),
             "Invalid PTW level %d\n", level);
    panic_if(ptwLevelLimit[level] == 0,
             "PTW level %d limit must be positive when enabled\n", level);
    return state->reservedPtwLevel == level ||
           ptwLevelActive[level] < ptwLevelLimit[level];
}

bool
Walker::reservePtwLevel(WalkerState *state, int level)
{
    if (!enablePtwLevelLimit || !state->usePtwLevelLimit())
        return true;

    panic_if(level < 0 || level >= static_cast<int>(ptwLevelLimit.size()),
             "Invalid PTW level %d\n", level);
    panic_if(ptwLevelLimit[level] == 0,
             "PTW level %d limit must be positive when enabled\n", level);

    if (state->reservedPtwLevel == level)
        return true;

    releasePtwLevel(state);
    if (ptwLevelActive[level] >= ptwLevelLimit[level])
        return false;

    ptwLevelActive[level]++;
    state->reservedPtwLevel = level;
    return true;
}

void
Walker::releasePtwLevel(WalkerState *state)
{
    if (!enablePtwLevelLimit || state->reservedPtwLevel < 0)
        return;

    const int level = state->reservedPtwLevel;
    panic_if(level >= static_cast<int>(ptwLevelActive.size()),
             "Invalid reserved PTW level %d\n", level);
    panic_if(ptwLevelActive[level] == 0,
             "PTW level %d active counter underflow\n", level);
    ptwLevelActive[level]--;
    state->reservedPtwLevel = -1;
}

void
Walker::retryPtwLevelBlockedStates()
{
    if (!enablePtwLevelLimit)
        return;

    for (auto *walker_state : currStates) {
        if (walker_state->retryBlockedPtwLevel())
            break;
    }
}

bool
Walker::usePtwLevelLimitForStart(bool from_forward_pre_req,
                                 bool from_back_pre_req,
                                 bool is_prefetch) const
{
    return enablePtwLevelLimit && !from_forward_pre_req &&
           !from_back_pre_req && !is_prefetch;
}

bool
Walker::canStartPtwLevel(int level, bool from_forward_pre_req,
                         bool from_back_pre_req, bool is_prefetch)
{
    if (!usePtwLevelLimitForStart(from_forward_pre_req, from_back_pre_req,
                                  is_prefetch))
        return true;

    panic_if(level < 0 || level >= static_cast<int>(ptwLevelLimit.size()),
             "Invalid PTW level %d\n", level);
    panic_if(ptwLevelLimit[level] == 0,
             "PTW level %d limit must be positive when enabled\n", level);
    if (ptwLevelActive[level] < ptwLevelLimit[level])
        return true;

    return false;
}

bool
Walker::ptwMissQueueHintMatch(const MissQueueEntry &entry,
                              const TlbEntry &refill_entry,
                              uint8_t translateMode) const
{
    if (!entry.tc || !entry.req)
        return false;
    return tlb->refillHintMaySatisfy(entry.req, entry.tc, entry.mode,
                                     refill_entry, translateMode);
}

void
Walker::notifyTlbRefillHint(const TlbEntry &entry, uint8_t translateMode)
{
    if (translateMode != direct && translateMode != allstage)
        return;
    if (translateMode == allstage && !entry.pte.r && !entry.pte.x)
        return;

    if (!enablePtwLevelLimit || retryingPtwMissQueue ||
        processingPtwMissQueueHint || ptwMissQueue.empty())
        return;

    if (translateMode == allstage) {
        MissQueueEntry mq_entry = ptwMissQueue.front();
        if (!ptwMissQueueHintMatch(mq_entry, entry, translateMode))
            return;

        ptwMissQueue.pop_front();

        processingPtwMissQueueHint = true;
        tlb->retryTimingPtwMiss(mq_entry.tc, mq_entry.translation,
                                mq_entry.req, mq_entry.mode, true);
        processingPtwMissQueueHint = false;
        return;
    }

    std::deque<MissQueueEntry> remaining;
    std::deque<MissQueueEntry> matched;
    processingPtwMissQueueHint = true;

    while (!ptwMissQueue.empty()) {
        MissQueueEntry mq_entry = ptwMissQueue.front();
        ptwMissQueue.pop_front();
        if (ptwMissQueueHintMatch(mq_entry, entry, translateMode)) {
            matched.push_back(mq_entry);
        } else {
            remaining.push_back(mq_entry);
        }
    }

    ptwMissQueue.swap(remaining);

    while (!matched.empty()) {
        MissQueueEntry mq_entry = matched.front();
        matched.pop_front();
        tlb->retryTimingPtwMiss(mq_entry.tc, mq_entry.translation,
                                mq_entry.req, mq_entry.mode, true);
    }

    processingPtwMissQueueHint = false;
}

bool
Walker::enqueuePtwMiss(ThreadContext *tc, BaseMMU::Translation *translation,
                       const RequestPtr &req, BaseMMU::Mode mode, bool front)
{
    if (!enablePtwLevelLimit)
        return false;
    if (auto *walk = findRevelator(req)) {
        walk->queued = true;
        DPRINTF(RevelatorTiming, "queue id=%llu va=%#lx\n",
                walk->id, req->getVaddr());
    }

    MissQueueEntry entry;
    entry.tc = tc;
    entry.translation = translation;
    entry.req = req;
    entry.mode = mode;

    if (!front && ptwMissQueue.size() >= ptwMissQueueSize) {
        ptwMissQueueWaiters.push_back(entry);
        DPRINTF(PageTableWalker,
                "PTW MissQueue full, hold vaddr %#lx waiter size %u\n",
                req->getVaddr(), ptwMissQueueWaiters.size());
        return true;
    }

    if (front) {
        ptwMissQueue.push_front(entry);
        ptwMissQueueHeadRequeued = true;
    } else {
        ptwMissQueue.push_back(entry);
    }
    DPRINTF(PageTableWalker,
            "Enqueue PTW miss vaddr %#lx queue size %u\n",
            req->getVaddr(), ptwMissQueue.size());
    return true;
}

void
Walker::retryPtwMissQueue()
{
    if (!enablePtwLevelLimit || retryingPtwMissQueue)
        return;

    while (!ptwMissQueueWaiters.empty() &&
           ptwMissQueue.size() < ptwMissQueueSize) {
        ptwMissQueue.push_back(ptwMissQueueWaiters.front());
        ptwMissQueueWaiters.pop_front();
    }
    if (ptwMissQueue.empty())
        return;

    retryingPtwMissQueue = true;
    while (!ptwMissQueue.empty()) {
        const size_t size_before = ptwMissQueue.size();
        ptwMissQueueHeadRequeued = false;
        MissQueueEntry entry = ptwMissQueue.front();
        ptwMissQueue.pop_front();
        DPRINTF(PageTableWalker,
                "Dequeue PTW miss vaddr %#lx queue size %u\n",
                entry.req->getVaddr(), ptwMissQueue.size());
        tlb->retryTimingPtwMiss(entry.tc, entry.translation, entry.req, entry.mode);
        if (ptwMissQueueHeadRequeued ||
            ptwMissQueue.size() >= size_before)
            break;
        while (!ptwMissQueueWaiters.empty() &&
               ptwMissQueue.size() < ptwMissQueueSize) {
            ptwMissQueue.push_back(ptwMissQueueWaiters.front());
            ptwMissQueueWaiters.pop_front();
        }
    }
    retryingPtwMissQueue = false;
}

void
Walker::updatePtwMemCycleStats()
{
    const Tick now = curTick();
    if (outstandingPtwMemReqs != 0 && now > lastPtwMemCycleTick) {
        stats.ptwMemCycle += ticksToCycles(now - lastPtwMemCycleTick);
    }
    lastPtwMemCycleTick = now;
}

void
Walker::preDumpStats()
{
    ClockedObject::preDumpStats();
    // The benchmark's reset starts a new epoch and its first dump closes
    // admission. In-flight objects retain their epoch through scoped drain.
    if (latencyCohortEnd == MaxTick)
        latencyCohortEnd = curTick();
    stats.latencyCohortStartTick = statsEpochStart;
    stats.latencyCohortEndTick = latencyCohortEnd;
    updatePtwMemCycleStats();
    updateRevelatorJournalStats();
    stats.revelatorJournalOpenEnd = revelatorActiveWalks;
    for (unsigned kind = 0; kind < revelatorPending.size(); ++kind)
        stats.revelatorPendingEnd[kind] = revelatorPending[kind];
}

void
Walker::resetStats()
{
    ClockedObject::resetStats();
    lastPtwMemCycleTick = curTick();
    statsEpochStart = revelatorJournalUpdatedAt = curTick();
    ++latencyEpoch;
    latencyCohortEnd = MaxTick;
    stats.revelatorJournalOpenStart = revelatorActiveWalks;
    stats.revelatorJournalPeak = revelatorActiveWalks;
    for (unsigned kind = 0; kind < revelatorPending.size(); ++kind)
        stats.revelatorPendingStart[kind] = revelatorPending[kind];
}

std::pair<bool, Fault>
Walker::tryCoalesce(ThreadContext *_tc, BaseMMU::Translation *translation,
                    const RequestPtr &req, BaseMMU::Mode mode, bool from_l2tlb,
                    Addr asid, bool from_forward_pre_req, bool from_back_pre_req)
{
    assert(currStates.size());
    for (auto it: currStates) {
        auto &ws = *it;
        auto [coalesced, fault] =
            ws.tryCoalesce(_tc, translation, req, mode, from_l2tlb, asid, from_forward_pre_req, from_back_pre_req);
        if (coalesced) {
            return std::make_pair(true, fault);
        }
    }
    DPRINTF(PageTableWalker, "Coalescing failed on Addr %#lx (pc=%#lx)\n",
            req->getVaddr(), req->getPC());
    return std::make_pair(false, NoFault);
}

Fault
Walker::start(Addr ppn, ThreadContext *_tc, BaseMMU::Translation *_translation,
              const RequestPtr &_req, BaseMMU::Mode _mode, bool from_forward_pre_req,
              bool from_back_pre_req, int f_level, bool from_l2tlb,
              Addr asid)
{
    // TODO: in timing mode, instead of blocking when there are other
    // outstanding requests, see if this request can be coalesced with
    // another one (i.e. either coalesce or start walk)
    DPRINTF(PageTableWalker, "Starting page table walk for %#lx\n",
            _req->getVaddr());
    DPRINTF(PageTableWalker, "from_pre_req %d f_level %d from_l2tlb %d\n", from_forward_pre_req, f_level, from_l2tlb);

    if (autoOpenNextLine) {
        auto regulate = tlb->autoOpenNextline();
        if (!regulate)
            autoOpenNextLine = false;
    }
    if (currStates.size()) {
        auto [coalesced, fault] =
            tryCoalesce(_tc, _translation, _req, _mode, from_l2tlb, asid, from_forward_pre_req, from_back_pre_req);
        if (!coalesced) {
            // create state
            WalkerState *newState = new WalkerState(this, _translation, _req);
            newState->initState(_tc, _req, _mode, sys->isTimingMode(), from_forward_pre_req, from_back_pre_req);
            assert(newState->isTiming());
            // TODO: add to requestors
            DPRINTF(PageTableWalker,
                    "Walks in progress: %d, push req pc: %#lx, addr: %#lx "
                    "into currStates\n",
                    currStates.size(), _req->getPC(), _req->getVaddr());
            currStates.push_back(newState);
            Fault fault = newState->startWalk(ppn, f_level, from_l2tlb, openNextLine, autoOpenNextLine,
                                              from_forward_pre_req, from_back_pre_req);
            if (!newState->isTiming()) {
                assert(0);
            }
            return fault;
        } else {
            if (!from_forward_pre_req && !from_back_pre_req)
                abandonRevelatorMiss(_req);
            DPRINTF(PageTableWalker,
                    "Walks in progress: %d. Coalesce req pc: %#lx, addr: %#lx "
                    "into currStates\n",
                    currStates.size(), _req->getPC(), _req->getVaddr());
            return fault;
        }
    } else {
        WalkerState *newState = new WalkerState(this, _translation, _req);
        newState->initState(_tc, _req, _mode, sys->isTimingMode(), from_forward_pre_req, from_back_pre_req);
        currStates.push_back(newState);
        Fault fault = newState->startWalk(ppn, f_level, from_l2tlb, openNextLine, autoOpenNextLine,
                                          from_forward_pre_req, from_back_pre_req);
        if (!newState->isTiming()) {
            currStates.pop_front();
            delete newState;
        }
        return fault;
    }
}

void
Walker::doL2TLBHitSchedule(const RequestPtr &req, ThreadContext *tc, BaseMMU::Translation *translation,
                           BaseMMU::Mode mode, Addr paddr, const TlbEntry &entry,
                           uint8_t translateMode, const TLB::TranslationContext &context,
                           int delaytick)
{
    abandonRevelatorMiss(req);
    DPRINTF(PageTableWalker2, "schedule %d\n", curCycle());
    Tick hitdelay = curTick() + cyclesToTicks(Cycles(delaytick));
    if (!doL2TLBHitEvent.scheduled()) {
        schedule(doL2TLBHitEvent, hitdelay);
    }
    L2TlbState l2state;
    l2state.req = req;
    l2state.tc = tc;
    l2state.translation = translation;
    l2state.mode = mode;
    l2state.paddr = paddr;
    l2state.entry = entry;
    l2state.entry.translateMode = translateMode;
    l2state.context = context;
    L2TLBrequestors.push_back(l2state);
}

Fault
Walker::startFunctional(RequestPtr req, ThreadContext * _tc, Addr &addr, unsigned &logBytes,
              BaseMMU::Mode _mode)
{
    funcState.initState(_tc, req, _mode);
    return funcState.startFunctional(addr, logBytes, openNextLine,
                                     autoOpenNextLine, false, false);
}

bool
Walker::WalkerPort::recvTimingResp(PacketPtr pkt)
{
    return walker->recvTimingResp(pkt);
}

bool
Walker::RevelatorPort::recvTimingResp(PacketPtr pkt)
{
    auto *sender = static_cast<RevelatorSenderState *>(pkt->popSenderState());
    walker.recvRevelator(pkt, *sender);
    delete sender;
    return true;
}

void
Walker::RevelatorPort::recvReqRetry()
{
    walker.revelatorPortBlocked = false;
}

bool
Walker::recvTimingResp(PacketPtr pkt)
{
    auto *senderState = static_cast<WalkerSenderState *>(pkt->popSenderState());
    DPRINTF(PageTableWalker,
            "Received timing response for sender state: %#lx\n", senderState);
    if (pkt->isRead()) {
        updatePtwMemCycleStats();
        assert(outstandingPtwMemReqs > 0);
        outstandingPtwMemReqs--;
    }
    WalkerState * senderWalk = senderState->senderWalk;
    unsigned packetClass = senderState->packetClass;
    if (packetClass == 0 && pkt->req->revelatorUse &&
        pkt->req->revelatorUse->acceptedAt != MaxTick) {
        packetClass = 1;
    }
    unsigned outcome = senderWalk->walkStartedAt != MaxTick &&
        senderWalk->allRequestorSquashed() ? Squashed :
        pkt->isError() ? Failed : Ok;
    const bool walkComplete = senderWalk->recvPacket(pkt);
    if (senderState->latencyEpoch == latencyEpoch) {
        if (outcome != Squashed && senderWalk->resultStale)
            outcome = Stale;
        stats.ptwReadLatencyTicks.sample(
            packetClass * 4 + outcome, curTick() - senderState->sentAt);
    } else if (senderState->sentAt < statsEpochStart) {
        ++stats.ptwReadPreEpochCompletions;
    }
    delete senderState;
    if (walkComplete) {
        std::list<WalkerState::RequestorState> staleRequestors;
        const bool stale = senderWalk->resultStale && !senderWalk->finishing;
        const auto retryMode = senderWalk->mode;
        if (stale) {
            ++stats.revelatorStaleWalks;
            senderWalk->finishWalkLatency(Stale);
        } else if (senderWalk->requestors.empty()) {
            senderWalk->finishWalkLatency(Squashed);
        }
        if (stale)
            staleRequestors.splice(staleRequestors.end(), senderWalk->requestors);
        std::list<WalkerState *>::iterator iter;
        for (iter = currStates.begin(); iter != currStates.end(); iter++) {
            WalkerState * walkerState = *(iter);
            if (walkerState == senderWalk) {
                DPRINTF(PageTableWalker,
                        "Walk complete for %#lx (pc=%#lx), erase it\n",
                        senderWalk->mainReq->getVaddr(), senderWalk->mainReq->getPC());
                iter = currStates.erase(iter);
                break;
            }
        }
        releasePtwLevel(senderWalk);
        if (senderWalk->revelator)
            senderWalk->finishRevelator(senderWalk->mainFault, true);
        delete senderWalk;
        for (auto &r : staleRequestors) {
            tlb->retryTimingPtwMiss(r.tc, r.translation, r.req, retryMode, true);
        }
    }
    retryPtwLevelBlockedStates();
    retryPtwMissQueue();
    return true;
}

void
Walker::WalkerPort::recvReqRetry()
{
    walker->recvReqRetry();
}

void
Walker::recvReqRetry()
{
    demandPortBlocked = false;
    std::list<WalkerState *>::iterator iter;
    for (iter = currStates.begin(); iter != currStates.end(); iter++) {
        WalkerState * walkerState = *(iter);
        if (walkerState->isRetrying()) {
            walkerState->retry();
        }
        if (demandPortBlocked)
            break;
    }
}

bool Walker::sendTiming(WalkerState* sendingState, PacketPtr pkt)
{
    // All ordinary walks share one request port. A new walk cannot send
    // through it while an earlier walk is waiting for that port's retry.
    if (demandPortBlocked)
        return false;
    WalkerSenderState* walker_state = new WalkerSenderState(sendingState);
    walker_state->sentAt = curTick();
    walker_state->latencyEpoch = activeLatencyEpoch();
    walker_state->packetClass = !pkt->isRead() ? 3 :
        (sendingState->nextline || sendingState->fromPre ||
         sendingState->fromBackPre) ? 2 : 0;
    pkt->req->ptwPrefetch = walker_state->packetClass == 2;
    DPRINTF(PageTableWalker, "Sending packet %#x with sender state: %lx\n",
            pkt->getAddr(), walker_state);
    pkt->pushSenderState(walker_state);
    if (port.sendTimingReq(pkt)) {
        if (walker_state->latencyEpoch)
            ++stats.ptwPacketServiceStarts;
        if (pkt->isRead()) {
            if (!sendingState->nextline && sendingState->firstReadAt == MaxTick)
                sendingState->firstReadAt = curTick();
            startRevelatorPtw(*sendingState);
            if (sendingState->revelator && sendingState->level == 0 &&
                !sendingState->nextline) {
                sendingState->revelator->leafRequested = true;
            }
            updatePtwMemCycleStats();
            outstandingPtwMemReqs++;
            stats.ptwMemCount++;
        }
        return true;
    } else {
        demandPortBlocked = true;
        // undo the adding of the sender state and delete it, as we
        // will do it again the next time we attempt to send it
        pkt->popSenderState();
        delete walker_state;
        return false;
    }

}

Port &
Walker::getPort(const std::string &if_name, PortID idx)
{
    if (if_name == "port")
        return port;
    if (if_name == "revelator_port")
        return revelatorPort;
    return ClockedObject::getPort(if_name, idx);
}

void
Walker::WalkerState::initState(ThreadContext *_tc, const RequestPtr &_req, BaseMMU::Mode _mode, bool _isTiming,
                               bool _from_forward_pre_req, bool _from_back_pre_req)
{
    assert(functional || _req != nullptr);
    if (_req && _req->get_two_stage_state()) {
        assert(state == Ready);
        started = false;
        assert(functional || requestors.back().tc == nullptr);
        requestors.back().tc = _tc;
        requestors.back().fromForwardPreReq = false;
        requestors.back().fromBackPreReq = false;
        if (functional) {
            mainReq = _req;
            mainFault = NoFault;
            requestors.back().req = _req;
        }
        mode = _mode;
        timing = _isTiming;
        status = _tc->readMiscReg(MISCREG_STATUS);
        vsstatus = _tc->readMiscReg(MISCREG_VSSTATUS);
        pmode = (PrivilegeMode)(RegVal)_req->get_twoStageTranslateMode();
        satp = 0;
        vsatp = _tc->readMiscReg(MISCREG_VSATP);
        fromPre = false;
        fromBackPre = false;
        translateMode = twoStageMode;
        hgatp = _tc->readMiscReg(MISCREG_HGATP);
        isHInst = _req->get_h_inst();
        isVsatp0Mode = _req->get_vsatp_0_mode();
        virt = _req->get_virt();
        GstageFault = false;
        tlbHit = false;
        walkContext = walker->tlb->captureTranslationContext(_tc, _req, _mode);
        DPRINTF(PageTableWalker, "WalkerState::initState for req %#x (vaddr %#x):\n", _req, _req->getVaddr());
        DPRINTFR(PageTableWalker, "\tvsatp %#x(mode: %d, asid: %#x, ppn:%#x)\n",
                 vsatp, vsatp >> 60, (vsatp >> 44) & 0xffff, vsatp & 0xfffffffffff);
        DPRINTFR(PageTableWalker, "\thgatp %#x(mode: %d, vmid: %#x, ppn:%#x)\n",
                 hgatp, hgatp >> 60, (hgatp >> 44) & 0xffff, hgatp & 0xfffffffffff);
    } else {    // 1-stage state
        assert(state == Ready);
        started = false;
        assert(functional || requestors.back().tc == nullptr);
        requestors.back().tc = _tc;
        requestors.back().fromForwardPreReq = _from_forward_pre_req;
        requestors.back().fromBackPreReq = _from_back_pre_req;
        if (functional) {
            mainReq = _req;
            mainFault = NoFault;
            requestors.back().req = _req;
        }
        mode = _mode;
        timing = _isTiming;
        // fetch these now in case they change during the walk
        status = _tc->readMiscReg(MISCREG_STATUS);
        vsstatus = _tc->readMiscReg(MISCREG_VSSTATUS);
        pmode = walker->tlb->getMemPriv(_tc, mode);
        satp = _tc->readMiscReg(MISCREG_SATP);
        vsatp = 0;
        assert(satp.mode == AddrXlateMode::SV39 || satp.mode == AddrXlateMode::SV48);
        mainReq->setLevel(PTW_TOP_LEVEL(satp.mode));
        fromPre = _from_forward_pre_req;
        fromBackPre = _from_back_pre_req;
        translateMode = defaultmode;
        if (timing && walker->enableRevelator)
            walkContext =
                walker->tlb->captureTranslationContext(_tc, _req, _mode);
        if (timing && walker->revelatorTrainingSample(
                _tc, _req, _mode, revelatorTrainingContext)) {
            revelatorTrainingEligible = true;
            revelatorTrainingEpoch = walker->revelatorEpoch ?
                walker->revelatorEpoch->value() : 0;
        }
        hgatp = _tc->readMiscReg(MISCREG_HGATP);
        isHInst = false;
        isVsatp0Mode = false;
        GstageFault = false;
        tlbHit = false;
        assert(functional || !_req->get_h_inst());
    }
}


std::pair<bool, Fault>
Walker::WalkerState::tryCoalesce(ThreadContext *_tc, BaseMMU::Translation *translation, const RequestPtr &req,
                                 BaseMMU::Mode _mode, bool from_l2tlb, Addr asid, bool from_forward_pre_req,
                                 bool from_back_pre_req)
{
    if (finishing || resultStale ||
        ((translateMode == twoStageMode || walker->enableRevelator) &&
         !requestors.empty() &&
         !walker->tlb->translationContextValid(walkContext,
                 requestors.front().tc, mainReq, mode))) {
        return std::make_pair(false, NoFault);
    }
    const bool isExistingTwoStage = (translateMode == twoStageMode); // same with "mainReq->get_two_stage_state()"
    const bool isIncomingTwoStage = req->get_two_stage_state();

    if (isExistingTwoStage != isIncomingTwoStage) {
        return std::make_pair(false, NoFault);
    }

    const bool two_stage_resume_match =
        !isExistingTwoStage ||
        ((mainReq->get_h_gstage() == req->get_h_gstage()) &&
         (mainReq->get_finish_gva() == req->get_finish_gva()));

    if (!two_stage_resume_match) {
        return std::make_pair(false, NoFault);
    }

    bool priv_match;
    if (isExistingTwoStage) {
        SATP _vsatp = _tc->readMiscReg(MISCREG_VSATP);
        HGATP _hgatp = _tc->readMiscReg(MISCREG_HGATP);

        priv_match = mode == _mode && vsatp == _vsatp && hgatp == _hgatp &&
                    pmode == static_cast<PrivilegeMode>(
                              req->get_twoStageTranslateMode()) &&
                    status == _tc->readMiscReg(MISCREG_STATUS) &&
                    vsstatus == _tc->readMiscReg(MISCREG_VSSTATUS) &&
                    isHInst == req->get_h_inst();
    } else {
        SATP _satp = _tc->readMiscReg(MISCREG_SATP);

        priv_match = mode == _mode && satp == _satp &&
                    pmode == walker->tlb->getMemPriv(_tc, _mode) &&
                    status == _tc->readMiscReg(MISCREG_STATUS);
        if (from_l2tlb) {
            priv_match = priv_match && satp.asid == asid;
        }
    }

    bool addr_match;
    Addr addr_match_num;
    Addr pre_match_num;
    bool model_match;
    model_match = (mainReq->get_two_stage_state() == req->get_two_stage_state()) &&
                  (mainReq->get_virt() == req->get_virt()) &&
                  (mainReq->get_twoStageTranslateMode() == req->get_twoStageTranslateMode()) &&
                  (mainReq->get_vsatp_0_mode() == req->get_vsatp_0_mode());
    if (fromPre) {
        addr_match_num = mainReq->getForwardPreVaddr();
    } else if (fromBackPre) {
        addr_match_num = mainReq->getBackPreVaddr();
    } else {
        addr_match_num = mainReq->getVaddr();
    }


    if (from_back_pre_req) {
        pre_match_num = req->getBackPreVaddr();
    } else if (from_forward_pre_req) {
        pre_match_num = req->getForwardPreVaddr();
    } else {
        pre_match_num = req->getVaddr();
    }
    addr_match = ((pre_match_num >> PageShift) << PageShift) ==
                 ((addr_match_num >> PageShift) << PageShift);


    DPRINTF(PageTableWalker, "try to coalesce: priv_match %d addr_match %d finishDefaultTranslate %d model_match %d\n",
            priv_match, addr_match, finishDefaultTranslate, model_match);
    if (priv_match && addr_match && (!finishDefaultTranslate) && model_match) {
        // coalesce
        if (from_forward_pre_req || from_back_pre_req) {
            DPRINTF(PageTableWalker, "from_forward_pre_req be coalesced\n");
            return std::make_pair(true, NoFault);

        } else {
            if ((fromPre || fromBackPre) && (!from_forward_pre_req) && (!from_back_pre_req)) {
                DPRINTF(PageTableWalker, "from_forward_pre_req be coalesced\n");
                preHitInPtw = true;
            }
            DPRINTF(PageTableWalker, "Coalescing walk for %#lx(pc=%#lx) into %#lx(pc=%#lx)\n", req->getVaddr(),
                    req->getPC(), mainReq->getVaddr(), mainReq->getPC());
            // add to list of requestors
            requestors.emplace_back(_tc, req, translation);
            req->translationWalkAttached = true;
            if (req->revelatorEligible) {
                attachRevelatorGroup(req);
                ++walker->stats.revelatorJoinedWalk;
            }
            if (revelator) {
                DPRINTF(RevelatorTiming, "coalesce id=%llu va=%#lx\n",
                        revelator->id, req->getVaddr());
            }
            requestors.back().fromForwardPreReq = from_forward_pre_req;
            requestors.back().fromBackPreReq = from_back_pre_req;
            auto &r = requestors.back();
            Fault new_fault = NoFault;
            if (mainFault != NoFault) {
                // recreate fault for this txn, we don't have pmp yet
                // TODO: also consider pmp's addr fault
                new_fault = pageFaultOnRequestor(r, false);
            }
            if (requestors.size() == 1) {  // previous requestors are squashed
                DPRINTF(PageTableWalker,
                        "Replace %#lx(pc=%#lx) with %#lx(pc=%#lx) bc main is "
                        "squashed",
                        mainReq->getVaddr(), mainReq->getPC(),
                        r.req->getVaddr(), r.req->getPC());
                mainFault = new_fault;
                mainReq = r.req;
                panic("wrong in ptw Coalesce\n");
            }
            return std::make_pair(true, new_fault);
        }
    }
    return std::make_pair(false, NoFault);
}

void
Walker::dol2TLBHit()
{
    DPRINTF(PageTableWalker2, "dol2tlbhit %d\n", curCycle());
    while (!L2TLBrequestors.empty()) {
        L2TlbState dol2TLBHitrequestors = L2TLBrequestors.front();
        L2TLBrequestors.pop_front();

        if (dol2TLBHitrequestors.translation &&
            !tlb->translationContextValid(dol2TLBHitrequestors.context,
                                          dol2TLBHitrequestors.tc,
                                          dol2TLBHitrequestors.req,
                                          dol2TLBHitrequestors.mode)) {
            DPRINTF(PageTableWalker2,
                    "stale delayed L2 hit for vaddr %#lx, retranslate\n",
                    dol2TLBHitrequestors.req->getVaddr());
            tlb->retryTimingPtwMiss(dol2TLBHitrequestors.tc,
                                    dol2TLBHitrequestors.translation,
                                    dol2TLBHitrequestors.req,
                                    dol2TLBHitrequestors.mode, true);
            continue;
        }

        Fault l2tlbFault;
        PrivilegeMode pmodel2 = tlb->getMemPriv(dol2TLBHitrequestors.tc,
                                                dol2TLBHitrequestors.mode);
        dol2TLBHitrequestors.req->setPaddr(dol2TLBHitrequestors.paddr);
        pma->check(dol2TLBHitrequestors.req);
        l2tlbFault =
            pmp->pmpCheck(dol2TLBHitrequestors.req, dol2TLBHitrequestors.mode,
                          pmodel2, dol2TLBHitrequestors.tc);//pmpcheck
        //assert(l2tlbFault == NoFault);
        if (l2tlbFault == NoFault && enableL1L2replace) {
            // Refill L1 from the value copy taken when the event was queued.
            if (dol2TLBHitrequestors.entry.translateMode == allstage) {
                tlb->insert(dol2TLBHitrequestors.entry.vaddr,
                            dol2TLBHitrequestors.entry, false, allstage);
            } else {
                TlbEntry l1_entry;
                if (tlb->isL1DirectCompressionEnabled() &&
                    tlb->buildSingleL1CompressedEntry(dol2TLBHitrequestors.req->getVaddr(),
                                                      dol2TLBHitrequestors.entry, direct, l1_entry)) {
                    tlb->insert(l1_entry.vaddr, l1_entry, false, direct);
                    tlb->recordL1CompressedEntry(l1_entry);
                } else if (!tlb->isL1DirectCompressionEnabled()) {
                    tlb->insert(dol2TLBHitrequestors.entry.vaddr,
                                dol2TLBHitrequestors.entry, false, direct);
                }
            }
        }

        if (dol2TLBHitrequestors.translation) {
            if (l2tlbFault != NoFault)
                warn("pmp fault in l2tlb\n");
            finishTimingTranslation(
                l2tlbFault, dol2TLBHitrequestors.req, dol2TLBHitrequestors.tc,
                dol2TLBHitrequestors.mode, dol2TLBHitrequestors.translation);
        }

        DPRINTF(
            PageTableWalker2,
            " *********************dol2tlbhit vaddr %#x paddr %#x pc %#x\n",
            dol2TLBHitrequestors.req->getVaddr(), dol2TLBHitrequestors.paddr,
            dol2TLBHitrequestors.req->getPC());
    }
    DPRINTF(PageTableWalker2, "finish dol2tlbhit\n");
}
bool
Walker::WalkerState::anyRequestorSquashed() const
{
    bool any_squashed =
        std::accumulate(requestors.begin(), requestors.end(), false,
                        [](bool acc, const RequestorState &r) {
                            return acc || r.translation->squashed();
                        });
    return any_squashed;
}

bool
Walker::WalkerState::allRequestorSquashed() const
{
    bool all_squashed =
        std::accumulate(requestors.begin(), requestors.end(), true,
                        [](bool acc, const RequestorState &r) {
                            return acc && r.translation->squashed();
                        });
    return all_squashed;
}

void
Walker::WalkerState::attachRevelatorGroup(const RequestPtr &req)
{
    if (!req->revelatorEligible)
        return;
    // The first eligible attachment owns the group, including a demand that
    // joins a walk originally created as a prefetch. A rewalk for an already
    // assigned request carries that assignment rather than inventing a miss.
    if (!hasEligibleGroup && !req->revelatorGroupAssigned)
        walker->countEligibleGroup(req, mode);
    hasEligibleGroup = true;
    req->revelatorGroupAssigned = true;
}

void
Walker::WalkerState::finishWalkLatency(unsigned outcome)
{
    if (walkStartedAt == MaxTick)
        return;
    auto &stats = walker->stats;
    const Tick now = curTick();
    const Tick miss = mainReq->translationLeafMissAt;
    const auto outcomeIndex = accessClass(mode) * 4 + outcome;
    if (measureMissAdmission &&
        mainReq->translationMissLatencyEpoch == walker->latencyEpoch) {
        // Queue time belongs to the original miss, even if a refill lets
        // the retry start its walk from a different level.
        const auto missIndex = outcomeIndex + 8 * mainReq->translationMissNonleaf;
        stats.ptwMissToAdmissionTicks.sample(missIndex, walkStartedAt - miss);
    }
    if (walkLatencyEpoch == walker->latencyEpoch) {
        const auto index = outcomeIndex + 8 * walkFromNonleaf;
        stats.ptwWalkLatencyTicks.sample(index, now - walkStartedAt);
        if (firstReadAt != MaxTick) {
            stats.ptwAdmissionToFirstReadTicks.sample(
                index, firstReadAt - walkStartedAt);
            stats.ptwFirstReadToFinishTicks.sample(index, now - firstReadAt);
        }
    } else if (walkStartedAt < walker->statsEpochStart) {
        ++stats.ptwWalkPreEpochCompletions;
    }
    walkStartedAt = MaxTick;
}

Fault
Walker::WalkerState::startWalk(Addr ppn, int f_level, bool from_l2tlb,
                               bool open_nextline, bool auto_open_nextline,
                               bool from_forward_req,bool from_back_req)
{
    Fault fault = NoFault;
    assert(!started);
    started = true;
    assert(!(from_forward_req && from_back_req));
    if (mainReq->translationStartedAt != MaxTick &&
        !from_forward_req && !from_back_req) {
        attachRevelatorGroup(mainReq);
        measureMissAdmission = !mainReq->translationWalkAttached &&
            mainReq->translationLeafMissAt != MaxTick;
        mainReq->translationWalkAttached = true;
        walkStartedAt = curTick();
        walkFromNonleaf = from_l2tlb;
        walkLatencyEpoch = walker->activeLatencyEpoch();
        if (walkLatencyEpoch)
            ++walker->stats.ptwWalkStarts;
    }

    if (translateMode == twoStageMode) {
        fault = setupWalk(ppn, mainReq->getVaddr(), f_level, from_l2tlb, open_nextline, auto_open_nextline,
                          from_forward_req, from_back_req);
        if (fault != NoFault) {
            finishWalkLatency(Failed);
            return fault;
        }

    } else {
        DPRINTF(PageTableWalker, "startWalk: ppn %#x, f_level %d\n", ppn, f_level);
        if (from_back_req) {
            setupWalk(ppn, mainReq->getBackPreVaddr(), f_level, from_l2tlb, open_nextline, auto_open_nextline,
                      from_forward_req, from_back_req);
        } else if (from_forward_req) {
            setupWalk(ppn, mainReq->getForwardPreVaddr(), f_level, from_l2tlb, open_nextline, auto_open_nextline,
                      from_forward_req, from_back_req);
        } else {
            setupWalk(ppn, mainReq->getVaddr(), f_level, from_l2tlb, open_nextline, auto_open_nextline,
                      from_forward_req, from_back_req);
        }
    }
    if (timing) {
        nextState = state;
        state = Waiting;
        mainFault = NoFault;
        if (!from_forward_req && !from_back_req &&
            translateMode == defaultmode) {
            revelator = walker->findRevelator(mainReq);
            if (revelator)
                revelator->owner = this;
        }
        const int resource_level = currentPtwResourceLevel();
        if (!walker->reservePtwLevel(this, resource_level)) {
            waitingForPtwLevel = true;
            blockedPtwLevel = resource_level;
            DPRINTF(PageTableWalker,
                    "PTW level%d busy, defer initial read for %#lx\n",
                    resource_level, mainReq->getVaddr());
            return fault;
        }
        sendPackets();
    } else {
        panic_if(translateMode == twoStageMode,
                 "Atomic walks do not support two-stage translation");
        do {
            walker->port.sendAtomic(read);
            PacketPtr write = NULL;
            fault = stepWalk(write);
            assert(fault == NoFault || read == NULL);
            state = nextState;
            nextState = Ready;
            if (write)
                walker->port.sendAtomic(write);
        } while (read);
        state = Ready;
        nextState = Waiting;
    }
    return fault;
}

Fault
Walker::WalkerState::startFunctional(Addr &addr, unsigned &logBytes,
                                     bool open_nextline, bool auto_open_nextline,
                                     bool from_forward_pre_req,
                                     bool from_back_pre_req)
{
    Fault fault = NoFault;
    assert(!started);
    started = true;
    setupWalk(0, addr, 2, false, open_nextline, auto_open_nextline, from_forward_pre_req,
              from_back_pre_req);

    do {
        walker->port.sendFunctional(read);
        // On a functional access (page table lookup), writes should
        // not happen so this pointer is ignored after stepWalk
        PacketPtr write = NULL;
        if ((translateMode == twoStageMode) && (inGstage)) {
            fault = twoStageStepWalk(write);
        } else if ((translateMode == twoStageMode) && (!inGstage)) {
            fault = twoStageWalk(write);
        } else {
            fault = stepWalk(write);
        }
        assert(fault == NoFault || read == NULL);
        state = nextState;
        nextState = Ready;
    } while (read);
    logBytes = entry.logBytes;
    addr = entry.paddr << PageShift;

    return fault;
}

Fault
Walker::WalkerState::twoStageStepWalk(PacketPtr &write)
{
    assert(state != Ready && state != Waiting);
    Fault fault = NoFault;
    write = NULL;
    uint64_t vaddr_choose;
    PTE pte;
    bool doEndWalk = false;
    bool doLLwalk = false;
    Addr PgBase;
    PTE l2pte;
    unsigned oldSize = 64;
    Request::Flags flags = Request::PHYSICAL;

    vaddr_choose = (gPaddr >> (twoStageLevel * LEVEL_BITS + PageShift)) & VADDR_CHOOSE_MASK;
    PacketPtr oldRead = read;
    if (!tlbHit) {
        pte = read->getLE_l2tlb<uint64_t>(vaddr_choose);
        DPRINTF(PageTableWalkerTwoStage,
                "twoStageStepWalk(G): choose (vaddr_choose = %d) in returned l2tlb:\n", vaddr_choose);
        for (int _i = 0; _i < 8; _i++){
            DPRINTFR(PageTableWalkerTwoStage, "\tpte[%d]:%#x\n", _i, read->getLE_l2tlb<uint64_t>(_i));
        }
        // DPRINTF(PageTableWalkerTwoStage, "twoStageStepWalk pte %lx ppn %#x vaddr %lx gpaddr %lx\n",
        //         pte, pte.ppn, entry.vaddr, gPaddr);

        flags = oldRead->req->getFlags();

        walker->pma->check(read->req);
        oldSize = oldRead->getSize();

        // Effective privilege mode for pmp checks for page table
        // walks is S mode according to specs
        fault = walker->pmp->pmpCheck(read->req, BaseMMU::Read, RiscvISA::PrivilegeMode::PRV_S, requestors.front().tc,
                                      nextlineEntry.vaddr);
    } else {
        pte = tlbHitPte;
        flags = tlbflags;
    }

    Addr nextRead = 0;
    Addr nextcheck = 0;

    PgBase = pte.ppn << 12;

    DPRINTF(PageTableWalkerTwoStage, "twoStageStepWalk(G): got level %d twoStageLevel %d pte %#x "
            "(ppn:%#x, v:%d, r:%d, w:%d, x:%d) for vaddr %#x, gpaddr %#x\n",
            level, twoStageLevel, pte, pte.ppn, pte.v, pte.r, pte.w, pte.x, entry.vaddr, gPaddr);

    if (fault == NoFault) {
        if (pte.v && !pte.r && !pte.w && !pte.x) {
            twoStageLevel--;
            if (twoStageLevel < 0) {
                endWalk();
                warn("pagefault in Gstage ptw twostagelevel <0\n");
                return endGstageWalk();
            } else {
                auto PgIdx = getGVPNi(hgatp.mode, gPaddr, twoStageLevel);
                nextRead = PgBase + (PgIdx * PTESIZE);
                nextcheck = nextRead;
                nextRead = (nextRead >> 6) << 6; // PTESize * L2TlbLineSize (512 bits)
                nextState = Translate;
                DPRINTF(PageTableWalkerTwoStage, "twoStageStepWalk(G): need to continue PTW for "
                        "twoStagelevel %d nextRead %#x (base %#x, idx %#x).\n",
                        twoStageLevel, nextRead, PgBase, PgIdx);
                if ((!isVsatp0Mode) && (!tlbHit)) {
                    DPRINTF(PageTableWalkerTwoStage, "twoStageStepWalk(G): insert l2tlb\n");
                    int l2_level = twoStageLevel + 1;
                    inl2Entry.gpaddr = gPaddr;
                    inl2Entry.pte = pte;
                    inl2Entry.logBytes = PageShift + (l2_level * LEVEL_BITS);
                    inl2Entry.level = l2_level;
                    const int l2_type = L_L2L3 + L2L3CheckLevel - l2_level;
                    const int ptesPerEntry = l2tlbPtesPerEntry(l2_type);
                    const int firstPte = ptesPerEntry == 1 ?
                        (gPaddr >> inl2Entry.logBytes) & VADDR_CHOOSE_MASK : 0;
                    for (int l2_i = firstPte; l2_i < firstPte + ptesPerEntry; l2_i++) {
                        inl2Entry.gpaddr = (((gPaddr >> ((l2_level * LEVEL_BITS + PageShift + L2TLB_BLK_OFFSET)))
                                             << L2TLB_BLK_OFFSET) +
                                            l2_i)
                                           << ((l2_level * LEVEL_BITS + PageShift));

                        inl2Entry.vaddr = (((entry.vaddr >> ((l2_level * LEVEL_BITS + PageShift + L2TLB_BLK_OFFSET)))
                                             << L2TLB_BLK_OFFSET) +
                                            l2_i)
                                           << ((l2_level * LEVEL_BITS + PageShift));
                        l2pte = read->getLE_l2tlb<uint64_t>(l2_i);
                        inl2Entry.pte = l2pte;
                        inl2Entry.paddr = l2pte.ppn;
                        if (hgatp.mode == AddrXlateMode::SV48 && l2_level == 3) {
                            walker->tlb->L2TLBInsert(inl2Entry.gpaddr, inl2Entry, l2_level, L_L2L3, l2_i, false,
                                                     gstage);
                        } else if (l2_level == 2) {
                            walker->tlb->L2TLBInsert(inl2Entry.gpaddr, inl2Entry, l2_level, L_L2L2, l2_i, false,
                                                     gstage);
                        } else if (l2_level == 1) {
                            inl2Entry.index =
                                (gPaddr >> (LEVEL_BITS + PageShift + L2TLB_BLK_OFFSET)) & (walker->tlb->L2TLB_L1_MASK);
                            walker->tlb->L2TLBInsert(inl2Entry.gpaddr, inl2Entry, l2_level, L_L2L1, l2_i, false,
                                                     gstage);
                        }
                    }
                }
            }

        } else if (!pte.v || (!pte.r && pte.w)) {
            endWalk();
            return endGstageWalk();
        } else if (!pte.u) {
            endWalk();
            return endGstageWalk();
        } else if (((mode == BaseMMU::Execute) || isHInst) && (!pte.x)) {
            endWalk();
            return endGstageWalk();
        } else if ((mode == BaseMMU::Read) && (!pte.r && !(status.mxr && pte.x))) {
            endWalk();
            return endGstageWalk();
        } else if ((mode == BaseMMU::Write) && !(pte.r && pte.w)) {
            endWalk();
            GstageFault = true;
            fault = pageFault(true, true);
            return fault;
        } else {
            inGstage = false;
            doEndWalk = true;
            doLLwalk = true;
            entry.gpaddr = gPaddr;
            entry.pte = pte;
            entry.logBytes = PageShift + (twoStageLevel * LEVEL_BITS);
            entry.level = twoStageLevel;
            gLeaf = StageLeaf(pte, twoStageLevel);
            resultStale = resultStale ||
                !walker->tlb->translationContextValid(walkContext,
                                                      requestors.front().tc,
                                                      mainReq, mode);

            Addr pg_mask;
            if (twoStageLevel > 0) { // leaf superpage
                pg_mask = ((1ULL << (12 + 9 * twoStageLevel)) - 1);
                if (((pte.ppn << 12) & pg_mask) != 0) {
                    // missaligned superpage
                    warn("missaligned superpage vaddr %lx\n",entry.vaddr);
                    return endGstageWalk();
                }
                PgBase = (PgBase & ~pg_mask) | (gPaddr & pg_mask & ~PGMASK);
            }
            PgBase = PgBase | (gPaddr & PGMASK);
            vaddr_choose_flag = (PgBase & 0x3f) / 8; // 0b00111000
            nextcheck = PgBase;
            nextRead = (PgBase >> 6) << 6;
            gPaddr = nextRead;
            entry.paddr = gPaddr;

            DPRINTF(PageTableWalkerTwoStage, "twoStageStepWalk(G): found the leaf pte.\n");

            if (finishGVA && (!isVsatp0Mode) && (!resultStale)) {
                int l2_level = twoStageLevel;
                inl2Entry.gpaddr = entry.gpaddr;
                inl2Entry.pte = pte;
                inl2Entry.logBytes = PageShift + (l2_level * LEVEL_BITS);
                inl2Entry.level = l2_level;
                if (!tlbHit) {
                    const int l2_type = l2_level == L2L0CheckLevel ?
                        L_L2L0 : L_L2sp3 + L2L3CheckLevel - l2_level;
                    const int ptesPerEntry = l2tlbPtesPerEntry(l2_type);
                    const int firstPte = ptesPerEntry == 1 ?
                        (entry.gpaddr >> inl2Entry.logBytes) & VADDR_CHOOSE_MASK : 0;
                    for (int l2_i = firstPte; l2_i < firstPte + ptesPerEntry; l2_i++) {
                        inl2Entry.gpaddr = ((entry.gpaddr >>
                            ((l2_level * LEVEL_BITS + PageShift + L2TLB_BLK_OFFSET)) << L2TLB_BLK_OFFSET) + l2_i)
                            << ((l2_level * LEVEL_BITS + PageShift));
                        inl2Entry.vaddr = ((entry.vaddr >> ((l2_level * LEVEL_BITS + PageShift + L2TLB_BLK_OFFSET))
                                                                 << L2TLB_BLK_OFFSET) +
                                            l2_i)
                                           << ((l2_level * LEVEL_BITS + PageShift));
                        l2pte = read->getLE_l2tlb<uint64_t>(l2_i);
                        DPRINTF(PageTableWalker3, "final insert vaddr %#x ppn %#x pte %#x pre %d\n", inl2Entry.vaddr,
                                l2pte.ppn, l2pte, entry.fromForwardPreReq);
                        DPRINTF(PageTableWalker3, "level %d l2_level %d\n", level, l2_level);
                        inl2Entry.paddr = l2pte.ppn;
                        inl2Entry.pte = l2pte;
                        if (l2_level == 0) {
                            inl2Entry.index =
                                (inl2Entry.gpaddr >> (L2TLB_BLK_OFFSET + PageShift)) & walker->tlb->L2TLB_L0_MASK;
                            walker->tlb->L2TLBInsert(inl2Entry.gpaddr, inl2Entry, l2_level, L_L2L0, l2_i, false,
                                                     gstage);
                        }

                        else if (l2_level == 1) {
                            inl2Entry.index = (inl2Entry.gpaddr >> (LEVEL_BITS + PageShift + L2TLB_BLK_OFFSET)) &
                                              (walker->tlb->L2TLB_L1_MASK);
                            walker->tlb->L2TLBInsert(inl2Entry.gpaddr, inl2Entry, l2_level, L_L2sp1, l2_i, false,
                                                     gstage);
                        }  // hit level =1

                        else if (l2_level == 2) {
                            walker->tlb->L2TLBInsert(inl2Entry.gpaddr, inl2Entry, l2_level, L_L2sp2, l2_i, false,
                                                     gstage);
                        }

                        else if (hgatp.mode == AddrXlateMode::SV48 && l2_level == 3) {
                            walker->tlb->L2TLBInsert(inl2Entry.gpaddr, inl2Entry, l2_level, L_L2sp3, l2_i, false,
                                                     gstage);
                        }
                    }
                }
            }

            if ((gPaddr & ~H_VADDR_MASK(hgatp.mode)) != 0) {
                // this is a excep
                panic("address fault\n");
            }
            DPRINTF(PageTableWalkerTwoStage, "twoStageStepWalk gpaddr %lx vaddr %lx\n", gPaddr, entry.vaddr);
            gpaddrMode =1;
            mainReq->setgPaddr(gPaddr);
        }

        /// finish PTW or continue PTW.
        DPRINTF(PageTableWalkerTwoStage,
                "twoStageStepWalk(G): finishGVA %d, doLLwalk %d, doEndWalk %d isVsatpOMode %d.\n",
                finishGVA, doLLwalk, doEndWalk, isVsatp0Mode);

        if (doLLwalk && finishGVA) {
            DPRINTF(PageTableWalkerTwoStage, "twoStageStepWalk(G): finish PTW.\n");
            panic_if(!vsLeaf.valid || !gLeaf.valid,
                     "two-stage completion without both stage leaves: "
                     "vaddr %#x\n", entry.vaddr);
            Addr gpa = stageTranslate(entry.vaddr, vsLeaf);
            Addr hpa = stageTranslate(gpa, gLeaf);
            TlbEntry final_entry =
                TLB::buildAllStageEntry(entry.vaddr, gpa, hpa, vsLeaf, gLeaf,
                                        vsatp.asid, hgatp.vmid);
            // Completion consumes this value directly for addressing and refill.
            entry = final_entry;
            endWalk();
            return NoFault;
        } else if ((!doEndWalk) || (doLLwalk)) {
            if (isVsatp0Mode && doLLwalk) {
                DPRINTF(PageTableWalkerTwoStage, "twoStageStepWalk(G): finish PTW.\n");
                Addr hpa = stageTranslate(entry.vaddr, gLeaf);
                entry.pte = pte;
                entry.paddr = (hpa & ~mask(entry.logBytes)) >> PageShift;
                entry.gpaddr = entry.vaddr & ~mask(entry.logBytes);
                endWalk();
                return NoFault;
            }

            DPRINTF(PageTableWalkerTwoStage, "twoStageStepWalk(G): continue PTW.\n");
            if (nextRead == 0)
                panic("nextread can't be 0\n");

            if (walker->l2tlb == nullptr)
                panic("walker->l2tlb is none\n");
            
            if (deferPtwLevelRead(twoStageLevel, nextRead, oldSize, flags, oldRead)) {
                read = nullptr;
                walker->retryPtwLevelBlockedStates();
                return fault;
            }
            delete oldRead;
            oldRead = nullptr;
            RequestPtr request = std::make_shared<Request>(nextRead, oldSize, flags, walker->requestorId);
            DPRINTF(PageTableWalkerTwoStage,
                    "twoStageStepWalk nextRead %lx vaddr %lx gpaddr %lx level %d twolevel %d\n", nextRead,
                    entry.vaddr, gPaddr, level, twoStageLevel);
            DPRINTF(PageTableWalker, "oldread size %d\n", oldSize);

            read = new Packet(request, MemCmd::ReadReq);
            read->allocate();
            DPRINTF(PageTableWalker, "Loading level%d PTE from %#x vaddr %#x\n", level, nextRead, entry.vaddr);
        } else {
            panic("wrong in G ptw\n");
        }
    } else {
        panic("wrong in G ptw\n");
    }

    return fault;
}

Fault
Walker::WalkerState::twoStageWalk(PacketPtr &write)
{
    Fault fault;
    bool doEndWalk = false;
    PTE pte;

    PacketPtr oldRead = read;
    Request::Flags flags;

    PTE l2pte;
    unsigned oldSize = 64;

    if (!tlbHit) {
        pte = read->getLE_l2tlb<uint64_t>(vaddr_choose_flag);
        DPRINTF(PageTableWalkerTwoStage,
                "twoStageWalk(VS): choose (vaddr_choose_flag = %d) in returned l2tlb:\n", vaddr_choose_flag);
        for (int _i = 0; _i < 8; _i++){
            DPRINTFR(PageTableWalkerTwoStage, "\tpte[%d]:%#x\n", _i, read->getLE_l2tlb<uint64_t>(_i));
        }
        flags = oldRead->req->getFlags();
        walker->pma->check(read->req);
        oldSize = oldRead->getSize();
        fault = walker->pmp->pmpCheck(read->req, BaseMMU::Read, RiscvISA::PrivilegeMode::PRV_S, requestors.front().tc,
                                      gPaddr);

    } else {
        pte = tlbHitPte;
        flags = tlbflags;
    }
    TlbEntry *e[L_L2SUM] = {nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr};
    int hit_level = PTW_TOP_LEVEL(vsatp.mode);
    bool tlb_hit = false;
    Addr shift = 0;
    Addr idx_f = 0;
    Addr idx = 0;
    Addr nextcheck = 0;

    DPRINTF(PageTableWalkerTwoStage, "twoStageWalk(VS): got level %d twoStageLevel %d pte %#x "
            "(ppn:%#x, v:%d, r:%d, w:%d, x:%d) for vaddr %#x \n",
            level, twoStageLevel, pte, pte.ppn, pte.v, pte.r, pte.w, pte.x, entry.vaddr);

    if (fault == NoFault) {
        if (!pte.v || (!pte.r && pte.w)) {
            doEndWalk = true;
            DPRINTF(PageTableWalker3, "PTE invalid, raising PF\n");
            GstageFault = false;
            fault = pageFault(pte.v, false);
            endWalk();
        } else {
            if (pte.r || pte.x) {
                doEndWalk = true;
                if (virt) {
                    fault = walker->tlb->checkPermissions(vsstatus, pmode, entry.vaddr, mode, pte, 0, false);
                } else {
                    fault = walker->tlb->checkPermissions(status, pmode, entry.vaddr, mode, pte, 0, false);
                }

                if (fault == NoFault) {
                    if ((!pte.a) || ((!pte.d) && (mode == BaseMMU::Write))) {
                        GstageFault = false;
                        fault = pageFault(true,false);
                        endWalk();
                    } else {
                        finishGVA = true;
                        entry.gpaddr = gPaddr;
                        entry.pte = pte;
                        entry.pteVS = pte;
                        entry.logBytes = PageShift + (level * LEVEL_BITS);
                        entry.level = level;
                        vsLeaf = StageLeaf(pte, level);

                        gPaddr = pte.ppn << 12;
                        if (level > 0) {
                            Addr pg_mask = (1ULL << (12 + 9 * level)) - 1;
                            if ((pg_mask & (pte.ppn << 12)) != 0) {
                                fault = pageFault(true, false);
                                endWalk();
                                return fault;
                            }
                            gPaddr = ((pte.ppn << 12) & ~pg_mask) | (entry.vaddr & pg_mask & ~PGMASK);
                        }
                        gPaddr = gPaddr | (entry.vaddr & PGMASK);

                        entry.paddr = (gPaddr >> 12) << 12;
                        if (!tlbHit) {
                            int l2_level = level;
                            inl2Entry.gpaddr = gPaddr;
                            inl2Entry.pte = pte;
                            inl2Entry.logBytes = PageShift + (l2_level * LEVEL_BITS);
                            inl2Entry.level = l2_level;

                            const int l2_type = l2_level == L2L0CheckLevel ?
                                L_L2L0 : L_L2sp3 + L2L3CheckLevel - l2_level;
                            const int ptesPerEntry = l2tlbPtesPerEntry(l2_type);
                            const int firstPte = ptesPerEntry == 1 ?
                                (entry.vaddr >> inl2Entry.logBytes) & VADDR_CHOOSE_MASK : 0;
                            for (int l2_i = firstPte; l2_i < firstPte + ptesPerEntry; l2_i++) {
                                inl2Entry.vaddr =
                                    (((entry.vaddr >> ((l2_level * LEVEL_BITS + PageShift + L2TLB_BLK_OFFSET)))
                                      << L2TLB_BLK_OFFSET) +
                                     l2_i)
                                    << ((l2_level * LEVEL_BITS + PageShift));
                                l2pte = read->getLE_l2tlb<uint64_t>(l2_i);
                                inl2Entry.pte = l2pte;
                                inl2Entry.paddr = l2pte.ppn;
                                DPRINTF(PageTableWalkerTwoStage, "twoStageWalk(VS) insert leaf pte in l2tlb: "
                                        "pte %#x, ppn %#x, level %d\n",
                                        l2pte, l2pte.ppn, level);
                                if (l2_level == 0) {
                                    inl2Entry.index = (inl2Entry.vaddr >> (L2TLB_BLK_OFFSET + PageShift)) &
                                                      walker->tlb->L2TLB_L0_MASK;
                                    walker->tlb->L2TLBInsert(inl2Entry.vaddr, inl2Entry, l2_level, L_L2L0, l2_i, false,
                                                             vsstage);
                                } else if (l2_level == 1) {
                                    inl2Entry.index =
                                        (inl2Entry.vaddr >> (LEVEL_BITS + PageShift + L2TLB_BLK_OFFSET)) &
                                        walker->tlb->L2TLB_L1_MASK;
                                    walker->tlb->L2TLBInsert(inl2Entry.vaddr, inl2Entry, l2_level, L_L2sp1, l2_i,
                                                             false, vsstage);
                                } else if (l2_level == 2) {
                                    walker->tlb->L2TLBInsert(inl2Entry.vaddr, inl2Entry, l2_level, L_L2sp2, l2_i,
                                                             false, vsstage);
                                } else if (vsatp.mode == AddrXlateMode::SV48 && l2_level == 3) {
                                    walker->tlb->L2TLBInsert(inl2Entry.vaddr, inl2Entry, l2_level, L_L2sp3, l2_i,
                                                             false, vsstage);
                                }
                            }
                        }
                        mainReq->setgPaddr(gPaddr);
                        if ((gPaddr & ~H_VADDR_MASK(hgatp.mode)) != 0) {
                            GstageFault = true;
                            fault = pageFault(true, true);
                            endWalk();
                            return fault;
                        }
                        DPRINTF(PageTableWalkerTwoStage, "twoStageStepWalk gpaddr %lx vaddr %lx\n", gPaddr,
                                entry.vaddr);
                        gpaddrMode =3;
                        nextState = Translate;
                        inGstage = true;
                        twoStageLevel = PTW_TOP_LEVEL(hgatp.mode);
                        tlbHit = false;
                        nextcheck = 0;
                        shift = PageShift + LEVEL_BITS * twoStageLevel;
                        idx = ((gPaddr >> shift) & TWO_STAGE_L2_LEVEL_MASK);
                        nextcheck = gPaddr;

                        
                        if (!tlbHit) {
                            delete oldRead;
                            oldRead = nullptr;
                            read = nullptr;
                            fault = startTwoStageWalk(gPaddr, entry.vaddr);
                            if (fault != NoFault) {
                                endWalk();
                                return fault;
                            }
                        }
                    }
                } else {
                    endWalk();
                }

            } else {
                level--;
                if (level < 0) {
                    doEndWalk = true;
                    GstageFault = false;
                    fault = pageFault(true, false);
                    endWalk();
                } else {
                    entry.pte = pte;
                    entry.logBytes = PageShift + (level * LEVEL_BITS);
                    entry.level = level;

                    shift = (PageShift + LEVEL_BITS * level);
                    idx_f = (entry.vaddr >> shift) & LEVEL_MASK;
                    idx = (idx_f >> L2TLB_BLK_OFFSET) << L2TLB_BLK_OFFSET;
                    gPaddr = (pte.ppn << PageShift) + (idx_f * l2tlbLineSize);
                    entry.paddr = gPaddr;

                    DPRINTF(PageTableWalkerTwoStage,
                            "twoStageWalk(VS) continue PTW for: gPddr %#x, level: %d (idx_f %d)\n",
                            gPaddr, level, idx_f);
                    if (!tlbHit) {
                        int l2_level = level + 1;
                        inl2Entry.gpaddr = gPaddr;
                        inl2Entry.pte = pte;
                        inl2Entry.logBytes = PageShift + (l2_level * LEVEL_BITS);
                        inl2Entry.level = l2_level;

                        const int l2_type = L_L2L3 + L2L3CheckLevel - l2_level;
                        const int ptesPerEntry = l2tlbPtesPerEntry(l2_type);
                        const int firstPte = ptesPerEntry == 1 ?
                            (entry.vaddr >> inl2Entry.logBytes) & VADDR_CHOOSE_MASK : 0;
                        for (int l2_i = firstPte; l2_i < firstPte + ptesPerEntry; l2_i++) {
                            inl2Entry.vaddr =
                                (((entry.vaddr >> ((l2_level * LEVEL_BITS + PageShift + L2TLB_BLK_OFFSET)))
                                  << L2TLB_BLK_OFFSET) +
                                 l2_i)
                                << ((l2_level * LEVEL_BITS + PageShift));
                            l2pte = read->getLE_l2tlb<uint64_t>(l2_i);
                            inl2Entry.pte = l2pte;
                            inl2Entry.paddr = l2pte.ppn;
                            DPRINTF(PageTableWalkerTwoStage, "twoStageWalk(VS) insert middle pte in l2tlb: "
                                    "pte %#x, ppn %#x, level %d\n",
                                    l2pte, l2pte.ppn, l2_level);
                            if (vsatp.mode == AddrXlateMode::SV48 && l2_level == 3) {
                                walker->tlb->L2TLBInsert(inl2Entry.vaddr, inl2Entry, l2_level, L_L2L3, l2_i, false,
                                                         vsstage);
                            } else if (l2_level == 2) {
                                walker->tlb->L2TLBInsert(inl2Entry.vaddr, inl2Entry, l2_level, L_L2L2, l2_i, false,
                                                         vsstage);
                            } else if (l2_level == 1) {
                                inl2Entry.index = (inl2Entry.vaddr>> (LEVEL_BITS + PageShift + L2TLB_BLK_OFFSET)) &
                                                  (walker->tlb->L2TLB_L1_MASK);
                                walker->tlb->L2TLBInsert(inl2Entry.vaddr, inl2Entry, l2_level, L_L2L1, l2_i, false,
                                                         vsstage);
                            }
                        }
                    }

                    mainReq->setgPaddr(gPaddr);
                    if ((gPaddr & ~H_VADDR_MASK(hgatp.mode)) != 0) {
                        GstageFault = true;
                        fault = pageFault(true, true);
                        endWalk();
                        return fault;
                    }
                    DPRINTF(PageTableWalkerTwoStage, "twoStageStepWalk gpaddr %lx vaddr %lx\n", gPaddr, entry.vaddr);
                    gpaddrMode =2;
                    nextState = Translate;
                    inGstage = true;
                    twoStageLevel = PTW_TOP_LEVEL(hgatp.mode);
                    tlbHit = false;


                    shift = PageShift + LEVEL_BITS * twoStageLevel;
                    idx = ((gPaddr >> shift) & TWO_STAGE_L2_LEVEL_MASK);
                    nextcheck = gPaddr;
                    if (!tlbHit) {
                        delete oldRead;
                        oldRead = nullptr;
                        read = nullptr;
                        fault = startTwoStageWalk(gPaddr, entry.vaddr);
                        if (fault != NoFault) {
                            endWalk();
                            return fault;
                        }
                    }
                }
            }
        }
    } else {
        panic("wrong in G ptw\n");
    }

    return fault;
}


Fault
Walker::WalkerState::stepWalk(PacketPtr &write)
{
    assert(state != Ready && state != Waiting);
    Fault fault = NoFault;
    write = NULL;
    uint64_t vaddr_choose;

    PTE pte ;

    vaddr_choose = (entry.vaddr >> (level * LEVEL_BITS + PageShift)) & VADDR_CHOOSE_MASK;
    pte = read->getLE_l2tlb<uint64_t>(vaddr_choose);

    DPRINTF(PageTableWalker, "%s: get pte from walker cache.\n", __func__);
    for (int i = 0; i < l2tlbLineSize; i++) {
        DPRINTFR(PageTableWalker, "\tpte[%d]: %#x\n", i, read->getLE_l2tlb<uint64_t>(i));
    }

    Addr nextRead = 0;
    bool doWrite = false;
    bool doTLBInsert = false;
    bool doEndWalk = false;
    int l2_i =0;
    PTE l2pte;
    int l2_level;

    DPRINTF(PageTableWalker3,
            "Got level%d PTE: %#x PPN: %#x choose %d vaddr %#x next_line %d "
            "next_vaddr %#x pre %d\n",
            level, pte, pte.ppn, vaddr_choose, entry.vaddr, nextline,
            nextlineEntry.vaddr, entry.fromForwardPreReq);
    // step 2:
    // Performing PMA/PMP checks on physical address of PTE

    if (!nextline){
        walker->pma->check(read->req);
        // Effective privilege mode for pmp checks for page table
        // walks is S mode according to specs
        fault = walker->pmp->pmpCheck(read->req, BaseMMU::Read,
                                      RiscvISA::PrivilegeMode::PRV_S,
                                      requestors.front().tc, entry.vaddr);
    } else {
        walker->pma->check(read->req);
        // Effective privilege mode for pmp checks for page table
        // walks is S mode according to specs
        fault = walker->pmp->pmpCheck(
            read->req, BaseMMU::Read, RiscvISA::PrivilegeMode::PRV_S,
            requestors.front().tc, nextlineEntry.vaddr);
    }

    if (fault != NoFault) {
        DPRINTF(PageTableWalker3, " may pmp fault vaddr %#x\n", entry.vaddr);
    }
    //
    if ((fault == NoFault) && (!nextline)) {
        // step 3
        if (!pte.v || (!pte.r && pte.w)) {
            doEndWalk = true;
            DPRINTF(PageTableWalker3, "PTE invalid, raising PF\n");
            fault = pageFault(pte.v, false);
        }
        else {
            // step 4:
            if (pte.r || pte.x) {
                // step 5: leaf PTE
                doEndWalk = true;
                fault = walker->tlb->checkPermissions(status, pmode, entry.vaddr, mode, pte, 0, false);
                // step 6
                if (fault == NoFault) {
                    if (level >= 1 && pte.ppn0 != 0) {
                        DPRINTF(PageTableWalker3,
                                "PTE has misaligned PPN, raising PF\n");
                        fault = pageFault(true,false);
                    } else if (level >= 2 && pte.ppn1 != 0) {
                        DPRINTF(PageTableWalker3,
                                "PTE has misaligned PPN, raising PF\n");
                        fault = pageFault(true,false);
                    } else if (level >= 3 && pte.ppn2 != 0) {
                        DPRINTF(PageTableWalker3,
                                "PTE has misaligned PPN, raising PF\n");
                        fault = pageFault(true,false);
                    }
                } else {
                    if (revelator) {
                        DPRINTF(RevelatorTiming,
                                "permission_fault id=%llu va=%#lx leaf=%d\n",
                                revelator->id, entry.vaddr, level);
                    }
                    DPRINTF(PageTableWalker3, "checkpremission fault\n");
                }

                if (fault == NoFault) {
                    // step 7
                    if (!pte.a) {
                        DPRINTF(PageTableWalker3,
                                "PTE needs to write pte.a,raising PF\n");
                        fault = pageFault(true,false);
                    }
                    if (!pte.d && mode == BaseMMU::Write) {
                        DPRINTF(PageTableWalker3,
                                "PTE needs to write pte.d,raising PF\n");
                        fault = pageFault(true,false);
                    }
                    // Performing PMA/PMP checks

                    if (doWrite) {

                        // this read will eventually become write
                        // if doWrite is True
                        DPRINTF(PageTableWalker3, "do write\n");

                        walker->pma->check(read->req);

                        fault = walker->pmp->pmpCheck(read->req,
                                            BaseMMU::Write, pmode, requestors.back().tc, entry.vaddr);
                    }
                    // perform step 8 only if pmp checks pass
                    if (fault == NoFault) {
                        // step 8
                        entry.logBytes = PageShift + (level * LEVEL_BITS);
                        entry.paddr = pte.ppn;
                        entry.vaddr &= ~((1 << entry.logBytes) - 1);
                        entry.pte = pte;
                        entry.level = level;
                        // put it non-writable into the TLB to detect
                        // writes and redo the page table walk in order
                        // to update the dirty flag.
                        doTLBInsert = true;
                        DPRINTF(PageTableWalker3,
                                "tlb read paddr %#x vaddr %#x pte %#x level "
                                "%d pre %d\n",
                                entry.paddr, entry.vaddr, entry.pte, level,
                                entry.fromForwardPreReq);
                    }
                }
            } else {
                level--;
                if (level < 0) {
                    DPRINTF(PageTableWalker3,
                            "No leaf PTE found,"
                            "raising PF\n");
                    doEndWalk = true;
                    fault = pageFault(true,false);
                } else {
                    inl2Entry.logBytes =
                        PageShift + ((level + 1) * LEVEL_BITS);

                    l2_level = level + 1;
                    inl2Entry.level = l2_level;

                    bool has_valid_pte = false;
                    const int l2_type = L_L2L3 + L2L3CheckLevel - l2_level;
                    const int ptesPerEntry = l2tlbPtesPerEntry(l2_type);
                    const int firstPte = ptesPerEntry == 1 ?
                        (entry.vaddr >> inl2Entry.logBytes) & VADDR_CHOOSE_MASK : 0;
                    for (l2_i = firstPte; l2_i < firstPte + ptesPerEntry; l2_i++) {
                        inl2Entry.vaddr = (((entry.vaddr >> ((l2_level * LEVEL_BITS + PageShift + L2TLB_BLK_OFFSET)))
                                            << L2TLB_BLK_OFFSET) +
                                           l2_i)
                                          << ((l2_level * LEVEL_BITS + PageShift));
                        DPRINTF(PageTableWalker3, "inl2Entry.vaddr %#x entry.vaddr %#x pre %d\n", inl2Entry.vaddr,
                                entry.vaddr, entry.fromForwardPreReq);

                        DPRINTF(PageTableWalker3, "no final insert vaddr %#x ppn %#x pte %#x\n", inl2Entry.vaddr,
                                l2pte.ppn, l2pte);
                        DPRINTF(PageTableWalker3, "level %d l2_level %d\n", level, l2_level);

                        l2pte = read->getLE_l2tlb<uint64_t>(l2_i);
                        inl2Entry.paddr = l2pte.ppn;
                        inl2Entry.pte = l2pte;
                        if (l2pte.v) has_valid_pte = true;

                        if (satp.mode == AddrXlateMode::SV48 && l2_level == 3) {
                            walker->tlb->L2TLBInsert(inl2Entry.vaddr, inl2Entry, l2_level, L_L2L3, l2_i, false,
                                                     direct);
                        } else if (l2_level == 2) {
                            walker->tlb->L2TLBInsert(inl2Entry.vaddr, inl2Entry, l2_level, L_L2L2, l2_i, false,
                                                     direct);
                        }
                        if (l2_level == 1) {
                            inl2Entry.index = (inl2Entry.vaddr >> (LEVEL_BITS + PageShift + L2TLB_BLK_OFFSET)) &
                                              (walker->tlb->L2TLB_L1_MASK);
                            walker->tlb->L2TLBInsert(inl2Entry.vaddr, inl2Entry, l2_level, L_L2L1, l2_i, false,
                                                     direct);
                        }

                        if (l2_level == 0) {
                            panic("l2_level is 0,may be wrong\n");
                        }
                    }
                    if (!has_valid_pte)
                        panic("stepWalk: entries inserted into l2tlb should have valid one.\n");

                    Addr shift = (PageShift + LEVEL_BITS * level);
                    Addr idx_f = (entry.vaddr >> shift) & LEVEL_MASK;
                    Addr idx = (idx_f >> L2TLB_BLK_OFFSET) << L2TLB_BLK_OFFSET;

                    nextlineLevelMask = LEVEL_MASK;
                    nextlineShift = shift;

                    tlbVaddr = entry.vaddr;
                    tlbppn = pte.ppn;
                    tlbSizePte = sizeof(pte);

                    nextRead = (pte.ppn << PageShift) + (idx * l2tlbLineSize);
                    nextState = Translate;
                    nextlineRead = nextRead;
                    nextlineLevel = level;
                    DPRINTF(PageTableWalker,
                            "next read of pte pte.ppx %#x,idx %#x,sizeof(pte) "
                            "%#x,nextread %#x\n",
                            pte.ppn, idx, sizeof(pte), nextRead);
                    DPRINTF(PageTableWalker, "tlb_ppn %#x vaddr %#x\n", tlbppn, entry.vaddr);
                }
            }
        }
    } else if (nextline) {
        nextlineEntry.logBytes = PageShift + (nextlineLevel * LEVEL_BITS);
        nextlineEntry.vaddr &= ~((1 << nextlineEntry.logBytes) - 1);
        nextlineEntry.level = nextlineLevel;
    } else {
        doEndWalk = true;
    }
    PacketPtr oldRead = read;
    Request::Flags flags = oldRead->req->getFlags();

    if ((doEndWalk)&&(!nextline)) {
        const bool leafReady = doTLBInsert && level == 0 &&
            (oldRead->getLE_l2tlb<uint64_t>(vaddr_choose) >> 54) == 0;
        if (leafReady)
            revelatorLeafReady = true;
        if (revelator && leafReady) {
            revelator->leafLine = oldRead->getAddr();
            revelator->leafPte = revelator->leafLine +
                                 vaddr_choose * sizeof(PTE);
        }

        // If we need to write, adjust the read packet to write the modified
        // value back to memory.
        if (!functional && doWrite) {
            DPRINTF(PageTableWalker, "Writing level%d PTE to %#x: %#x\n",
                level, oldRead->getAddr(), pte);
            write = oldRead;
            write->setLE<uint64_t>(pte);
            write->cmd = MemCmd::WriteReq;
            read = NULL;
            panic("wrong in ptw , now don't need do write\n");
        } else {
            write = NULL;
        }

        if (doTLBInsert) {  //write back L1
            if (!functional) {
                if (((!entry.fromForwardPreReq) && (!entry.fromBackPreReq)) || (preHitInPtw)) {
                    if (walker->tlb->isL1DirectCompressionEnabled()) {
                        std::array<PTE, l2tlbLineSize> l1_compress_ptes;
                        for (int compress_i = 0; compress_i < l2tlbLineSize; compress_i++) {
                            l1_compress_ptes[compress_i] = read->getLE_l2tlb<uint64_t>(compress_i);
                        }
                        walker->tlb->recordL1CompressionPotential(entry.vaddr, entry.pte, l1_compress_ptes, direct,
                                                                    level);
                        TlbEntry compressed_entry;
                        if (walker->tlb->buildL1CompressedEntry(entry.vaddr, entry, l1_compress_ptes, direct, level,
                                                                 compressed_entry)) {
                            walker->tlb->insert(compressed_entry.vaddr, compressed_entry, false, direct);
                            TlbEntry *l1_entry = walker->tlb->lookup(entry.vaddr, entry.asid, BaseMMU::Read, true,
                                                                     false, direct);
                            if (l1_entry && l1_entry->isCompressed)
                                walker->tlb->recordL1CompressedEntry(compressed_entry);
                        } else if (walker->tlb->buildSingleL1CompressedEntry(entry.vaddr, entry, direct,
                                                                              compressed_entry)) {
                            walker->tlb->insert(compressed_entry.vaddr, compressed_entry, false, direct);
                            walker->tlb->recordL1CompressedEntry(compressed_entry);
                        }
                    } else {
                        walker->tlb->insert(entry.vaddr, entry, false, direct);
                    }
                }
                finishDefaultTranslate = true;

                DPRINTF(PageTableWalker, "l1tlb vaddr %#x \n", entry.vaddr);
                inl2Entry.logBytes = PageShift + (level * LEVEL_BITS);
                l2_level = level;
                inl2Entry.level = level;
                DPRINTF(PageTableWalker3, "final l1tlb vaddr %#x pre %d\n", entry.vaddr, entry.fromForwardPreReq);

                const int l2_type = l2_level == L2L0CheckLevel ?
                    L_L2L0 : L_L2sp3 + L2L3CheckLevel - l2_level;
                const int ptesPerEntry = l2tlbPtesPerEntry(l2_type);
                const int firstPte = ptesPerEntry == 1 ?
                    (entry.vaddr >> inl2Entry.logBytes) & VADDR_CHOOSE_MASK : 0;
                for (l2_i = firstPte; l2_i < firstPte + ptesPerEntry; l2_i++) {
                    inl2Entry.vaddr = ((entry.vaddr >> ((l2_level * LEVEL_BITS + PageShift + L2TLB_BLK_OFFSET))
                                                           << L2TLB_BLK_OFFSET) +
                                       l2_i)
                                      << ((l2_level * LEVEL_BITS + PageShift));
                    l2pte = read->getLE_l2tlb<uint64_t>(l2_i);
                    DPRINTF(PageTableWalker3, "final insert vaddr %#x ppn %#x pte %#x pre %d\n", inl2Entry.vaddr,
                            l2pte.ppn, l2pte, entry.fromForwardPreReq);
                    DPRINTF(PageTableWalker3, "level %d l2_level %d\n", level, l2_level);
                    inl2Entry.paddr = l2pte.ppn;
                    inl2Entry.pte = l2pte;
                    if (l2_level == 0) {
                        inl2Entry.index = (entry.vaddr >> (L2TLB_BLK_OFFSET + PageShift)) & walker->tlb->L2TLB_L0_MASK;
                        walker->tlb->L2TLBInsert(inl2Entry.vaddr, inl2Entry, l2_level, L_L2L0, l2_i, false, direct);
                    }

                    else if (l2_level == 1)  {
                        inl2Entry.index = (inl2Entry.vaddr >> (LEVEL_BITS + PageShift + L2TLB_BLK_OFFSET)) &
                                              (walker->tlb->L2TLB_L1_MASK);
                        walker->tlb->L2TLBInsert(inl2Entry.vaddr, inl2Entry, l2_level, L_L2sp1, l2_i, false, direct);
                    }// hit level =1

                    else if (l2_level == 2)  {
                        // inl2Entry.index = (inl2Entry.vaddr >> (2 * LEVEL_BITS + PageShift + L2TLB_BLK_OFFSET)) &
                        //                     (walker->tlb->L2TLB_L2_MASK);
                        walker->tlb->L2TLBInsert(inl2Entry.vaddr, inl2Entry, l2_level, L_L2sp2, l2_i, false, direct);
                    }

                    else if (satp.mode == AddrXlateMode::SV48 && l2_level == 3)  {
                        walker->tlb->L2TLBInsert(inl2Entry.vaddr, inl2Entry, l2_level, L_L2sp3, l2_i, false, direct);
                    }
                }
                if (!doWrite) {
                    nextlineVaddr = entry.vaddr + (l2tlbLineSize << (nextlineLevel * LEVEL_BITS + PageShift));
                    Addr read_num_pre = (nextlineVaddr >> ((nextlineLevel + 1) * LEVEL_BITS + PageShift));
                    Addr read_num = (entry.vaddr >> ((nextlineLevel + 1) * LEVEL_BITS + PageShift));
                    Addr nextline_idx;
                    Addr nextline_idx_f;
                    nextline_idx_f = (nextlineVaddr >> nextlineShift) & nextlineLevelMask;
                    nextline_idx = (nextline_idx_f >> L2TLB_BLK_OFFSET) << L2TLB_BLK_OFFSET;

                    nextRead = (tlbppn << PageShift) + (nextline_idx * l2tlbLineSize);

                    DPRINTF(PageTableWalker3,
                            "nextline basis is vaddr %#x pre vaddr is %#x "
                            "read_num is %#x pre %d\n",
                            entry.vaddr, nextlineVaddr, read_num, entry.fromForwardPreReq);
                    DPRINTF(PageTableWalker3, "nextline tlb_vaddr %#x entry.vaddr is %#x \n", tlbVaddr, entry.vaddr);
                    DPRINTF(PageTableWalker3,
                            "nextline nextread %#x tlb_ppn %#x "
                            "read_num_pre%#x read_num %#x\n",
                            nextRead, tlbppn, read_num_pre, read_num);

                    if ((read_num_pre == read_num) && (nextlineLevel == 0) && timing && openNextline &&
                        autoNextlineSign && (!entry.fromForwardPreReq) && (!entry.fromBackPreReq)) {
                        nextline = true;
                        nextState = Translate;
                        nextlineEntry.vaddr =
                            entry.vaddr + (l2tlbLineSize << (nextlineLevel * LEVEL_BITS + PageShift));

                        RequestPtr request = std::make_shared<Request>(
                            nextRead, oldRead->getSize(), flags,
                            walker->requestorId);
                        if (nextRead == 0)
                            panic("wrong in nextline pre, nextRead can't be 0\n");
                        delete oldRead;
                        oldRead = nullptr;
                        read = new Packet(request, MemCmd::ReadReq);
                        read->allocate();

                        DPRINTF(PageTableWalker,
                                "nextline nextline_vaddr %#x "
                                "nextlineEntry.vaddr is %#x\n",
                                nextlineVaddr, nextlineEntry.vaddr);
                        DPRINTF(PageTableWalker,
                                "nextline level %d pte from %#x vaddr %#x "
                                "nextline_vaddr %#x\n",
                                nextlineLevel, nextRead, entry.vaddr, nextlineVaddr);
                        return fault;
                    } else {
                        DPRINTF(PageTableWalker,"no pre\n");
                    }
                }
            } else {
                DPRINTF(PageTableWalker, "Translated %#x -> %#x\n",
                        entry.vaddr, entry.paddr << PageShift |
                        (entry.vaddr & mask(entry.logBytes)));
            }
        }
        endWalk();
    } else if (nextline) {
        if (fault == NoFault) {
            Addr nextline_basic_vaddr = nextlineEntry.vaddr;
            for (int n_l2_i = 0; n_l2_i < l2tlbLineSize; n_l2_i++) {
                nextlineEntry.vaddr =
                    ((nextline_basic_vaddr >> ((nextlineEntry.level * LEVEL_BITS + PageShift + L2TLB_BLK_OFFSET))
                                                  << L2TLB_BLK_OFFSET) +
                     n_l2_i)
                    << ((nextlineEntry.level * LEVEL_BITS + PageShift));
                l2pte = read->getLE_l2tlb<uint64_t>(n_l2_i);
                nextlineEntry.paddr = l2pte.ppn;
                nextlineEntry.pte = l2pte;
                if (nextlineEntry.level == 0) {
                    nextlineEntry.index =
                        (nextlineEntry.vaddr >> (PageShift + L2TLB_BLK_OFFSET)) & (walker->tlb->L2TLB_L0_MASK);
                    walker->tlb->L2TLBInsert(nextlineEntry.vaddr, nextlineEntry, nextlineLevel, L_L2L0, n_l2_i, false,
                                             direct);
                } else if (nextlineEntry.level == 1) {
                    panic("nextline level can't be 1\n");
                } else if (nextlineEntry.level == 2) {
                    panic("nextline level can't be 2\n");
                } else if (nextlineEntry.level == 3) {
                    panic("nextline level can't be 3\n");
                }

                DPRINTF(PageTableWalker, "nextline vaddr %#x paddr %#x pte %#x\n", nextlineEntry.vaddr,
                        nextlineEntry.paddr, nextlineEntry.pte);
            }
        } else {
            endWalk();
            return NoFault;
        }
        endWalk();
    } else {
        //If we didn't return, we're setting up another read.
        if (!walker->reservePtwLevel(this, level)) {
            if (waitForPtwLevel(level, nextRead, oldRead->getSize(), flags)) {
                delete oldRead;
                oldRead = nullptr;
                read = nullptr;
                walker->retryPtwLevelBlockedStates();
                return fault;
            }
        }
        walker->retryPtwLevelBlockedStates();
        walker->retryPtwMissQueue();
        RequestPtr request = std::make_shared<Request>(
            nextRead, oldRead->getSize(), flags, walker->requestorId);
        if (nextRead == 0)
            panic("nextread can't be 0\n");
        DPRINTF(PageTableWalker, "oldread size %d\n", oldRead->getSize());

        delete oldRead;
        oldRead = nullptr;

        read = new Packet(request, MemCmd::ReadReq);
        read->allocate();

        DPRINTF(PageTableWalker, "Loading level%d PTE from %#x vaddr %#x\n",
                level, nextRead, entry.vaddr);
    }

    return fault;
}

void
Walker::WalkerState::endWalk()
{
    nextState = Ready;
    delete read;
    read = NULL;
    walker->releasePtwLevel(this);
}

bool
Walker::WalkerState::usePtwLevelLimit() const
{
    return timing && (translateMode == defaultmode ||
                      translateMode == twoStageMode) &&
           !fromPre && !fromBackPre &&
           mainReq && !mainReq->isPrefetch();
}

int
Walker::WalkerState::currentPtwResourceLevel() const
{
    if (translateMode == twoStageMode && inGstage)
        return twoStageLevel;
    return level;
}

bool
Walker::WalkerState::waitForPtwLevel(int target_level, Addr next_read,
                                     unsigned read_size,
                                     Request::Flags flags)
{
    if (!usePtwLevelLimit())
        return false;

    waitingForPtwLevel = true;
    blockedPtwLevel = target_level;
    blockedPtwRead = next_read;
    blockedPtwReadSize = read_size;
    blockedPtwFlags = flags;
    state = Waiting;
    nextState = Translate;
    DPRINTF(PageTableWalker,
            "PTW level%d busy, defer read %#lx for vaddr %#lx\n",
            target_level, next_read, mainReq->getVaddr());
    return true;
}

bool
Walker::WalkerState::deferPtwLevelRead(int target_level, Addr next_read,
                                       unsigned read_size,
                                       Request::Flags flags,
                                       PacketPtr old_read)
{
    if (walker->reservePtwLevel(this, target_level))
        return false;

    if (!waitForPtwLevel(target_level, next_read, read_size, flags))
        return false;

    PacketPtr pending_read = old_read;
    if (!pending_read && read && read->isResponse())
        pending_read = read;
    if (pending_read) {
        if (read == pending_read)
            read = nullptr;
        delete pending_read;
    }
    return true;
}

bool
Walker::WalkerState::retryBlockedPtwLevel()
{
    if (!waitingForPtwLevel)
        return false;

    if (!walker->ptwLevelAvailable(this, blockedPtwLevel))
        return false;
    if (!walker->reservePtwLevel(this, blockedPtwLevel))
        return false;

    panic_if(inflight != 0,
             "Blocked PTW state has in-flight packet when retried\n");
    if (!read) {
        panic_if(blockedPtwRead == 0,
                 "Blocked PTW read address should not be zero\n");
        RequestPtr request = std::make_shared<Request>(
            blockedPtwRead, blockedPtwReadSize, blockedPtwFlags,
            walker->requestorId);
        read = new Packet(request, MemCmd::ReadReq);
        read->allocate();
    }

    DPRINTF(PageTableWalker,
            "Resume blocked PTW level%d read %#lx for vaddr %#lx\n",
            blockedPtwLevel, read->getAddr(), mainReq->getVaddr());

    waitingForPtwLevel = false;
    blockedPtwLevel = -1;
    blockedPtwRead = 0;
    blockedPtwReadSize = 0;
    blockedPtwFlags = Request::PHYSICAL;
    sendPackets();
    return true;
}
Fault
Walker::WalkerState::endGstageWalk()
{
    endWalk();
    GstageFault = true;
    return pageFault(true, true);
}
Fault
Walker::WalkerState::startTwoStageWalkFromTLBNotInG(Addr ppn, Addr vaddr)
{
    Addr PgBase = ppn << 12;
    Addr pg_mask = 0;
    Fault fault = NoFault;
    Addr nextRead = 0;
    inGstage = false;

    if (twoStageLevel > 0) {
        pg_mask = ((1ULL << (12 + 9 * twoStageLevel)) - 1);
        if (((ppn << 12) & pg_mask) != 0) {
            // missaligned superpage
            warn("missaligned superpage vaddr %lx\n", entry.vaddr);
            fault = pageFault(true, false);
            endWalk();
            panic("address check wrong in from tlb ptw\n");
            return fault;
        }
        PgBase = (PgBase & ~pg_mask) | (gPaddr & pg_mask & ~PGMASK);
    }
    PgBase = PgBase | (gPaddr & PGMASK);
    vaddr_choose_flag = (PgBase & 0x3f) / 8;
    nextRead = (PgBase >> 6) << 6;
    gPaddr = nextRead;
    if ((gPaddr & ~H_VADDR_MASK(vsatp.mode)) != 0) {
        // this is a excep
        panic("address check wrong in from tlb ptw\n");
    }
    DPRINTF(PageTableWalkerTwoStage, "twoStageStepWalk gpaddr %lx vaddr %lx\n", gPaddr, entry.vaddr);
    gpaddrMode = 1;
    mainReq->setgPaddr(gPaddr);

    if (nextRead == 0)
        panic("nextread can't be 0\n");
    Request::Flags flags = Request::PHYSICAL;
    if (deferPtwLevelRead(level, nextRead, 64, flags, nullptr))
        return NoFault;

    RequestPtr request = std::make_shared<Request>(nextRead, 64, flags, walker->requestorId);
    DPRINTF(PageTableWalkerTwoStage, "twoStageStepWalk nextRead %lx vaddr %lx gpaddr %lx level %d twolevel %d\n",
            nextRead, entry.vaddr, gPaddr, level, twoStageLevel);
    read = new Packet(request, MemCmd::ReadReq);
    read->allocate();
    DPRINTF(PageTableWalker, "Loading level%d PTE from %#x vaddr %#x\n", level, nextRead, entry.vaddr);
    return NoFault;
}
Fault
Walker::WalkerState::startTwoStageWalkFromTLBInG(Addr ppn, Addr vaddr)
{
    // vaddr_choose = (gPaddr >> (twoStageLevel * LEVEL_BITS + PageShift)) & VADDR_CHOOSE_MASK;
    Addr nextRead = (ppn << PageShift) + (getGVPNi(hgatp.mode, gPaddr, twoStageLevel) * PTESIZE);
    Request::Flags flags = Request::PHYSICAL;
    nextRead = (nextRead >> 6) << 6;
    if (nextRead == 0)
        panic("nextread can't be 0\n");
    if (deferPtwLevelRead(twoStageLevel, nextRead, 64, flags, nullptr))
        return NoFault;

    RequestPtr request = std::make_shared<Request>(nextRead, 64, flags, walker->requestorId);
    read = new Packet(request, MemCmd::ReadReq);
    read->allocate();
    return NoFault;
}

Fault
Walker::WalkerState::startTwoStageWalk(Addr ppn, Addr vaddr)
{
    Addr shift = PageShift + LEVEL_BITS * twoStageLevel;
    Addr idx;
    inGstage = true;

    idx = (((gPaddr >> shift) & TWO_STAGE_L2_LEVEL_MASK) >> 3) << 3;
    if (hgatp.mode == AddrXlateMode::SV39 || hgatp.mode == AddrXlateMode::SV48) {
        Addr TwoLevelTopAddr = 0;
        if ((ppn & ~H_VADDR_MASK(hgatp.mode)) != 0) {
            // this is a excep
            panic("address check wrong in start ptw\n");
        }
        TwoLevelTopAddr = (hgatp.ppn << PageShift) + (idx * sizeof(PTE));

        Request::Flags flags = Request::PHYSICAL;
        RequestPtr request = std::make_shared<Request>(TwoLevelTopAddr, 64, flags, walker->requestorId);
        DPRINTF(PageTableWalkerTwoStage, "startTwoStageWalk: request_addr %#x, vaddr %#x, gpaddr %lx\n",
                TwoLevelTopAddr, vaddr, gPaddr);
        // DPRINTF(PageTableWalkerTwoStage, "twoStageStepWalk pte %lx vaddr %lx gpaddr %lx level %d twolevel %d\n",
        //         TwoLevelTopAddr, entry.vaddr, gPaddr, level, twoStageLevel);
        if (TwoLevelTopAddr == 0)
            panic("topAddr can't be 0\n");
        // DPRINTF(PageTableWalker, " sv39 size is %d\n", sizeof(PTE));

        if (deferPtwLevelRead(twoStageLevel, TwoLevelTopAddr, 64, flags, nullptr))
            return NoFault;

        read = new Packet(request, MemCmd::ReadReq);
        read->allocate();

    } else {
        panic("hgatp.mode != 8 or 9\n");
    }
    return NoFault;
}

Fault
Walker::WalkerState::setupWalk(Addr ppn, Addr vaddr, int f_level, bool from_l2tlb, bool open_nextline,
                               bool auto_open_nextline, bool from_forward_pre_req, bool from_back_pre_req)
{
    Addr topAddr;
    int top_level;
    if (translateMode == twoStageMode) {
        panic_if(vsatp.mode == AddrXlateMode::BARE, "should be processed in isVsatpOMode.");
        top_level = PTW_TOP_LEVEL(vsatp.mode);
    } else {
        top_level = satp.mode == AddrXlateMode::SV48 ? 3: 2;
    }

    if (from_l2tlb){
        level = f_level;
    }
    else {
        level = top_level;
        if (mainReq && mainReq->get_level() != top_level)
            level = mainReq->get_level();
        if (isVsatp0Mode)
            level = 0;
    }

    Addr shift = PageShift + LEVEL_BITS * level;
    Addr idx_f = (vaddr >> shift) & LEVEL_MASK;
    Addr idx = (idx_f >> 3) << 3;
    Fault fault = NoFault;
    if (translateMode == twoStageMode) {
        nextline = false;
        autoNextlineSign = false;
        preHitInPtw = false;
        nextline = false;
        topAddr = (vsatp.ppn << PageShift) + (idx * sizeof(PTE));
        gPaddr = (vsatp.ppn << PageShift) + (idx_f * sizeof(PTE));
        if (mainReq->get_finish_gva() || mainReq->get_level() != top_level) {
            gPaddr = mainReq->getgPaddr();
        }
        if (isVsatp0Mode) {
            gPaddr = vaddr;
        }

        // DPRINTF(PageTableWalkerTwoStage, "twoStageStepWalk gpaddr %lx vaddr %lx level %d\n", gPaddr, vaddr, level);
        mainReq->setgPaddr(gPaddr);
        gpaddrMode = 0;
        nextlineLevelMask = LEVEL_MASK;
        nextlineShift = shift;
        tlbVaddr = vaddr;
        tlbppn = ppn;
        nextlineRead = 0;
        nextlineLevel = level;

        state = Translate;
        nextState = Ready;
        entry.vaddr = vaddr;
        entry.asid = vsatp.asid;
        entry.isSquashed = false;
        entry.used = false;
        entry.isPre = false;
        entry.fromForwardPreReq = false;
        entry.fromBackPreReq = false;
        entry.preSign = false;
        entry.vmid = hgatp.vmid;

        inl2Entry.vaddr = vaddr;
        inl2Entry.asid = vsatp.asid;
        inl2Entry.isSquashed = false;
        inl2Entry.used = false;
        inl2Entry.isPre = false;
        inl2Entry.fromForwardPreReq = false;
        inl2Entry.fromBackPreReq = false;
        inl2Entry.preSign = false;
        inl2Entry.vmid = hgatp.vmid;
        inl2Entry.paddr = 0;

        finishGVA = mainReq->get_finish_gva();
        level = mainReq->get_level();
        twoStageLevel = mainReq->get_two_stage_level();
        inGstage = mainReq->get_h_gstage();

        DPRINTF(PageTableWalker, "setupWalk for vaddr %#x: "
                "inGstage %d, level %d, twoStageLevel %d, finishGVA %d, gPaddr %#x\n",
                vaddr, inGstage, level, twoStageLevel, finishGVA, gPaddr);

        if (finishGVA){
            entry.pteVS = mainReq->get_pte();
            inl2Entry.pteVS = mainReq->get_pte();
            vsLeaf = StageLeaf(PTE(mainReq->get_pte()), mainReq->get_level());
        }
        if ((!isVsatp0Mode) && inGstage &&
            (twoStageLevel != PTW_TOP_LEVEL(hgatp.mode))) {
            fault = startTwoStageWalkFromTLBInG(mainReq->get_ppn(), vaddr);
        } else if ((!isVsatp0Mode) && (!inGstage) && (level != top_level)) {
            fault = startTwoStageWalkFromTLBNotInG(mainReq->get_ppn(), vaddr);
        } else if ((level == top_level) || (isVsatp0Mode)) {
            fault = startTwoStageWalk(gPaddr, vaddr);
        } else {
            fault = startTwoStageWalk(gPaddr, vaddr);
        }
        if (fault != NoFault) {
            endWalk();
            return fault;
        }
    } else {
        DPRINTF(PageTableWalker, "setupWalk: ppn %#x, vaddr %#x, level %d\n", ppn, vaddr, level);

        vaddr = VADDR_SEXT(satp.mode, vaddr);
        twoStageLevel = 0;

        nextline = false;
        openNextline = open_nextline;
        autoNextlineSign = auto_open_nextline;
        preHitInPtw = false;

        if (from_l2tlb) {
            topAddr = (ppn << PageShift) + (idx * sizeof(PTE));
            nextlineLevelMask = LEVEL_MASK;
            nextlineShift = shift;
            tlbVaddr = vaddr;
            tlbppn = ppn;
            nextlineRead = topAddr;
            nextlineLevel = level;
        } else {
            topAddr = (satp.ppn << PageShift) + (idx * sizeof(PTE));
            nextlineLevelMask = LEVEL_MASK;
            nextlineShift = shift;
            tlbVaddr = vaddr;
            tlbppn = satp.ppn;
            nextlineRead = topAddr;
            nextlineLevel = level;
        }

        DPRINTF(PageTableWalker,
                "Performing table walk for address %#x shift %d idx_f %#x ppn %#x "
                "satp.ppn %#x\n",
                vaddr, shift, idx_f, ppn, satp.ppn);
        DPRINTF(PageTableWalker, "Loading level%d PTE from %#x idx %#x idx_shift %#x vaddr %#x\n", level, topAddr, idx,
                idx << shift, vaddr);

        state = Translate;
        nextState = Ready;
        entry.vaddr = vaddr;
        entry.asid = satp.asid;
        entry.isSquashed = false;
        entry.used = false;
        entry.isPre = false;
        entry.fromForwardPreReq = from_forward_pre_req;
        entry.fromBackPreReq = from_back_pre_req;
        entry.preSign = false;


        nextlineEntry.vaddr = vaddr;
        nextlineEntry.asid = satp.asid;
        nextlineEntry.isSquashed = false;
        nextlineEntry.used = false;
        nextlineEntry.isPre = true;
        nextlineEntry.fromBackPreReq = from_back_pre_req;
        nextlineEntry.preSign = false;

        inl2Entry.asid = satp.asid;
        inl2Entry.isSquashed = false;
        inl2Entry.used = false;
        inl2Entry.isPre = false;
        inl2Entry.fromBackPreReq = from_back_pre_req;
        inl2Entry.preSign = false;
        finishDefaultTranslate = false;
        Request::Flags flags = Request::PHYSICAL;
        RequestPtr request = std::make_shared<Request>(topAddr, 64, flags, walker->requestorId);
        if (topAddr == 0)
            panic("topAddr can't be 0\n");
        DPRINTF(PageTableWalker, " pte size is %d\n", sizeof(PTE));

        read = new Packet(request, MemCmd::ReadReq);
        read->allocate();
    }
    return NoFault;
}

bool
Walker::WalkerState::recvPacket(PacketPtr pkt)
{
    assert(pkt->isResponse());
    assert(inflight);
    assert(state == Waiting);
    inflight--;

    Addr l2vpn_0 = 0;

    if (requestors.size() == 0) {
        // if were were squashed, return true once inflight is zero and
        // this WalkerState will be freed there.
        DPRINTF(PageTableWalker,
                "%#lx (pc=%#lx) has been previously squashed, inflight=%u\n",
                mainReq->getVaddr(), mainReq->getPC(), inflight);
        delete pkt;
        return (inflight == 0);
    }
    if ((translateMode == twoStageMode || walker->enableRevelator) &&
        (resultStale || !walker->tlb->translationContextValid(
             walkContext, requestors.front().tc, mainReq, mode))) {
        resultStale = true;
        delete pkt;
        delete read;
        read = nullptr;
        for (auto *write : writes)
            delete write;
        writes.clear();
        waitingForPtwLevel = false;
        return inflight == 0;
    }
    if (pkt->isRead()) {
        // should not have a pending read it we also had one outstanding
        assert(!read);

        // @todo someone should pay for this
        pkt->headerDelay = pkt->payloadDelay = 0;

        state = nextState;
        nextState = Ready;
        PacketPtr write = NULL;
        read = pkt;
        if ((translateMode == twoStageMode) && (inGstage)) {
            DPRINTF(PageTableWalker, "recvPacket in twoStageMode: Gstage.\n");
            mainFault = twoStageStepWalk(write);
        } else if ((translateMode == twoStageMode) && (!inGstage)) {
            DPRINTF(PageTableWalker, "recvPacket in twoStageMode: VSstage.\n");
            mainFault = twoStageWalk(write);
        } else {
            DPRINTF(PageTableWalker, "recvPacket in defaultMode.\n");
            mainFault = stepWalk(write);
        }
        state = Waiting;
        assert(mainFault == NoFault || read == NULL);
        if (write) {
            writes.push_back(write);
        }
        sendPackets();
    } else {
        if (pkt->isError() && mainFault == NoFault)
        {
            if (pkt->req->hasVaddr()) {
                mainFault = walker->pmp->createAddrfault(
                    pkt->req->getVaddr(), mode);
            } else {
                mainFault = walker->pmp->createAddrfault(entry.vaddr, mode);
            }
        }
        DPRINTF(PageTableWalker, "pkt->isError && NOfault\n");

        delete pkt;

        sendPackets();
    }
    if (waitingForPtwLevel)
        return false;

    if ((inflight == 0 && read == NULL && writes.size() == 0) && (translateMode == twoStageMode)) {
        state = Ready;
        nextState = Waiting;
        if (resultStale)
            return true;
        for (const auto &r : requestors) {
            if (!walker->tlb->translationContextValid(
                    walkContext, r.tc, r.req, mode)) {
                resultStale = true;
                return true;
            }
        }
        finishing = true;
        bool refilled = false;
        for (auto &r : requestors) {
            if (mainFault == NoFault) {
                Addr vaddr = r.req->getVaddr();
                Addr paddr = entry.paddr << PageShift | (vaddr & mask(entry.logBytes));
                r.req->setPaddr(paddr);
                walker->pma->check(r.req);
                Fault requestFault = walker->pmp->pmpCheck(r.req, mode, pmode, r.tc);
                if (requestFault != NoFault) {
                    walker->finishTimingTranslation(requestFault, r.req, r.tc,
                                                    mode, r.translation);
                    continue;
                }
                if (!refilled && !functional) {
                    walker->tlb->insert(entry.vaddr, entry, false,
                                        isVsatp0Mode ? gstage : allstage);
                    refilled = true;
                }
                walker->finishTimingTranslation(mainFault, r.req, r.tc, mode,
                                                 r.translation);
            }
            else{
                r.fault = pageFaultOnRequestor(r, GstageFault);
                walker->finishTimingTranslation(r.fault, r.req, r.tc, mode,
                                                 r.translation);
                DPRINTF(PageTableWalkerTwoStage, "translate fault vaddr %lx\n", mainReq->getVaddr());
            }
        }
        finishWalkLatency(mainFault == NoFault ? Ok : Failed);
        return true;
    }
    if ((inflight == 0 && read == NULL && writes.size() == 0) &&
        (!nextline)) {
        state = Ready;
        nextState = Waiting;
        //int flag_squashed =0;
        DPRINTF(PageTableWalker3,
                " !next_line All ops finished for table walk of %#lx "
                "(pc=%#lx), requestor "
                "size: %lu\n",
                mainReq->getVaddr(), mainReq->getPC(), requestors.size());
        DPRINTF(PageTableWalker3,
                "!nextline finished ptw for %#x finished Dec is %d\n",
                (mainReq->getVaddr() >> 12) << 12,
                (mainReq->getVaddr() >> 12) << 12);
        finishing = true;
        finishNativeRequestors();
        DPRINTF(PageTableWalker, "finish all walk return true\n");
        return true;
    }
    if (nextline) {
        if ((inflight == 0 && read == NULL && writes.size() == 0)) {
            DPRINTF(PageTableWalker,
                    "next_line All ops finished for table walk of %#lx (pc=%#lx), requestor size: %lu\n",
                    mainReq->getVaddr(), mainReq->getPC(), requestors.size());
            DPRINTF(PageTableWalker, "finished ptw for %#x finished Dec is %d\n", (mainReq->getVaddr() >> 12) << 12,
                    (mainReq->getVaddr() >> 12) << 12);
            state = Ready;
            nextState = Waiting;
            return true;
        } else if (!finishing) {
            finishing = true;
            finishNativeRequestors();
        }
    }
    return false;
}

void
Walker::WalkerState::sendPackets()
{
    if (waitingForPtwLevel)
        return;

    //If we're already waiting for the port to become available, just return.
    if (retrying)
        return;

    //Reads always have priority
    if (read) {
        PacketPtr pkt = read;
        if (revelator)
            authorizeRevelatorPte(pkt);
        read = NULL;
        inflight++;
        if (!walker->sendTiming(this, pkt)) {
            retrying = true;
            read = pkt;
            DPRINTF(PageTableWalker, "Port busy, defer read %#lx\n", read->getAddr());
            inflight--;
            return;
        } else {
            DPRINTF(PageTableWalker, "Send read %#lx\n", pkt->getAddr());
        }
    }

    //Send off as many of the writes as we can.
    while (writes.size()) {
        PacketPtr write = writes.back();
        writes.pop_back();
        inflight++;
        if (!walker->sendTiming(this, write)) {
            retrying = true;
            writes.push_back(write);
            DPRINTF(PageTableWalker, "Port busy, defer write %#lx\n", write->getAddr());
            inflight--;
            return;
        } else {
            DPRINTF(PageTableWalker, "Send write %#lx\n", write->getAddr());
        }
    }
}

unsigned
Walker::WalkerState::numInflight() const
{
    return inflight;
}

bool
Walker::WalkerState::isRetrying()
{
    return retrying;
}

bool
Walker::WalkerState::isTiming()
{
    return timing;
}

bool
Walker::WalkerState::wasStarted()
{
    return started;
}

void
Walker::WalkerState::retry()
{
    retrying = false;
    DPRINTF(PageTableWalker, "Start retry\n");
    sendPackets();
}

Fault
Walker::WalkerState::pageFaultOnRequestor(RequestorState &r, bool G)
{
    Addr gpaddr = mainReq->getgPaddr();
    Addr page_start = (entry.vaddr >> PageShift) << PageShift;
    const bool target_gpa_fault = G && (finishGVA || isVsatp0Mode);
    if (target_gpa_fault) {
        Addr vaddr = r.req->getVaddr();
        if (r.req->isInstFetch()) {
            const Addr pc = r.req->getPC();
            vaddr = pc < page_start ? page_start : pc;
        }
        const Addr page_offset_mask = mask(PageShift);
        gpaddr = (gpaddr & ~page_offset_mask) |
                 (vaddr & page_offset_mask);
    }
    if (r.req->isInstFetch()) {
        if (r.req->getPC() < page_start) {
            // expected: instruction crosses the page boundary
            if (!r.req->getPC() + 4 >= entry.vaddr) {
                warn("Unexepected fetch page fault: PC: %#x, Page: %#x\n", r.req->getPC(), entry.vaddr);
            }
            return walker->tlb->createPagefault(page_start, gpaddr, mode, G);
        } else {
            return walker->tlb->createPagefault(r.req->getPC(), gpaddr, mode, G);
        }
    } else {
        return walker->tlb->createPagefault(r.req->getVaddr(), gpaddr, mode, G);
    }
}

Addr
Walker::WalkerState::getGVPNi(Addr vaddr, int level)
{
    warn("use new getGVPNi, this function is only used for sv39.");
    if (level == 2)
        return vaddr >> VpniShift(level) & TWO_STAGE_L2_LEVEL_MASK;
    else
        return vaddr >> VpniShift(level) & VPN_MASK;
}

Addr
Walker::WalkerState::getGVPNi(uint8_t addrXlateMode, Addr vaddr, int level)
{
    if ((addrXlateMode == AddrXlateMode::SV48 && level == 3) ||
        (addrXlateMode == AddrXlateMode::SV39 && level == 2))
        return vaddr >> VpniShift(level) & TWO_STAGE_L2_LEVEL_MASK;
    else
        return vaddr >> VpniShift(level) & VPN_MASK;
}


Addr
Walker::WalkerState::VpniShift(int level)
{
    return PGSHFT + LEVEL_BITS * level;
}

Fault
Walker::WalkerState::pageFault(bool present,bool G)
{
    bool found_main = false;
    for (auto &r: requestors) {
        DPRINTF(PageTableWalker, "Mark page fault for req %#lx (pc=%#lx).\n",
                r.req->getVaddr(), r.req->getPC());
        auto _fault = pageFaultOnRequestor(r, G);
        if (r.req->getVaddr() == mainReq->getVaddr()) {
            mainFault = _fault;
            found_main = true;
        } else {
            DPRINTF(PageTableWalker, "req addr: %#lx main addr: %#lx\n",
                    r.req->getVaddr(), mainReq->getVaddr());
        }
    }
    assert(found_main);
    return mainFault;
}

} // namespace RiscvISA
} // namespace gem5
