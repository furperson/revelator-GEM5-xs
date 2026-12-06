// SPDX-License-Identifier: BSD-3-Clause
#include "mem/revelator_bandwidth.hh"

#include "base/trace.hh"
#include "debug/RevelatorBandwidth.hh"
#include "sim/cur_tick.hh"

namespace gem5
{

RevelatorBandwidthMonitor::MonitorStats::MonitorStats(
    statistics::Group *parent)
    : statistics::Group(parent),
      ADD_STAT(revelatorBwPeriods, statistics::units::Count::get(),
               "Completed bandwidth sampling periods"),
      ADD_STAT(revelatorBwBudgetUp, statistics::units::Count::get(),
               "Periods that increased the shared data budget"),
      ADD_STAT(revelatorBwBudgetDown, statistics::units::Count::get(),
               "Periods that decreased the shared data budget"),
      ADD_STAT(revelatorBwBudgetHold, statistics::units::Count::get(),
               "Periods that kept the shared data budget"),
      ADD_STAT(revelatorBwAcceptedBytes, statistics::units::Byte::get(),
               "Accepted request bytes at the RAM boundary"),
      ADD_STAT(revelatorBwQueueEntries, statistics::units::Count::get(),
               "Sum of sampled memory-controller queue entries"),
      ADD_STAT(revelatorBwQueueCapacity, statistics::units::Count::get(),
               "Sum of sampled memory-controller queue capacities"),
      ADD_STAT(revelatorBwUtilizationPermille, statistics::units::Ratio::get(),
               "Sum of sampled utilization in permille")
{
}

RevelatorBandwidthMonitor::RevelatorBandwidthMonitor(const Params &p)
    : ClockedObject(p),
      stats(this),
      memCtrls(p.mem_ctrls.begin(), p.mem_ctrls.end()),
      period(p.period),
      capacity(p.capacity),
      lowPercent(p.low_percent),
      highPercent(p.high_percent),
      maxDegree(p.max_degree),
      sampleEvent([this] { sample(); }, name() + ".sample")
{
    panic_if(memCtrls.empty(),
             "Revelator bandwidth monitor requires memory controllers");
    panic_if(period == Cycles(0), "Revelator bandwidth period must be nonzero");
    panic_if(capacity == 0, "Revelator bandwidth capacity must be nonzero");
    panic_if(lowPercent >= highPercent || highPercent > 100,
             "Revelator bandwidth thresholds must satisfy low < high <= 100");
}

uint64_t
RevelatorBandwidthMonitor::totalAcceptedBytes() const
{
    uint64_t total = 0;
    for (const auto *ctrl : memCtrls)
        total += ctrl->revelatorAcceptedBytes();
    return total;
}

uint64_t
RevelatorBandwidthMonitor::totalQueueEntries() const
{
    uint64_t total = 0;
    for (const auto *ctrl : memCtrls)
        total += ctrl->revelatorQueueEntries();
    return total;
}

uint64_t
RevelatorBandwidthMonitor::totalQueueCapacity() const
{
    uint64_t total = 0;
    for (const auto *ctrl : memCtrls)
        total += ctrl->revelatorQueueCapacity();
    return total;
}

void
RevelatorBandwidthMonitor::startup()
{
    if (haveBaseline)
        return;
    haveBaseline = true;
    lastBytes = totalAcceptedBytes();
    lastTick = curTick();
    currentBudget = 1;
    schedule(sampleEvent, curTick() + period * clockPeriod());
}

DrainState
RevelatorBandwidthMonitor::drain()
{
    if (sampleEvent.scheduled())
        deschedule(sampleEvent);
    return DrainState::Drained;
}

void
RevelatorBandwidthMonitor::drainResume()
{
    if (!haveBaseline || sampleEvent.scheduled())
        return;
    // A drain boundary is not a measurement window; start a fresh one.
    lastBytes = totalAcceptedBytes();
    lastTick = curTick();
    schedule(sampleEvent, curTick() + period * clockPeriod());
}

void
RevelatorBandwidthMonitor::sample()
{
    const Tick now = curTick();
    const uint64_t bytes = totalAcceptedBytes();
    if (!haveBaseline || bytes < lastBytes) {
        haveBaseline = true;
        lastBytes = bytes;
        lastTick = now;
        schedule(sampleEvent, now + period * clockPeriod());
        return;
    }

    const uint64_t elapsedTicks = now - lastTick;
    const uint64_t elapsedCycles = elapsedTicks / clockPeriod();
    if (elapsedCycles == 0) {
        schedule(sampleEvent, now + period * clockPeriod());
        return;
    }

    const uint64_t queued = totalQueueEntries();
    const uint64_t queueCapacity = totalQueueCapacity();
    const auto decision = RiscvISA::revelatorBandwidthStep(
        bytes - lastBytes, queued, queueCapacity, elapsedCycles, capacity,
        lowPercent, highPercent, maxDegree, currentBudget);
    currentBudget = decision.budget;
    lastUtil = decision.utilization;
    ++sampledPeriods;

    ++stats.revelatorBwPeriods;
    stats.revelatorBwAcceptedBytes += bytes - lastBytes;
    stats.revelatorBwQueueEntries += queued;
    stats.revelatorBwQueueCapacity += queueCapacity;
    stats.revelatorBwUtilizationPermille +=
        static_cast<uint64_t>(decision.utilization * 1000.0 + 0.5);
    if (decision.up)
        ++stats.revelatorBwBudgetUp;
    else if (decision.down)
        ++stats.revelatorBwBudgetDown;
    else
        ++stats.revelatorBwBudgetHold;

    DPRINTF(RevelatorBandwidth,
            "period=%llu bytes=%llu queue=%llu/%llu util=%#.3f "
            "high=%u low=%u budget=%u up=%u down=%u\n",
            sampledPeriods, bytes - lastBytes, queued, queueCapacity,
            decision.utilization, decision.high, decision.low, currentBudget,
            decision.up, decision.down);

    lastBytes = bytes;
    lastTick = now;
    schedule(sampleEvent, now + period * clockPeriod());
}

} // namespace gem5
