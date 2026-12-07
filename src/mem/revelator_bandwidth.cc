// SPDX-License-Identifier: BSD-3-Clause
#include "mem/revelator_bandwidth.hh"

#include "base/trace.hh"
#include "debug/RevelatorBandwidth.hh"
#include "sim/cur_tick.hh"

namespace gem5
{

RevelatorBandwidthMonitor::MonitorStats::MonitorStats(
    statistics::Group *parent, unsigned max_degree)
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
               "Sum of sampled utilization in permille"),
      ADD_STAT(revelatorBwSampleCycles, statistics::units::Cycle::get(),
               "CPU cycles covered by bandwidth samples"),
      ADD_STAT(revelatorBwHighPeriods, statistics::units::Count::get(),
               "Sampling intervals classified as high utilization"),
      ADD_STAT(revelatorBwLowPeriods, statistics::units::Count::get(),
               "Sampling intervals classified as low utilization"),
      ADD_STAT(revelatorBwPeriodsByBudget, statistics::units::Count::get(),
               "Sampling interval counts by updated budget"),
      ADD_STAT(revelatorBwQueueOccupancy, statistics::units::Count::get(),
               "Histogram of queue entries per bandwidth sample")
{
    revelatorBwPeriodsByBudget.init(max_degree + 1);
    for (unsigned budget = 0; budget <= max_degree; ++budget)
        revelatorBwPeriodsByBudget.subname(budget, std::to_string(budget));
    revelatorBwQueueOccupancy.init(32);
}

RevelatorBandwidthMonitor::RevelatorBandwidthMonitor(const Params &p)
    : ClockedObject(p),
      stats(this, p.max_degree),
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

std::array<uint64_t, 3>
RevelatorBandwidthMonitor::totalQueueBreakdown() const
{
    std::array<uint64_t, 3> total{};
    for (const auto *ctrl : memCtrls) {
        const auto counts = ctrl->revelatorQueueBreakdown();
        for (unsigned i = 0; i < total.size(); ++i)
            total[i] += counts[i];
    }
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

    const auto queues = totalQueueBreakdown();
    const uint64_t queued = queues[0] + queues[1] + queues[2];
    const uint64_t queueCapacity = totalQueueCapacity();
    const auto oldBudget = currentBudget;
    const auto decision = RiscvISA::revelatorBandwidthStep(
        bytes - lastBytes, queued, queueCapacity, elapsedCycles, capacity,
        lowPercent, highPercent, maxDegree, currentBudget);
    currentBudget = decision.budget;
    lastUtil = decision.utilization;
    ++sampledPeriods;

    ++stats.revelatorBwPeriods;
    stats.revelatorBwSampleCycles += elapsedCycles;
    stats.revelatorBwHighPeriods += decision.high;
    stats.revelatorBwLowPeriods += decision.low;
    ++stats.revelatorBwPeriodsByBudget[currentBudget];
    stats.revelatorBwQueueOccupancy.sample(queued);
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
    DPRINTF(RevelatorBandwidth,
            "metrics_interval start=%llu end=%llu cycles=%llu old_budget=%u "
            "budget=%u read=%llu write=%llu response=%llu\n",
            lastTick, now, elapsedCycles, oldBudget, currentBudget,
            queues[0], queues[1], queues[2]);

    lastBytes = bytes;
    lastTick = now;
    schedule(sampleEvent, now + period * clockPeriod());
}

} // namespace gem5
