// SPDX-License-Identifier: BSD-3-Clause
#ifndef __MEM_REVELATOR_BANDWIDTH_HH__
#define __MEM_REVELATOR_BANDWIDTH_HH__

#include <cstdint>
#include <vector>

#include "arch/riscv/revelator.hh"
#include "mem/mem_ctrl.hh"
#include "params/RevelatorBandwidthMonitor.hh"
#include "sim/clocked_object.hh"
#include "sim/eventq.hh"
#include "sim/stats.hh"

namespace gem5
{

/**
 * One shared RAM-boundary bandwidth sample for every Revelator walker.
 * The controller queues and accepted request bytes are read from the memory
 * controllers, so private caches and MMIO never inflate the signal.  The
 * budget is advanced once per full period with a hysteresis band.
 */
class RevelatorBandwidthMonitor : public ClockedObject
{
  public:
    PARAMS(RevelatorBandwidthMonitor);

    RevelatorBandwidthMonitor(const Params &p);

    void startup() override;
    DrainState drain() override;
    void drainResume() override;

    unsigned budget() const { return currentBudget; }
    unsigned maxDegreeLimit() const { return maxDegree; }
    bool hasSample() const { return sampledPeriods != 0; }
    double lastUtilization() const { return lastUtil; }
    bool revelatorStateEmpty() const { return true; }

  private:
    struct MonitorStats : public statistics::Group
    {
        MonitorStats(statistics::Group *parent, unsigned max_degree);

        statistics::Scalar revelatorBwPeriods;
        statistics::Scalar revelatorBwBudgetUp;
        statistics::Scalar revelatorBwBudgetDown;
        statistics::Scalar revelatorBwBudgetHold;
        statistics::Scalar revelatorBwAcceptedBytes;
        statistics::Scalar revelatorBwQueueEntries;
        statistics::Scalar revelatorBwQueueCapacity;
        statistics::Scalar revelatorBwUtilizationPermille;
        statistics::Scalar revelatorBwSampleCycles;
        statistics::Scalar revelatorBwHighPeriods;
        statistics::Scalar revelatorBwLowPeriods;
        statistics::Vector revelatorBwPeriodsByBudget;
        statistics::Histogram revelatorBwQueueOccupancy;
    } stats;

    std::vector<memory::MemCtrl *> memCtrls;
    const Cycles period;
    const uint64_t capacity;
    const unsigned lowPercent;
    const unsigned highPercent;
    const unsigned maxDegree;

    uint64_t lastBytes = 0;
    Tick lastTick = 0;
    unsigned currentBudget = 1;
    uint64_t sampledPeriods = 0;
    double lastUtil = 0.0;
    bool haveBaseline = false;

    EventFunctionWrapper sampleEvent;

    uint64_t totalAcceptedBytes() const;
    std::array<uint64_t, 3> totalQueueBreakdown() const;
    uint64_t totalQueueCapacity() const;
    void sample();
};

} // namespace gem5

#endif // __MEM_REVELATOR_BANDWIDTH_HH__
