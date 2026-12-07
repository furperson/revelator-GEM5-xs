// SPDX-License-Identifier: BSD-3-Clause
#ifndef __MEM_REVELATOR_TRAFFIC_HH__
#define __MEM_REVELATOR_TRAFFIC_HH__

#include <array>
#include <string_view>
#include <vector>

#include "base/statistics.hh"
#include "mem/packet.hh"
#include "mem/revelator_speculation.hh"
#include "sim/system.hh"

namespace gem5
{

/** Transaction counts at one interface, not cache target or DRAM burst counts. */
class RevelatorTrafficStats : public statistics::Group
{
  public:
    explicit RevelatorTrafficStats(statistics::Group *parent)
        : statistics::Group(parent),
          ADD_STAT(trafficReqs, statistics::units::Count::get(),
                   "Accepted downstream transactions by hart and request class"),
          ADD_STAT(trafficRequestBytes, statistics::units::Byte::get(),
                   "Sum of accepted downstream request sizes (not wire payload)"),
          ADD_STAT(trafficResponsePayloadBytes, statistics::units::Byte::get(),
                   "Bytes of data in downstream responses by request class"),
          ADD_STAT(trafficPortRejected, statistics::units::Count::get(),
                   "Unaccepted send attempts by request class"),
          ADD_STAT(trafficReadBurstsIssued, statistics::units::Count::get(),
                   "RAM reads issued to media (per burst)"),
          ADD_STAT(trafficReadBurstQueueTicks, statistics::units::Tick::get(),
                   "Sum of RAM read queue arrival-to-command ticks (per burst)")
    {}

    void init(System &system, bool memory = false)
    {
        attribution.reserve(system.maxRequestors());
        for (unsigned i = 0; i < system.maxRequestors(); ++i) {
            const auto name = system.getRequestorName(i);
            auto stem = std::string_view(name);
            if (stem.rfind("system.", 0) == 0)
                stem.remove_prefix(7);
            unsigned hart = stem.rfind("cpu0.", 0) == 0 ? 0 :
                stem.rfind("cpu1.", 0) == 0 ? 1 : UnknownHart;
            attribution.push_back({hart, stem.find(".walker") != stem.npos});
        }
        static constexpr std::array labels{
            "demand_data", "ptw", "spec_data", "spec_pte", "prefetch",
            "writeback_control", "instruction", "other"
        };
        static_assert(labels.size() == NumClasses);
        auto setup = [&](statistics::Vector &stat) {
            stat.init(3 * NumClasses).flags(statistics::nozero);
            for (unsigned hart = 0; hart < 3; ++hart) {
                for (unsigned kind = 0; kind < NumClasses; ++kind) {
                    stat.subname(hart * NumClasses + kind,
                        csprintf("%s_%s", hart == 0 ? "hart0" :
                            hart == 1 ? "hart1" : "unknown", labels[kind]));
                }
            }
        };
        for (auto *stat : {&trafficReqs, &trafficRequestBytes,
                &trafficResponsePayloadBytes, &trafficPortRejected})
            setup(*stat);
        // Leave the RAM-only counters unregistered in cache instances.
        if (memory) {
            setup(trafficReadBurstsIssued);
            setup(trafficReadBurstQueueTicks);
        } else {
            trafficReadBurstsIssued.init(1).flags(statistics::nozero);
            trafficReadBurstQueueTicks.init(1).flags(statistics::nozero);
        }
    }

    void request(PacketPtr pkt, bool accepted)
    {
        const auto i = index(pkt);
        if (!accepted) {
            ++trafficPortRejected[i];
            return;
        }
        ++trafficReqs[i];
        trafficRequestBytes[i] += pkt->getSize();
    }

    void response(PacketPtr pkt)
    {
        if (pkt->hasData() && !pkt->isError())
            trafficResponsePayloadBytes[index(pkt)] += pkt->getSize();
    }

    void readBurst(PacketPtr pkt, Tick queue_ticks)
    {
        const auto i = index(pkt);
        ++trafficReadBurstsIssued[i];
        trafficReadBurstQueueTicks[i] += queue_ticks;
    }

  private:
    enum Class { DemandData, Ptw, SpecData, SpecPte, Prefetch, Control,
                 Instruction, Other, NumClasses };
    static constexpr unsigned UnknownHart = 2;
    struct Attribution { unsigned hart; bool ptw; };
    std::vector<Attribution> attribution;

    unsigned index(PacketPtr pkt) const
    {
        const auto id = pkt->req->requestorId();
        const auto source = id < attribution.size() ? attribution[id] :
            Attribution{UnknownHart, false};
        const auto &req = *pkt->req;
        if (req.revelator)
            return source.hart * NumClasses +
                (req.revelator->isTable() ? SpecPte : SpecData);
        if (pkt->isEviction() || pkt->cmd == MemCmd::WriteClean ||
            req.isCacheMaintenance())
            return UnknownHart * NumClasses + Control;
        const auto kind =
            (req.ptwPrefetch || req.isPrefetch() || pkt->cmd.isPrefetch()) ?
                Prefetch :
            source.ptw ? Ptw : req.isInstFetch() ? Instruction :
            source.hart != UnknownHart ? DemandData : Other;
        return source.hart * NumClasses + kind;
    }

    statistics::Vector trafficReqs;
    statistics::Vector trafficRequestBytes;
    statistics::Vector trafficResponsePayloadBytes;
    statistics::Vector trafficPortRejected;
    statistics::Vector trafficReadBurstsIssued;
    statistics::Vector trafficReadBurstQueueTicks;
};

} // namespace gem5

#endif // __MEM_REVELATOR_TRAFFIC_HH__
