// SPDX-License-Identifier: BSD-3-Clause
#ifndef __CPU_TESTERS_REVELATOR_CACHE_TEST_HH__
#define __CPU_TESTERS_REVELATOR_CACHE_TEST_HH__

#include "mem/cache/base.hh"
#include "mem/port.hh"
#include "params/RevelatorCacheTest.hh"
#include "sim/clocked_object.hh"

namespace gem5
{
class RevelatorCacheTest : public ClockedObject
{
    class TestPort : public RequestPort
    {
        RevelatorCacheTest &test;
      public:
        TestPort(const std::string &name, RevelatorCacheTest &test)
            : RequestPort(name), test(test) {}
        bool recvTimingResp(PacketPtr pkt) override;
        void recvReqRetry() override;
        void recvTimingSnoopReq(PacketPtr pkt) override;
        bool isSnooping() const override { return true; }
    } port0, port1;
    BaseCache &cache;
    RequestorID requestor;
    const bool activeDrain;
    std::shared_ptr<RevelatorEpoch> epoch;
    std::shared_ptr<RevelatorSpeculation> token, preserved;
    unsigned phase = 0;
    bool outstanding = false;
    PacketPtr retry = nullptr;
    TestPort *retryPort = nullptr;
    EventFunctionWrapper stepEvent{[this] { step(); }, name() + ".step"};
    void step();
    void send(TestPort &port, Addr addr, bool prediction = false,
              bool write = false,
              std::shared_ptr<RevelatorSpeculation> authority = nullptr);
    void response(PacketPtr pkt);
    DrainState drain() override;
  public:
    using Params = RevelatorCacheTestParams;
    explicit RevelatorCacheTest(const Params &p);
    Port &getPort(const std::string &name, PortID id = InvalidPortID) override;
    void startup() override;
};
}
#endif
