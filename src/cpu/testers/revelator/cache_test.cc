// SPDX-License-Identifier: BSD-3-Clause
#include "cpu/testers/revelator/cache_test.hh"

#include "base/logging.hh"
#include "base/trace.hh"
#include "debug/RevelatorTiming.hh"
#include "mem/packet_access.hh"
#include "sim/sim_exit.hh"
#include "sim/system.hh"

namespace gem5
{
RevelatorCacheTest::RevelatorCacheTest(const Params &p)
    : ClockedObject(p), port0(name() + ".port0", *this),
      port1(name() + ".port1", *this), cache(*p.cache),
      requestor(p.system->getRequestorId(this)), activeDrain(p.active_drain),
      epoch(std::make_shared<RevelatorEpoch>())
{}

Port &
RevelatorCacheTest::getPort(const std::string &name, PortID id)
{
    if (name == "port0") return port0;
    if (name == "port1") return port1;
    return ClockedObject::getPort(name, id);
}

void
RevelatorCacheTest::startup()
{
    schedule(stepEvent, clockEdge(Cycles(1)));
}

void
RevelatorCacheTest::send(TestPort &port, Addr addr, bool prediction, bool write,
                        std::shared_ptr<RevelatorSpeculation> authority)
{
    assert(!outstanding && !retry);
    auto req = std::make_shared<Request>(addr, prediction ? 64 : 8,
                                         Request::PHYSICAL, requestor);
    if (prediction) {
        token = std::make_shared<RevelatorSpeculation>(
            epoch, epoch->value(), phase + 1, false);
        req->revelator = token;
    }
    req->revelatorUse = std::move(authority);
    auto pkt = new Packet(req, write ? MemCmd::WriteReq : MemCmd::ReadReq);
    pkt->allocate();
    if (write) pkt->setLE<uint64_t>(0x12345678);
    outstanding = true;
    if (!port.sendTimingReq(pkt)) {
        retry = pkt;
        retryPort = &port;
    }
}

void
RevelatorCacheTest::step()
{
    switch (phase) {
      case 0:
        send(port0, 0x80010000, true);
        if (activeDrain)
            exitSimLoop("REVELATOR_CACHE_ACTIVE", 0,
                        clockEdge(Cycles(20)));
        break;
      case 1:
        DPRINTF(RevelatorTiming, "test_revoke id=%llu\n", token->walkId());
        token->revoke();
        ++phase;
        schedule(stepEvent, clockEdge(Cycles(100)));
        break;
      case 2:
        panic_if(!cache.revelatorStateEmpty(), "Resident revoke did not reap");
        send(port0, 0x80020000, true);
        break;
      case 3:
        token->resolve(true);
        DPRINTF(RevelatorTiming, "test_epoch id=%llu\n", token->walkId());
        epoch->advance();
        ++phase;
        schedule(stepEvent, clockEdge(Cycles(100)));
        break;
      case 4:
        panic_if(!cache.revelatorStateEmpty(), "Epoch revoke did not reap");
        send(port0, 0x80030000, true);
        break;
      case 5:
        preserved = token;
        send(port0, 0x80040000, true);
        break;
      case 6:
        token->resolve(true);
        send(port1, 0x80030000, false, true);
        break;
      case 7:
        panic_if(preserved->state() != RevelatorSpeculation::State::Canceled,
                 "Remote coherent write did not revoke resident owner");
        panic_if(token->state() != RevelatorSpeculation::State::Confirmed,
                 "Remote coherent write revoked a different owner");
        send(port0, 0x80030000, false, false, preserved);
        break;
      case 8:
        send(port0, 0x80040000, false, false, token);
        break;
      case 9:
        panic_if(!cache.revelatorStateEmpty(), "Consumed owner retained a slot");
        exitSimLoop("REVELATOR_CACHE_OK");
        break;
      default: panic("Unexpected test phase");
    }
}

void
RevelatorCacheTest::response(PacketPtr pkt)
{
    panic_if(!outstanding || (pkt->isError() && !activeDrain),
             "Unexpected cache response");
    if (phase == 0 || phase == 2 || phase == 4 || phase == 5) {
        if (!activeDrain)
            panic_if(pkt->cmd != MemCmd::UpgradeResp,
                     "Prediction did not fill an isolated slot");
    } else if (phase == 7) {
        panic_if(pkt->getLE<uint64_t>() != 0x12345678, "Stale coherent value");
    } else if (phase == 8) {
        panic_if(pkt->getLE<uint64_t>() != 0, "Unrelated owner data corrupted");
    }
    delete pkt;
    outstanding = false;
    if (activeDrain) {
        if (drainState() == DrainState::Draining)
            signalDrainDone();
        return;
    }
    ++phase;
    schedule(stepEvent, clockEdge(Cycles(100)));
}

DrainState
RevelatorCacheTest::drain()
{
    if (token) token->revoke();
    return outstanding ? DrainState::Draining : DrainState::Drained;
}

bool
RevelatorCacheTest::TestPort::recvTimingResp(PacketPtr pkt)
{
    test.response(pkt);
    return true;
}

void
RevelatorCacheTest::TestPort::recvReqRetry()
{
    assert(test.retry && test.retryPort == this);
    if (sendTimingReq(test.retry)) test.retry = nullptr;
}

void
RevelatorCacheTest::TestPort::recvTimingSnoopReq(PacketPtr pkt)
{
    // The requestor has no cache: all coherence state lives in the real L2.
}
}
