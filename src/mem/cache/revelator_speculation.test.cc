// SPDX-License-Identifier: BSD-3-Clause
#include "mem/revelator_speculation.hh"

#include <gtest/gtest.h>

#include <cstdint>
#include <memory>

namespace gem5
{
namespace
{

using State = RevelatorSpeculation::State;

TEST(RevelatorSpeculationTest, EpochRevokesPendingAndConfirmed)
{
    auto epoch = std::make_shared<uint64_t>(7);
    RevelatorSpeculation pending(epoch, *epoch);
    RevelatorSpeculation confirmed(epoch, *epoch, 21, true);
    confirmed.resolve(true);
    ASSERT_EQ(confirmed.state(), State::Confirmed);
    ASSERT_EQ(pending.state(), State::Pending);
    EXPECT_EQ(confirmed.walkId(), 21);
    EXPECT_TRUE(confirmed.isTable());

    ++*epoch;
    pending.resolve(true);
    EXPECT_EQ(pending.state(), State::Canceled);
    EXPECT_EQ(confirmed.state(), State::Canceled);
    EXPECT_EQ(RevelatorSpeculation(epoch, *epoch).state(), State::Pending);
}

TEST(RevelatorSpeculationTest, RevocationIsTerminal)
{
    RevelatorSpeculation canceled;
    canceled.resolve(false);
    canceled.resolve(true);
    EXPECT_EQ(canceled.state(), State::Canceled);

    RevelatorSpeculation confirmed;
    confirmed.resolve(true);
    confirmed.resolve(false);
    ASSERT_EQ(confirmed.state(), State::Confirmed);
    confirmed.revoke();
    confirmed.resolve(true);
    EXPECT_EQ(confirmed.state(), State::Canceled);
}

} // anonymous namespace
} // namespace gem5
