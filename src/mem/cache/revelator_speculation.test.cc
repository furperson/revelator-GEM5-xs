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
    auto epoch = std::make_shared<RevelatorEpoch>();
    RevelatorSpeculation pending(epoch, epoch->value());
    RevelatorSpeculation confirmed(epoch, epoch->value(), 21, true);
    confirmed.resolve(true);
    ASSERT_EQ(confirmed.state(), State::Confirmed);
    ASSERT_EQ(pending.state(), State::Pending);
    EXPECT_EQ(confirmed.walkId(), 21);
    EXPECT_TRUE(confirmed.isTable());

    epoch->advance();
    pending.resolve(true);
    EXPECT_EQ(pending.state(), State::Canceled);
    EXPECT_EQ(confirmed.state(), State::Canceled);
    EXPECT_EQ(RevelatorSpeculation(epoch, epoch->value()).state(), State::Pending);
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

TEST(RevelatorSpeculationTest, RevokeNotifiesOnceAndUnsubscribeDetaches)
{
    unsigned notifications = 0;
    RevelatorSpeculation token;
    token.subscribe(&notifications, [](void *owner) {
        ++*static_cast<unsigned *>(owner);
    });
    token.resolve(true);
    token.revoke();
    token.revoke();
    EXPECT_EQ(notifications, 1);
    token.unsubscribe();
}

TEST(RevelatorSpeculationTest, EpochNotifiesConfirmedOwnerAfterJournalRelease)
{
    auto epoch = std::make_shared<RevelatorEpoch>();
    auto token = std::make_shared<RevelatorSpeculation>(epoch, epoch->value());
    unsigned notifications = 0;
    token->subscribe(&notifications, [](void *owner) {
        ++*static_cast<unsigned *>(owner);
    });
    token->resolve(true);
    epoch->advance();
    EXPECT_EQ(token->state(), State::Canceled);
    EXPECT_EQ(notifications, 1);
    token->unsubscribe();
    token.reset();
    epoch->advance();
    EXPECT_EQ(notifications, 1);
}

} // anonymous namespace
} // namespace gem5
