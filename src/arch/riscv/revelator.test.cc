// SPDX-License-Identifier: BSD-3-Clause
#include <gtest/gtest.h>

#include "arch/riscv/revelator.hh"

namespace gem5::RiscvISA
{

TEST(Revelator, LinuxCityHashVectors)
{
    // Golden hash values from REVELATOR_ABI_V1.md (Abseil 20260817.0).
    static constexpr struct {
        uint64_t key, id, secret;
        uint64_t hashes[6];
    } vectors[] = {
        { 0, 0, 0,
          { 0x06b61520a4800162ULL, 0xd8b976a7c6e21e04ULL,
            0xb0c4450ca4e4f842ULL, 0xf9053285511ef33bULL,
            0x023a6bd761b22d88ULL, 0x1af115367a14b0daULL } },
        { 0x10000000, 1, 2,
          { 0x5b4ef3d9f6cb63fdULL, 0x9b7d1453c8d0711aULL,
            0x32615fd6de46db91ULL, 0x43d30c7c5d60d28eULL,
            0x5b45eda87bbd3d5bULL, 0x3d3329acd7b2912fULL } },
        { 0x80000, 1, 2,
          { 0xe258a957ab5c7ffbULL, 0x0d16d7949ea22ad2ULL,
            0xcbd601717a3ed867ULL, 0x95758c2670dd129dULL,
            0x741f68dc9f110b4bULL, 0x6e28e0536a77bf45ULL } },
        { 0x80001, 1, 2,
          { 0x0e9a22ffb3225002ULL, 0x52d748d6fcab125fULL,
            0x29bbc853a00f32b8ULL, 0x9afbeccc76768380ULL,
            0x6c8e748804bdcd82ULL, 0x9943c720762f9dffULL } },
        { 0xfffffffff, 0x123456789abcdef0ULL, 0xfedcba9876543210ULL,
          { 0xa0888cfc71c78784ULL, 0xdff18462edf3afffULL,
            0x69f81059d3c96787ULL, 0x3263c4f20b134173ULL,
            0x9e43dd8a6ec4c74dULL, 0x9c517ef4010221e2ULL } },
        { 0x7ffffff, 0x123456789abcdef0ULL, 0xfedcba9876543210ULL,
          { 0x6672ceec955ab347ULL, 0x308558bf2437f9bfULL,
            0x26aae7943f162d18ULL, 0xbb7198a8ce893077ULL,
            0xa8c78813ffa9ebffULL, 0xf465cc8554d17cf9ULL } },
    };

    for (const auto &vector : vectors) {
        unsigned seed = 1;
        for (const uint64_t expected : vector.hashes) {
            EXPECT_EQ(revelatorHash(vector.key, vector.id, vector.secret, seed),
                      expected) << "key " << vector.key << ", seed " << seed;
            ++seed;
        }
    }
}

TEST(Revelator, Sv48CandidateGeometry)
{
    // Sv48 address vectors from REVELATOR_ABI_V1.md.
    static constexpr struct {
        Addr va;
        uint64_t id, secret, vpn;
        Addr data[3], pte;
    } vectors[] = {
        { 0x0000010000000000ULL, 1, 2, 0x10000000,
          { 0xb63fd000, 0x8711a000, 0xedb91000 }, 0xc7ffb000 },
        { 0x0000010000000fffULL, 1, 2, 0x10000000,
          { 0xb63fdfff, 0x8711afff, 0xedb91fff }, 0xc7ffb000 },
        { 0x00000100001fffffULL, 1, 2, 0x100001ff,
          { 0xa0345fff, 0xfe011fff, 0xcfcadfff }, 0xc7ffbff8 },
        { 0x0000010000200000ULL, 1, 2, 0x10000200,
          { 0xc7ef7000, 0xb2b89000, 0x86071000 }, 0xa5002000 },
        { 0xffff800000000000ULL, 0x123456789abcdef0ULL,
          0xfedcba9876543210ULL, 0x800000000,
          { 0xd3b20000, 0xf5d5b000, 0xf348e000 }, 0x809ba000 },
        { 0xffffffffffffffffULL, 0x123456789abcdef0ULL,
          0xfedcba9876543210ULL, 0xfffffffff,
          { 0xf8784fff, 0xbaffffff, 0x96787fff }, 0xab347ff8 },
    };
    constexpr uint64_t satp = (9ULL << 60) | 0x80000;
    RevelatorContext context;

    for (const auto &vector : vectors) {
        SCOPED_TRACE(vector.va);
        ASSERT_TRUE(context.commit(vector.id, vector.secret, satp, {}));
        EXPECT_EQ(RevelatorContext::vpn(vector.va), vector.vpn);
        EXPECT_EQ(RevelatorContext::key(vector.va, true), vector.vpn >> 9);

        const auto data = context.candidates(vector.va, false);
        for (unsigned i = 0; i < data.size(); ++i) {
            EXPECT_TRUE(data[i].valid);
            EXPECT_EQ(data[i].address, vector.data[i]);
            EXPECT_EQ(data[i].lineAddress, vector.data[i] & ~Addr(63));
        }

        const auto pte = context.candidates(vector.va, true);
        EXPECT_TRUE(pte[0].valid);
        EXPECT_EQ(pte[0].address, vector.pte);
        EXPECT_EQ(pte[0].lineAddress, vector.pte & ~Addr(63));
        EXPECT_FALSE(pte[1].valid);
        EXPECT_FALSE(pte[2].valid);
        EXPECT_EQ(context.candidate(vector.va, true, 1).address, vector.pte);
    }
}

TEST(Revelator, RefreshDoesNotReplaceBinding)
{
    constexpr uint64_t satp = (9ULL << 60) | (7ULL << 44) | 0x80000;
    RevelatorContext context;
    ASSERT_TRUE(context.commit(1, 2, satp, {4, 3, 2, 1}));
    const auto oldGeneration = context.generation;
    const auto oldAddress = context.candidate(0x4000, false, 1).address;
    ASSERT_TRUE(context.refresh({8, 6, 4, 2}));
    EXPECT_EQ(context.generation, oldGeneration);
    EXPECT_EQ(context.candidate(0x4000, false, 1).address, oldAddress);
    EXPECT_EQ(context.dataCounters[0], 8);

    context.disable();
    EXPECT_FALSE(context.refresh({9, 7, 5, 3}));
    EXPECT_FALSE(context.candidate(0x4000, false, 1).valid);
    ASSERT_TRUE(context.commit(2, 3, satp, {}));
    EXPECT_NE(context.generation, oldGeneration);
    EXPECT_FALSE(context.commit(2, 3, 8ULL << 60, {}));
    EXPECT_FALSE(context.candidate(0x4000, false, 1).valid);
}


namespace
{

constexpr uint64_t satpSv48 = (9ULL << 60) | (7ULL << 44) | 0x80000;

RevelatorContext
placementContext(uint64_t mmId,
                 const std::array<uint64_t, 4> &counters)
{
    RevelatorContext context;
    EXPECT_TRUE(context.commit(mmId, 2, satpSv48, counters));
    context.dataCounters = counters;
    return context;
}

} // anonymous namespace

TEST(RevelatorPlacement, IncompleteKeepsLastEstimateAndEqualityFails)
{
    RevelatorPlacementWindow window;
    auto context = placementContext(1, {0, 0, 0, 0});

    auto decision = window.observe(context, 64, 10);
    EXPECT_FALSE(decision.estimateValid);
    EXPECT_FALSE(decision.windowClosed);

    // Fallback is in the denominator; tier 2 is exactly at zero.
    context.dataCounters = {48, 8, 0, 8};
    decision = window.observe(context, 64, 10);
    EXPECT_TRUE(decision.estimateValid);
    EXPECT_TRUE(decision.windowClosed);
    EXPECT_EQ(decision.samples, 64U);
    EXPECT_TRUE(decision.delta == (std::array<uint64_t, 4>{48, 8, 0, 8}));
    EXPECT_TRUE(decision.mask == (std::array<bool, 3>{true, false, true}));

    // An empty publication preserves the last valid mask.
    decision = window.observe(context, 64, 10);
    EXPECT_FALSE(decision.windowClosed);
    EXPECT_TRUE(decision.estimateValid);
    EXPECT_TRUE(decision.mask == (std::array<bool, 3>{true, false, true}));

    // A partial next window still reports the previous closed estimate.
    context.dataCounters = {48, 8, 0, 16};
    decision = window.observe(context, 64, 10);
    EXPECT_FALSE(decision.windowClosed);
    EXPECT_TRUE(decision.estimateValid);
    EXPECT_TRUE(decision.mask == (std::array<bool, 3>{true, false, true}));

    // 8/80 is exactly 10 percent and must not pass a strict threshold.
    context.dataCounters = {48, 16, 0, 80};
    decision = window.observe(context, 64, 10);
    EXPECT_TRUE(decision.windowClosed);
    EXPECT_EQ(decision.samples, 80U);
    EXPECT_TRUE(decision.mask == (std::array<bool, 3>{false, false, true}));
}

TEST(RevelatorPlacement, RegressionAndRebindResetBothEndpoints)
{
    RevelatorPlacementWindow window;
    auto context = placementContext(1, {0, 0, 0, 0});
    ASSERT_FALSE(window.observe(context, 64, 10).estimateValid);
    context.dataCounters = {48, 8, 0, 8};
    ASSERT_TRUE(window.observe(context, 64, 10).estimateValid);

    context.dataCounters = {10, 4, 0, 4};
    auto decision = window.observe(context, 64, 10);
    EXPECT_TRUE(decision.regressed);
    EXPECT_FALSE(decision.estimateValid);
    EXPECT_FALSE(decision.windowClosed);

    context.dataCounters = {50, 16, 0, 16};
    decision = window.observe(context, 64, 10);
    EXPECT_TRUE(decision.windowClosed);
    EXPECT_TRUE(decision.estimateValid);

    // A new binding with the same mm is a new address-space epoch.
    RevelatorContext rebound;
    ASSERT_TRUE(rebound.commit(1, 2, satpSv48, {50, 16, 0, 16}));
    rebound.generation += 1;
    decision = window.observe(rebound, 64, 10);
    EXPECT_FALSE(decision.estimateValid);
    EXPECT_FALSE(decision.windowClosed);
}

TEST(RevelatorPlacement, LargeCountersDoNotOverflow)
{
    RevelatorPlacementWindow window;
    constexpr uint64_t base = (1ULL << 63) - 10;
    auto context = placementContext(9, {base, base, base, base});
    ASSERT_FALSE(window.observe(context, 64, 10).estimateValid);

    context.dataCounters = {base + 48, base + 8, base, base + 8};
    const auto decision = window.observe(context, 64, 10);
    EXPECT_TRUE(decision.windowClosed);
    EXPECT_EQ(decision.samples, 64U);
    EXPECT_TRUE(decision.mask == (std::array<bool, 3>{true, false, true}));
}

TEST(RevelatorAccuracy, EpochClosesOnlyAt256AndTestsEveryTier)
{
    auto context = placementContext(1, {});
    constexpr Addr va = 0x100000000000ULL;
    const auto candidates = context.candidates(va, false);
    ASSERT_TRUE(candidates[0].valid);
    RevelatorAccuracyWindow window;

    RevelatorAccuracyWindow::Decision decision;
    for (unsigned i = 0; i < 255; ++i) {
        decision = window.observe(context, va, candidates[0].address,
                                  64, 3);
        EXPECT_FALSE(decision.epochClosed);
    }
    EXPECT_EQ(decision.completed, 255U);
    EXPECT_TRUE(decision.matches == (std::array<uint64_t, 3>{255, 0, 0}));

    decision = window.observe(context, va, 0x80000000ULL, 64, 3);
    EXPECT_TRUE(decision.epochClosed);
    EXPECT_TRUE(decision.matches == (std::array<uint64_t, 3>{255, 0, 0}));
    EXPECT_TRUE(decision.mask == (std::array<bool, 3>{true, false, false}));

    // The 257th completion starts a fresh epoch and publishes nothing.
    decision = window.observe(context, va, candidates[1].address, 64, 3);
    EXPECT_FALSE(decision.epochClosed);
    EXPECT_EQ(decision.completed, 1U);
    EXPECT_TRUE(decision.matches == (std::array<uint64_t, 3>{0, 1, 0}));
}

TEST(RevelatorAccuracy, MatchingTierSurvivesAndExactThresholdPasses)
{
    auto context = placementContext(2, {});
    constexpr Addr va = 0x200000000000ULL;
    const auto candidates = context.candidates(va, false);
    RevelatorAccuracyWindow window;

    RevelatorAccuracyWindow::Decision decision;
    for (unsigned i = 0; i < 64; ++i)
        decision = window.observe(context, va, candidates[1].address, 64, 3);
    for (unsigned i = 64; i < 256; ++i)
        decision = window.observe(context, va, 0x80000000ULL, 64, 3);
    EXPECT_TRUE(decision.epochClosed);
    EXPECT_TRUE(decision.matches == (std::array<uint64_t, 3>{0, 64, 0}));
    EXPECT_TRUE(decision.mask == (std::array<bool, 3>{false, true, false}));

    // Exactly 64 matches is enough; 63 is not.
    RevelatorAccuracyWindow exact;
    for (unsigned i = 0; i < 63; ++i)
        decision = exact.observe(context, va, candidates[2].address, 64, 3);
    for (unsigned i = 63; i < 256; ++i)
        decision = exact.observe(context, va, 0x80000000ULL, 64, 3);
    EXPECT_TRUE(decision.epochClosed);
    EXPECT_TRUE(decision.mask == (std::array<bool, 3>{false, false, false}));

    RevelatorAccuracyWindow pass;
    for (unsigned i = 0; i < 64; ++i)
        decision = pass.observe(context, va, candidates[2].address, 64, 3);
    for (unsigned i = 64; i < 256; ++i)
        decision = pass.observe(context, va, 0x80000000ULL, 64, 3);
    EXPECT_TRUE(decision.epochClosed);
    EXPECT_TRUE(decision.matches == (std::array<uint64_t, 3>{0, 0, 64}));
    EXPECT_TRUE(decision.mask == (std::array<bool, 3>{false, false, true}));
}

TEST(RevelatorAccuracy, ContextChangeDiscardsPartialEpoch)
{
    auto context = placementContext(3, {});
    constexpr Addr va = 0x300000000000ULL;
    const auto candidates = context.candidates(va, false);
    RevelatorAccuracyWindow window;

    for (unsigned i = 0; i < 100; ++i)
        window.observe(context, va, candidates[0].address, 64, 3);
    ASSERT_FALSE(window.currentMask()[1]);

    RevelatorContext next;
    ASSERT_TRUE(next.commit(4, 2, satpSv48, {}));
    const auto nextCandidates = next.candidates(va, false);
    const auto decision = window.observe(next, va,
                                         nextCandidates[0].address, 64, 3);
    EXPECT_FALSE(decision.epochClosed);
    EXPECT_EQ(decision.completed, 1U);
    EXPECT_TRUE(decision.matches == (std::array<uint64_t, 3>{1, 0, 0}));
    EXPECT_TRUE(decision.mask == (std::array<bool, 3>{true, false, false}));
}

TEST(RevelatorBandwidth, BudgetStepsOncePerPeriodWithHysteresis)
{
    constexpr uint64_t capacity = 8;
    constexpr uint64_t cycles = 256;
    constexpr uint64_t idleBytes = 0;
    constexpr uint64_t fullBytes = capacity * cycles;
    constexpr uint64_t middleBytes = fullBytes / 2;

    auto decision = revelatorBandwidthStep(
        idleBytes, 0, 100, cycles, capacity, 40, 75, 3, 1);
    EXPECT_TRUE(decision.low);
    EXPECT_TRUE(decision.up);
    EXPECT_EQ(decision.budget, 2U);

    decision = revelatorBandwidthStep(
        idleBytes, 0, 100, cycles, capacity, 40, 75, 3, 2);
    EXPECT_EQ(decision.budget, 3U);
    decision = revelatorBandwidthStep(
        idleBytes, 0, 100, cycles, capacity, 40, 75, 3, 3);
    EXPECT_FALSE(decision.up);
    EXPECT_EQ(decision.budget, 3U);

    decision = revelatorBandwidthStep(
        fullBytes, 0, 100, cycles, capacity, 40, 75, 3, 3);
    EXPECT_TRUE(decision.high);
    EXPECT_TRUE(decision.down);
    EXPECT_EQ(decision.budget, 2U);

    decision = revelatorBandwidthStep(
        middleBytes, 0, 100, cycles, capacity, 40, 75, 3, 2);
    EXPECT_FALSE(decision.high);
    EXPECT_FALSE(decision.low);
    EXPECT_FALSE(decision.up);
    EXPECT_FALSE(decision.down);
    EXPECT_EQ(decision.budget, 2U);

    for (unsigned budget : {2U, 1U}) {
        decision = revelatorBandwidthStep(
            fullBytes, 0, 100, cycles, capacity, 40, 75, 3, budget);
        EXPECT_EQ(decision.budget, budget - 1);
    }
    decision = revelatorBandwidthStep(
        fullBytes, 0, 100, cycles, capacity, 40, 75, 3, 0);
    EXPECT_FALSE(decision.down);
    EXPECT_EQ(decision.budget, 0U);

    for (unsigned expected : {1U, 2U, 3U}) {
        decision = revelatorBandwidthStep(
            idleBytes, 0, 100, cycles, capacity, 40, 75, 3,
            expected - 1);
        EXPECT_TRUE(decision.up);
        EXPECT_EQ(decision.budget, expected);
    }
}

TEST(RevelatorBandwidth, QueueAndExactThresholds)
{
    constexpr uint64_t capacity = 8;
    constexpr uint64_t cycles = 256;
    constexpr uint64_t fullBytes = capacity * cycles;

    // Exact 75 percent of accepted bytes crosses high.
    auto decision = revelatorBandwidthStep(
        1536, 0, 100, cycles, capacity, 40, 75, 3, 2);
    EXPECT_TRUE(decision.high);
    decision = revelatorBandwidthStep(
        1535, 0, 100, cycles, capacity, 40, 75, 3, 2);
    EXPECT_FALSE(decision.high);

    // Exact 40 percent of accepted bytes is still low.
    decision = revelatorBandwidthStep(
        819, 0, 100, cycles, capacity, 40, 75, 3, 2);
    EXPECT_TRUE(decision.low);
    decision = revelatorBandwidthStep(
        820, 0, 100, cycles, capacity, 40, 75, 3, 2);
    EXPECT_FALSE(decision.low);

    // A full queue alone is high; a nearly empty queue does not hide a
    // saturated byte stream.
    decision = revelatorBandwidthStep(
        0, 75, 100, cycles, capacity, 40, 75, 3, 2);
    EXPECT_TRUE(decision.high);
    decision = revelatorBandwidthStep(
        0, 74, 100, cycles, capacity, 40, 75, 3, 2);
    EXPECT_FALSE(decision.high);

    // A zero-capacity queue is ignored.
    decision = revelatorBandwidthStep(
        0, 0, 0, cycles, capacity, 40, 75, 3, 2);
    EXPECT_TRUE(decision.low);
    EXPECT_EQ(decision.budget, 3U);

    // No elapsed time cannot advance or clear the controller.
    decision = revelatorBandwidthStep(
        fullBytes, 100, 100, 0, capacity, 40, 75, 3, 2);
    EXPECT_FALSE(decision.high);
    EXPECT_FALSE(decision.low);
    EXPECT_EQ(decision.budget, 2U);
}


TEST(RevelatorSelection, AscendingSeedIsNotAPrefix)
{
    const auto second = revelatorSelectData(
        {false, true, true}, 3, 1);
    EXPECT_TRUE(second.issue == (std::array<bool, 3>{false, true, false}));
    EXPECT_EQ(second.maskedTiers, 2U);
    EXPECT_EQ(second.planned, 1U);
    EXPECT_EQ(second.suppressedByPlacement, 1U);
    EXPECT_EQ(second.suppressedByBandwidth, 1U);

    const auto firstAndThird = revelatorSelectData(
        {true, false, true}, 3, 1);
    EXPECT_TRUE(firstAndThird.issue ==
                (std::array<bool, 3>{true, false, false}));
    const auto both = revelatorSelectData({true, false, true}, 3, 2);
    EXPECT_TRUE(both.issue == (std::array<bool, 3>{true, false, true}));
    EXPECT_EQ(both.planned, 2U);

    const auto none = revelatorSelectData({true, true, true}, 3, 0);
    EXPECT_TRUE(none.issue == (std::array<bool, 3>{false, false, false}));
    EXPECT_EQ(none.planned, 0U);
    EXPECT_EQ(none.suppressedByBandwidth, 3U);

    const auto prefix = revelatorSelectData({true, true, true}, 2, 3);
    EXPECT_TRUE(prefix.issue == (std::array<bool, 3>{true, true, false}));
    EXPECT_EQ(prefix.maskedTiers, 2U);
}


TEST(RevelatorAccuracy, TestsAllTiersButPublishesOnlyConfiguredPrefix)
{
    auto context = placementContext(5, {});
    constexpr Addr va = 0x500000000000ULL;
    const auto candidates = context.candidates(va, false);
    RevelatorAccuracyWindow window;
    RevelatorAccuracyWindow::Decision decision;
    for (unsigned i = 0; i < 64; ++i)
        decision = window.observe(context, va, candidates[1].address, 64, 1);
    for (unsigned i = 64; i < 256; ++i)
        decision = window.observe(context, va, 0x80000000ULL, 64, 1);
    EXPECT_TRUE(decision.epochClosed);
    EXPECT_TRUE(decision.matches == (std::array<uint64_t, 3>{0, 64, 0}));
    EXPECT_TRUE(decision.mask == (std::array<bool, 3>{false, false, false}));
}


TEST(RevelatorPlacement, WideDeltaSumIsNotAnEmptyWindow)
{
    RevelatorPlacementWindow window;
    constexpr uint64_t half = 1ULL << 63;
    auto context = placementContext(6, {0, 0, 0, 0});
    ASSERT_FALSE(window.observe(context, 64, 10).estimateValid);
    context.dataCounters = {0, half, half, 0};
    const auto decision = window.observe(context, 64, 10);
    EXPECT_TRUE(decision.windowClosed);
    EXPECT_FALSE(decision.empty);
    EXPECT_EQ(decision.samples, UINT64_MAX);
    EXPECT_TRUE(decision.mask == (std::array<bool, 3>{true, true, false}));
}

} // namespace gem5::RiscvISA
