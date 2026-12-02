// SPDX-License-Identifier: BSD-3-Clause
#include <gtest/gtest.h>

#include "arch/riscv/revelator.hh"

namespace gem5::RiscvISA
{

TEST(Revelator, LinuxCityHashVectors)
{
    // Independent Abseil CityHash64WithSeed results from Linux ver1 KUnit.
    const uint64_t base = revelatorHashBase(0x10000000, 1, 2);
    EXPECT_EQ(revelatorHashSeed(base, 1), 0x5b4ef3d9f6cb63fdULL);
    EXPECT_EQ(revelatorHashSeed(base, 2), 0x9b7d1453c8d0711aULL);
    EXPECT_EQ(revelatorHashSeed(base, 3), 0x32615fd6de46db91ULL);
    EXPECT_EQ(revelatorHash(0, 0, 0, 1), 0x06b61520a4800162ULL);
}

TEST(Revelator, Sv48CandidateGeometry)
{
    constexpr Addr base = 1ULL << 40;
    constexpr uint64_t satp = 9ULL << 60;
    RevelatorContext context;
    ASSERT_TRUE(context.commit(1, 2, satp, {}));

    const auto data = context.candidates(base + 4095, false);
    EXPECT_EQ(data[0].address, 0xb63fdfffULL);
    EXPECT_EQ(data[0].lineAddress, 0xb63fdfc0ULL);
    EXPECT_EQ(data[1].address, 0x8711afffULL);
    EXPECT_EQ(data[2].address, 0xedb91fffULL);

    EXPECT_EQ(context.candidate(base, true, 1).address, 0xc7ffb000ULL);
    const auto last = context.candidates(base + (2 << 20) - 1, true);
    EXPECT_EQ(last[0].address, 0xc7ffbff8ULL);
    EXPECT_EQ(last[0].lineAddress, 0xc7ffbfc0ULL);
    EXPECT_FALSE(last[1].valid);
    EXPECT_EQ(context.candidate(base + (2 << 20), true, 1).address,
              0xa5002000ULL);

    ASSERT_TRUE(context.commit(0x123456789abcdef0ULL, 0xfedcba9876543210ULL,
                               satp, {}));
    EXPECT_EQ(context.candidate(~Addr(0), false, 1).address, 0xf8784fffULL);
    EXPECT_EQ(context.candidate(~Addr(0), true, 1).address, 0xab347ff8ULL);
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

} // namespace gem5::RiscvISA
