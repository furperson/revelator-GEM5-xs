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

} // namespace gem5::RiscvISA
