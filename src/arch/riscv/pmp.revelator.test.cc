#include <array>
#include <limits>

#include <gtest/gtest.h>

#include "arch/riscv/pmp.revelator.hh"

namespace gem5::RiscvISA::detail
{
namespace
{

struct Rule
{
    Addr rawAddr;
    unsigned pmpCfg;
};

constexpr unsigned Read = 1;
constexpr unsigned Lock = 1 << 7;
constexpr unsigned Tor = 1 << 3;
constexpr unsigned Na4 = 2 << 3;
constexpr unsigned Napot = 3 << 3;
constexpr Addr Line = 0x8000;
constexpr unsigned Size = 64;
constexpr Rule FullLine{(Line >> 2) | ((Size >> 3) - 1), Napot | Read};

TEST(RevelatorPmp, EarlierInteriorMatchPreemptsCoveringRule)
{
    for (unsigned perm : {0U, Read}) {
        const std::array rules{Rule{(Line + 32) >> 2, Na4 | perm}, FullLine};
        EXPECT_FALSE(allowRevelatorPmpRead(rules, Line, Size, false));
        EXPECT_FALSE(allowRevelatorPmpRead(rules, Line, Size, true));
    }
    const std::array reversed{FullLine, Rule{(Line + 32) >> 2, Na4}};
    EXPECT_TRUE(allowRevelatorPmpRead(reversed, Line, Size, false));
}

TEST(RevelatorPmp, ExclusiveTorBoundaryUsesPreviousOffAddress)
{
    const std::array rules{Rule{Line >> 2, 0},
                           Rule{(Line + Size) >> 2, Tor | Read}};
    EXPECT_TRUE(allowRevelatorPmpRead(rules, Line, Size, false));
    EXPECT_FALSE(allowRevelatorPmpRead(rules, Line - 1, Size, false));
    EXPECT_FALSE(allowRevelatorPmpRead(rules, Line + 1, Size, false));
    EXPECT_FALSE(allowRevelatorPmpRead(rules, Line + Size, Size, false));
}

TEST(RevelatorPmp, FullMatchPermissionsAndNoActiveRules)
{
    const std::array rules{Rule{FullLine.rawAddr, Napot | Lock}, FullLine};
    EXPECT_FALSE(allowRevelatorPmpRead(rules, Line, Size, false));
    EXPECT_FALSE(allowRevelatorPmpRead(rules, Line, Size, true));
    EXPECT_TRUE(allowRevelatorPmpRead(rules, Line + Size, Size, true));
    const std::array inactive{Rule{FullLine.rawAddr, 0}};
    EXPECT_TRUE(allowRevelatorPmpRead(inactive, Line, Size, false));
}

TEST(RevelatorPmp, WrapAndEmptyRangeFailClosed)
{
    constexpr Addr Max = std::numeric_limits<Addr>::max();
    const std::array allMemory{Rule{Max, Napot | Read}};
    EXPECT_TRUE(allowRevelatorPmpRead(allMemory, Line, Size, false));
    EXPECT_FALSE(allowRevelatorPmpRead(allMemory, Line, 0, false));
    EXPECT_FALSE(allowRevelatorPmpRead(allMemory, Max - 31, Size, true));
}

} // anonymous namespace
} // namespace gem5::RiscvISA::detail
