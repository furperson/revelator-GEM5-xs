#ifndef __ARCH_RISCV_PMP_REVELATOR_HH__
#define __ARCH_RISCV_PMP_REVELATOR_HH__

#include <limits>

#include "base/types.hh"

namespace gem5::RiscvISA::detail
{

// Decode from the raw registers, not the legacy AddrRanges (which do not
// consistently use the exclusive upper bound required by AddrRange).
template<class Table>
bool
allowRevelatorPmpRead(const Table &table, Addr line, unsigned size,
                     bool machine_mode)
{
    constexpr Addr Max = std::numeric_limits<Addr>::max();
    if (!size || size > Max - line)
        return false;
    const Addr end = line + size;
    Addr previous = 0;
    bool active = false;
    for (const auto &entry : table) {
        const Addr raw = entry.rawAddr;
        const Addr lower = previous;
        previous = raw;
        const unsigned a = (entry.pmpCfg >> 3) & 3;
        if (a == 0)
            continue;
        active = true;

        Addr lo, hi;
        if (a == 1) { // TOR
            if (lower > Max / 4 || raw > Max / 4)
                return false;
            lo = lower * 4;
            hi = raw * 4;
        } else if (a == 2) { // NA4
            if (raw > Max / 4)
                return false;
            lo = raw * 4;
            hi = lo > Max - 4 ? Max : lo + 4;
        } else { // NAPOT
            // Fill through the first zero bit to get the encoded span.
            const Addr mask = raw == Max ? Max : (raw ^ (raw + 1));
            const Addr base = raw & ~mask;
            if (base > Max / 4)
                return false;
            lo = base * 4;
            hi = mask >= (Max - lo) / 4 ? Max : lo + (mask + 1) * 4;
        }

        if (lo >= hi || end <= lo || line >= hi)
            continue;
        if (line < lo || end > hi)
            return false;
        constexpr unsigned Read = 1 << 0;
        constexpr unsigned Lock = 1 << 7;
        return (machine_mode && !(entry.pmpCfg & Lock)) ||
               (entry.pmpCfg & Read);
    }
    return machine_mode || !active;
}

} // namespace gem5::RiscvISA::detail

#endif // __ARCH_RISCV_PMP_REVELATOR_HH__
