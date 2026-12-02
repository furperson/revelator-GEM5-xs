/*
 * Revelator ABI v1 (Linux revelator-ver1-7.3.5).
 * Revelator's guest-visible context and fixed-width hash contract.  The
 * context is committed by the RISC-V ISA CSR path and is read by the page
 * table walker through revelatorGetContext().
 */
#ifndef __ARCH_RISCV_REVELATOR_HH__
#define __ARCH_RISCV_REVELATOR_HH__

#include <array>
#include <cstdint>

#include "base/types.hh"

namespace gem5
{

class ThreadContext;

namespace RiscvISA
{

constexpr unsigned RevelatorAbiVersion = 1;
constexpr unsigned RevelatorPageShift = 12;
constexpr unsigned RevelatorLineSize = 64;
constexpr Addr RevelatorRamBase = 0x80000000ULL;
constexpr Addr RevelatorRamEnd = 0x100000000ULL;
constexpr uint64_t RevelatorPageMask = (1ULL << RevelatorPageShift) - 1;
constexpr uint64_t RevelatorVaMask = (1ULL << 48) - 1;

enum class RevelatorCommand : uint64_t
{
    Disable = 0,
    Bind = 1,
    Refresh = 2,
};

/** A physical candidate generated without consulting the page table. */
struct RevelatorCandidate
{
    bool valid = false;
    bool table = false;
    uint64_t seed = 0;
    uint64_t ppn = 0;
    Addr address = 0;
    Addr lineAddress = 0;
};

/**
 * Snapshot of the committed per-hart context.  CSR writes are staged in the
 * guest-visible registers. BIND publishes the address identity and counters;
 * REFRESH publishes only counters, without changing the binding generation.
 * Copy the context when opening a walk, then use candidates() from
 * that immutable snapshot.  `secret` is intentionally absent from any debug
 * or trace formatting in the implementation.
 */
struct RevelatorContext
{
    bool valid = false;
    uint64_t mmId = 0;
    uint64_t secret = 0;
    uint64_t satp = 0;
    uint64_t generation = 0;
    // Cumulative data placement counts: fallback, tier 1, tier 2, tier 3.
    std::array<uint64_t, 4> dataCounters{};

    void clear();
    bool canBind() const;
    bool commit(uint64_t id, uint64_t secret,
                uint64_t rootSatp, const std::array<uint64_t, 4> &counters);
    void disable();
    bool refresh(const std::array<uint64_t, 4> &counters);

    /** Return the Sv48 VPN used by Linux for this virtual address. */
    static uint64_t vpn(Addr va)
    {
        return ((static_cast<uint64_t>(va) & RevelatorVaMask) >>
                RevelatorPageShift);
    }

    /** Return VPN for data or VPN >> 9 for a last-level page table. */
    static uint64_t key(Addr va, bool table)
    {
        const uint64_t value = vpn(va);
        return table ? value >> 9 : value;
    }

    RevelatorCandidate candidate(Addr va, bool table, uint64_t seed,
                                 Addr ramBase = RevelatorRamBase,
                                 Addr ramEnd = RevelatorRamEnd,
                                 unsigned lineSize = RevelatorLineSize) const;

    // Last-level PTE: slot 0 only. Data: slots 0..2 in seed order.
    std::array<RevelatorCandidate, 3> candidates(
            Addr va, bool table, Addr ramBase = RevelatorRamBase,
            Addr ramEnd = RevelatorRamEnd,
            unsigned lineSize = RevelatorLineSize) const;
};

/** Linux's fixed 24-byte CityHash64WithSeed specialization. */
uint64_t revelatorHashBase(uint64_t x, uint64_t id, uint64_t secret);
uint64_t revelatorHashSeed(uint64_t base, uint64_t seed);
uint64_t revelatorHash(uint64_t x, uint64_t id, uint64_t secret,
                       uint64_t seed);
uint64_t revelatorPpn(uint64_t hash, Addr ramBase = RevelatorRamBase,
                      Addr ramEnd = RevelatorRamEnd);

/**
 * Read the active committed context associated with this hart.  This is a
 * snapshot operation: it returns false and clears `out` when disabled, after
 * reset, or when the current SATP/virtualization mode is unsupported.
 * The result is a per-hart snapshot, not a reference into mutable ISA state.
 */
bool revelatorGetContext(const ThreadContext *tc, RevelatorContext &out);

} // namespace RiscvISA
} // namespace gem5

#endif // __ARCH_RISCV_REVELATOR_HH__
