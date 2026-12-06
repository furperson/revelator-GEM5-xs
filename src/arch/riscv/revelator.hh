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

/**
 * Placement window built from two coherent Linux counter snapshots.  BIND
 * installs both endpoints and clears the estimate; REFRESH moves only the
 * latest endpoint.  A closed window is at least `windowSize` successful
 * data allocations, with fallback in the denominator and PTE/attempts
 * excluded.  Counter regressions, a new mm, or a new binding reset both
 * endpoints instead of mixing address spaces.
 */
class RevelatorPlacementWindow
{
  public:
    struct Decision
    {
        bool estimateValid = false;
        bool windowClosed = false;
        bool empty = false;
        bool regressed = false;
        uint64_t samples = 0;
        std::array<uint64_t, 4> delta{};
        std::array<bool, 3> mask{};
    };

    void reset();
    Decision observe(const RevelatorContext &context, uint64_t windowSize,
                     unsigned thresholdPercent);

  private:
    bool bound = false;
    uint64_t mmId = 0;
    uint64_t generation = 0;
    uint64_t satp = 0;
    std::array<uint64_t, 4> base{};
    std::array<uint64_t, 4> latest{};
    bool estimateValid = false;
    std::array<bool, 3> mask{};

    void bind(const RevelatorContext &context);
};

/**
 * Accuracy-only control window.  Each completed authoritative data walk
 * tests all configured data tiers, including tiers that were not issued.
 * An epoch is exactly 256 such completions; a tier survives when its line
 * matches at least `minMatches` times.  PTE candidates never enter this
 * window, and the window never adapts to bandwidth.
 */
class RevelatorAccuracyWindow
{
  public:
    static constexpr uint64_t EpochSize = 256;

    struct Decision
    {
        bool epochClosed = false;
        uint64_t completed = 0;
        uint64_t epoch = 0;
        std::array<uint64_t, 3> matches{};
        std::array<bool, 3> mask{};
    };

    void reset();
    Decision observe(const RevelatorContext &context, Addr va, Addr actualPa,
                     unsigned minMatches, unsigned tiers,
                     Addr ramBase = RevelatorRamBase,
                     Addr ramEnd = RevelatorRamEnd,
                     unsigned lineSize = RevelatorLineSize);

    const std::array<bool, 3> &currentMask() const { return mask; }

  private:
    bool bound = false;
    uint64_t mmId = 0;
    uint64_t generation = 0;
    uint64_t satp = 0;
    uint64_t completed = 0;
    uint64_t epoch = 0;
    std::array<uint64_t, 3> matches{};
    // Tier 1 is the conservative start before the first closed epoch.
    std::array<bool, 3> mask{{true, false, false}};

    void bind(const RevelatorContext &context);
};

/**
 * One step of the shared bandwidth controller.  `bytes` is accepted at the
 * memory controllers during `elapsedCycles`; `queueEntries` is the current
 * controller queue occupancy.  The utilization is the larger of byte rate
 * over the configured capacity and queue occupancy, so one transaction is
 * never counted twice.  A full period changes the budget by at most one
 * step; the band between lowPercent and highPercent is the hysteresis zone.
 */
struct RevelatorBandwidthDecision
{
    unsigned budget = 0;
    double utilization = 0.0;
    bool high = false;
    bool low = false;
    bool up = false;
    bool down = false;
};

RevelatorBandwidthDecision revelatorBandwidthStep(
    uint64_t bytes, uint64_t queueEntries, uint64_t queueCapacity,
    uint64_t elapsedCycles, uint64_t capacityBytesPerCycle,
    unsigned lowPercent, unsigned highPercent, unsigned maxDegree,
    unsigned budget);

/** Result of the strict-mask, ascending-seed data selection. */
struct RevelatorSelection
{
    std::array<bool, 3> issue{};
    unsigned maskedTiers = 0;
    unsigned planned = 0;
    unsigned suppressedByPlacement = 0;
    unsigned suppressedByBandwidth = 0;
};

/**
 * Select at most `budget` tiers from `mask` in ascending seed order.  The
 * selected set is not a prefix of 1..D: with mask {2,3} and budget 1 the
 * result is tier 2 only.
 */
RevelatorSelection revelatorSelectData(const std::array<bool, 3> &mask,
                                       unsigned tiers, unsigned budget);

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
