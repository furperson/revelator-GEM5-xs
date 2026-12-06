/*
 * Copyright (c) 2011 Google, Inc.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 *
 * CityHash64WithSeed's fixed 24-byte specialization, as used in Linux
 * mm/revelator_hash.h on revelator-ver1-7.3.5.
 */

#include "arch/riscv/revelator.hh"

#include <algorithm>

#include "arch/riscv/regs/misc.hh"

namespace gem5
{
namespace RiscvISA
{

namespace
{

inline uint64_t
ror64(uint64_t value, unsigned shift)
{
    return (value >> shift) | (value << (64 - shift));
}

inline bool
validRamRange(Addr ramBase, Addr ramEnd)
{
    return ramEnd > ramBase &&
           (ramBase & RevelatorPageMask) == 0 &&
           (ramEnd & RevelatorPageMask) == 0;
}

bool
validGeometry(Addr ramBase, Addr ramEnd, unsigned lineSize)
{
    return validRamRange(ramBase, ramEnd) && lineSize != 0 &&
           lineSize <= (1U << RevelatorPageShift) &&
           (lineSize & (lineSize - 1)) == 0;
}

uint64_t
mapPpn(uint64_t hash, Addr ramBase, Addr ramEnd)
{
    const uint64_t pageCount = (ramEnd - ramBase) >> RevelatorPageShift;
    return (ramBase >> RevelatorPageShift) + hash % pageCount;
}

RevelatorCandidate
makeCandidate(Addr va, bool table, uint64_t seed, uint64_t hashBase,
              Addr ramBase, Addr ramEnd, unsigned lineSize)
{
    const uint64_t ppn =
        mapPpn(revelatorHashSeed(hashBase, seed), ramBase, ramEnd);
    const Addr offset = table ? (RevelatorContext::vpn(va) & 0x1ff) << 3
                              : va & RevelatorPageMask;
    const Addr address = (ppn << RevelatorPageShift) | offset;
    return {true, table, seed, ppn, address,
            address & ~(static_cast<Addr>(lineSize) - 1)};
}

uint64_t
hashLen16(uint64_t u, uint64_t v, uint64_t mul)
{
    uint64_t a = (u ^ v) * mul;
    a ^= a >> 47;
    uint64_t b = (v ^ a) * mul;
    b ^= b >> 47;
    return b * mul;
}

} // anonymous namespace

uint64_t
revelatorHashBase(uint64_t x, uint64_t id, uint64_t secret)
{
    constexpr uint64_t k1 = 0xb492b66fbe98f273ULL;
    constexpr uint64_t k2 = 0x9ae16a3b2f90404fULL;
    constexpr uint64_t mul = k2 + 2 * 24;
    // Fetch64 of LE64(x) || LE64(id) || LE64(secret), without a buffer.
    const uint64_t a = x * k1;
    const uint64_t c = secret * mul;
    const uint64_t d = id * k2;

    return hashLen16(ror64(a + id, 43) + ror64(c, 30) + d,
                     a + ror64(id + k2, 18) + c, mul) - k2;
}

uint64_t
revelatorHashSeed(uint64_t base, uint64_t seed)
{
    return hashLen16(base, seed, 0x9ddfea08eb382d69ULL);
}

uint64_t
revelatorHash(uint64_t x, uint64_t id, uint64_t secret, uint64_t seed)
{
    return revelatorHashSeed(revelatorHashBase(x, id, secret), seed);
}

uint64_t
revelatorPpn(uint64_t hash, Addr ramBase, Addr ramEnd)
{
    return validRamRange(ramBase, ramEnd) ? mapPpn(hash, ramBase, ramEnd) : 0;
}

void
RevelatorContext::clear()
{
    *this = {};
}

bool
RevelatorContext::canBind() const
{
    return mmId != 0 &&
           (satp >> NEMU_SATP_RIGHT_OFFSET) == NEMU_SATP_SV48;
}

bool
RevelatorContext::commit(uint64_t id, uint64_t key, uint64_t rootSatp,
                         const std::array<uint64_t, 4> &counters)
{
    RevelatorContext next;
    next.mmId = id;
    next.secret = key;
    next.satp = rootSatp;
    next.dataCounters = counters;
    next.generation = generation == UINT64_MAX ? 1 : generation + 1;
    if (!next.canBind()) {
        disable();
        return false;
    }
    next.valid = true;
    *this = next;
    return true;
}

void
RevelatorContext::disable()
{
    const uint64_t previousGeneration = generation;
    clear();
    generation = previousGeneration;
}

bool
RevelatorContext::refresh(const std::array<uint64_t, 4> &counters)
{
    if (!valid)
        return false;
    dataCounters = counters;
    return true;
}

RevelatorCandidate
RevelatorContext::candidate(Addr va, bool table, uint64_t seed,
                            Addr ramBase, Addr ramEnd, unsigned lineSize) const
{
    if (!valid || seed == 0 || seed > (table ? 1 : 3) ||
        !validGeometry(ramBase, ramEnd, lineSize)) {
        return {};
    }

    return makeCandidate(va, table, seed,
                         revelatorHashBase(key(va, table), mmId, secret),
                         ramBase, ramEnd, lineSize);
}

std::array<RevelatorCandidate, 3>
RevelatorContext::candidates(Addr va, bool table, Addr ramBase,
                             Addr ramEnd, unsigned lineSize) const
{
    std::array<RevelatorCandidate, 3> result{};
    if (!valid || !validGeometry(ramBase, ramEnd, lineSize))
        return result;

    const uint64_t base = revelatorHashBase(key(va, table), mmId, secret);
    for (unsigned i = 0, count = table ? 1 : result.size(); i < count; ++i) {
        result[i] = makeCandidate(va, table, i + 1, base,
                                  ramBase, ramEnd, lineSize);
    }
    return result;
}

void
RevelatorPlacementWindow::reset()
{
    *this = {};
}

void
RevelatorPlacementWindow::bind(const RevelatorContext &context)
{
    bound = true;
    mmId = context.mmId;
    generation = context.generation;
    satp = context.satp;
    base = context.dataCounters;
    latest = context.dataCounters;
    estimateValid = false;
    mask = {};
}

RevelatorPlacementWindow::Decision
RevelatorPlacementWindow::observe(const RevelatorContext &context,
                                  uint64_t windowSize,
                                  unsigned thresholdPercent)
{
    Decision out;
    if (!context.valid) {
        reset();
        return out;
    }

    if (!bound || context.mmId != mmId ||
        context.generation != generation || context.satp != satp) {
        bind(context);
        return out;
    }

    const auto &now = context.dataCounters;
    for (unsigned i = 0; i < now.size(); ++i) {
        if (now[i] < latest[i]) {
            // A reset or a new writer must not create a negative window.
            bind(context);
            out.regressed = true;
            return out;
        }
    }

    if (now == latest) {
        out.estimateValid = estimateValid;
        out.mask = mask;
        return out;
    }

    latest = now;
    const uint64_t width = windowSize ? windowSize : 1;
    using Wide = unsigned __int128;
    Wide total = 0;
    for (unsigned i = 0; i < out.delta.size(); ++i) {
        out.delta[i] = latest[i] - base[i];
        total += out.delta[i];
    }
    out.samples = total > static_cast<Wide>(UINT64_MAX) ?
        UINT64_MAX : static_cast<uint64_t>(total);

    if (total == 0) {
        out.empty = true;
        out.estimateValid = estimateValid;
        out.mask = mask;
        return out;
    }

    if (total < width) {
        // Keep the last closed estimate; before the first closure the caller
        // applies the conservative single-tier start policy.
        out.estimateValid = estimateValid;
        out.mask = mask;
        return out;
    }

    // Strictly above the threshold.  Extended arithmetic prevents overflow
    // for counters near UINT64_MAX.
    for (unsigned i = 0; i < mask.size(); ++i) {
        mask[i] = Wide(out.delta[i + 1]) * 100 >
                  Wide(thresholdPercent) * total;
    }
    estimateValid = true;
    out.estimateValid = true;
    out.mask = mask;
    out.windowClosed = true;
    base = latest;
    return out;
}

void
RevelatorAccuracyWindow::reset()
{
    *this = {};
}

void
RevelatorAccuracyWindow::bind(const RevelatorContext &context)
{
    bound = true;
    mmId = context.mmId;
    generation = context.generation;
    satp = context.satp;
    completed = 0;
    epoch = 0;
    matches = {};
    // The control starts with tier 1 only; all tiers are still tested.
    mask = {true, false, false};
}

RevelatorAccuracyWindow::Decision
RevelatorAccuracyWindow::observe(const RevelatorContext &context, Addr va,
                                 Addr actualPa, unsigned minMatches,
                                 unsigned tiers, Addr ramBase, Addr ramEnd,
                                 unsigned lineSize)
{
    Decision out;
    if (!context.valid) {
        reset();
        return out;
    }

    if (!bound || context.mmId != mmId ||
        context.generation != generation || context.satp != satp) {
        reset();
        bind(context);
    }

    // Test the complete public data-tier set even when issuance is
    // restricted to a prefix; the prefix only gates the published mask.
    constexpr unsigned tested = 3;
    const unsigned published = std::min(tiers, tested);
    const Addr actualLine =
        actualPa & ~(static_cast<Addr>(lineSize) - 1);
    for (unsigned i = 0; i < tested; ++i) {
        const auto candidate =
            context.candidate(va, false, i + 1, ramBase, ramEnd, lineSize);
        if (candidate.valid && candidate.lineAddress == actualLine)
            ++matches[i];
    }
    ++completed;

    out.completed = completed;
    out.epoch = epoch;
    out.matches = matches;
    out.mask = mask;
    if (completed == EpochSize) {
        std::array<bool, 3> next{};
        for (unsigned i = 0; i < published; ++i)
            next[i] = matches[i] >= minMatches;
        mask = next;
        out.mask = mask;
        out.epochClosed = true;
        ++epoch;
        completed = 0;
        matches = {};
    }
    return out;
}

RevelatorSelection
revelatorSelectData(const std::array<bool, 3> &mask, unsigned tiers,
                    unsigned budget)
{
    RevelatorSelection out;
    for (unsigned i = 0; i < std::min(tiers, 3U); ++i) {
        if (!mask[i]) {
            ++out.suppressedByPlacement;
            continue;
        }
        ++out.maskedTiers;
        if (out.planned >= budget) {
            ++out.suppressedByBandwidth;
            continue;
        }
        out.issue[i] = true;
        ++out.planned;
    }
    return out;
}

RevelatorBandwidthDecision
revelatorBandwidthStep(uint64_t bytes, uint64_t queueEntries,
                       uint64_t queueCapacity, uint64_t elapsedCycles,
                       uint64_t capacityBytesPerCycle, unsigned lowPercent,
                       unsigned highPercent, unsigned maxDegree,
                       unsigned budget)
{
    RevelatorBandwidthDecision out;
    out.budget = std::min(budget, maxDegree);
    if (elapsedCycles == 0 || capacityBytesPerCycle == 0)
        return out;

    using Wide = unsigned __int128;
    const Wide byteScaled = Wide(bytes) * 100;
    const Wide byteLimit = Wide(elapsedCycles) * capacityBytesPerCycle;
    const Wide queueScaled = Wide(queueEntries) * 100;

    out.high = byteScaled >= byteLimit * highPercent;
    out.low = byteScaled <= byteLimit * lowPercent;
    if (queueCapacity) {
        out.high = out.high ||
                   queueScaled >= Wide(queueCapacity) * highPercent;
        out.low = out.low &&
                  queueScaled <= Wide(queueCapacity) * lowPercent;
    }

    const double byteUtil = static_cast<double>(bytes) /
        (static_cast<double>(elapsedCycles) *
         static_cast<double>(capacityBytesPerCycle));
    const double queueUtil = queueCapacity ?
        static_cast<double>(queueEntries) /
        static_cast<double>(queueCapacity) : 0.0;
    out.utilization = std::min(1.0, std::max(byteUtil, queueUtil));

    if (out.high) {
        if (out.budget > 0) {
            --out.budget;
            out.down = true;
        }
    } else if (out.low) {
        if (out.budget < maxDegree) {
            ++out.budget;
            out.up = true;
        }
    }
    return out;
}

} // namespace RiscvISA
} // namespace gem5
