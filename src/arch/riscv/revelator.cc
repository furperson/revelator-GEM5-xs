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

} // namespace RiscvISA
} // namespace gem5
