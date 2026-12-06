// SPDX-License-Identifier: BSD-3-Clause
#ifndef __MEM_REVELATOR_SPECULATION_HH__
#define __MEM_REVELATOR_SPECULATION_HH__

#include <cstdint>
#include <memory>
#include <utility>

namespace gem5
{

/** Shared by one candidate and the coherent packets carrying it. */
class RevelatorSpeculation
{
  public:
    enum class State { Pending, Confirmed, Canceled };

    RevelatorSpeculation() = default;

    RevelatorSpeculation(std::shared_ptr<const uint64_t> epoch,
                         uint64_t snapshot, uint64_t walk_id = 0,
                         bool table = false)
        : epoch(std::move(epoch)), snapshot(snapshot), ownerWalk(walk_id),
          table(table)
    {}

    State state() const
    {
        return epoch && *epoch != snapshot ? State::Canceled : verdict;
    }

    uint64_t walkId() const { return ownerWalk; }
    bool isTable() const { return table; }

    void resolve(bool correct)
    {
        if (state() == State::Pending)
            verdict = correct ? State::Confirmed : State::Canceled;
    }

    // Unlike resolve(false), a fence can revoke a prior confirmation.
    void revoke() { verdict = State::Canceled; }

  private:
    State verdict = State::Pending;
    const std::shared_ptr<const uint64_t> epoch;
    const uint64_t snapshot = 0;
    const uint64_t ownerWalk = 0;
    const bool table = false;
};

} // namespace gem5

#endif // __MEM_REVELATOR_SPECULATION_HH__
