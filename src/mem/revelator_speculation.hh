// SPDX-License-Identifier: BSD-3-Clause
#ifndef __MEM_REVELATOR_SPECULATION_HH__
#define __MEM_REVELATOR_SPECULATION_HH__

#include <cassert>
#include <cstdint>
#include <memory>
#include <utility>

namespace gem5
{

class RevelatorSpeculation;

/** Tracks live tokens, including confirmed tokens no longer in the journal. */
class RevelatorEpoch
{
  public:
    uint64_t value() const { return generation; }
    void advance();

  private:
    friend class RevelatorSpeculation;
    uint64_t generation = 0;
    RevelatorSpeculation *head = nullptr;
};

/** Shared by one candidate and the coherent packets carrying it. */
class RevelatorSpeculation
{
  public:
    enum class State { Pending, Confirmed, Canceled };

    RevelatorSpeculation() = default;
    RevelatorSpeculation(const RevelatorSpeculation &) = delete;
    RevelatorSpeculation &operator=(const RevelatorSpeculation &) = delete;

    RevelatorSpeculation(std::shared_ptr<RevelatorEpoch> epoch,
                         uint64_t snapshot, uint64_t walk_id = 0,
                         bool table = false)
        : epoch(std::move(epoch)), snapshot(snapshot), ownerWalk(walk_id),
          table(table)
    {
        if (this->epoch) {
            next = this->epoch->head;
            if (next)
                next->previous = this;
            this->epoch->head = this;
        }
    }

    ~RevelatorSpeculation()
    {
        assert(!notifyOwner);
        if (previous)
            previous->next = next;
        else if (epoch)
            epoch->head = next;
        if (next)
            next->previous = previous;
    }

    State state() const
    {
        return epoch && epoch->value() != snapshot ? State::Canceled : verdict;
    }

    uint64_t walkId() const { return ownerWalk; }
    bool isTable() const { return table; }

    void resolve(bool correct)
    {
        if (state() == State::Pending) {
            if (correct)
                verdict = State::Confirmed;
            else
                revoke();
        }
    }

    // Unlike resolve(false), a fence can revoke a prior confirmation.
    void revoke()
    {
        if (verdict == State::Canceled)
            return;
        verdict = State::Canceled;
        if (notifyOwner)
            notifyOwner(owner);
    }

    // The slot owns the token; notification only schedules a cache event.
    void subscribe(void *cache, void (*notify)(void *))
    {
        assert(!notifyOwner);
        owner = cache;
        notifyOwner = notify;
        if (state() == State::Canceled)
            notifyOwner(owner);
    }

    void unsubscribe()
    {
        owner = nullptr;
        notifyOwner = nullptr;
    }

  private:
    State verdict = State::Pending;
    const std::shared_ptr<RevelatorEpoch> epoch;
    const uint64_t snapshot = 0;
    const uint64_t ownerWalk = 0;
    const bool table = false;
    RevelatorSpeculation *previous = nullptr;
    RevelatorSpeculation *next = nullptr;
    void *owner = nullptr;
    void (*notifyOwner)(void *) = nullptr;
    friend class RevelatorEpoch;
};

inline void
RevelatorEpoch::advance()
{
    ++generation;
    for (auto *token = head; token; token = token->next)
        token->revoke();
}

} // namespace gem5

#endif // __MEM_REVELATOR_SPECULATION_HH__
