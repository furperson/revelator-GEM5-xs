// SPDX-License-Identifier: BSD-3-Clause
#ifndef __MEM_REVELATOR_SPECULATION_HH__
#define __MEM_REVELATOR_SPECULATION_HH__

#include <cassert>
#include <cstdint>
#include <memory>
#include <utility>

#include "base/types.hh"
#include "sim/cur_tick.hh"

namespace gem5
{

class RevelatorSpeculation;

// Shared only by the live candidates of an issued group, not by the
// translation request (which can itself carry one of the candidate tokens).
struct RevelatorGroupUse
{
    void *walker;
    void (*record)(void *, unsigned);
    uint8_t accepted = 0;

    void accept(bool table)
    {
        const unsigned kind = table ? 2 : 1;
        if (!accepted)
            record(walker, 0);
        if (!(accepted & (1U << kind)))
            record(walker, kind);
        accepted |= 1U << kind;
    }
};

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
                         bool table = false, unsigned index = 0,
                         std::shared_ptr<RevelatorGroupUse> group = {})
        : epoch(std::move(epoch)), snapshot(snapshot), ownerWalk(walk_id),
          table(table), index(index), group(std::move(group))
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
    unsigned candidateIndex() const { return index; }
    void accept()
    {
        acceptedAt = curTick();
        if (group)
            group->accept(table);
    }

    // Diagnostic timestamps, independent of validity and coherence state.
    Tick issuedAt = MaxTick;
    Tick firstPtwReadAt = MaxTick;
    Tick authorizedAt = MaxTick;
    Tick translationFinishedAt = MaxTick;
    Tick acceptedAt = MaxTick;
    Tick firstNeedAt = MaxTick;
    Tick revokedAt = MaxTick;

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
        revokedAt = curTick();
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
    const unsigned index = 0;
    const std::shared_ptr<RevelatorGroupUse> group;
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
