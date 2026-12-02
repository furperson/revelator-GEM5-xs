// SPDX-License-Identifier: BSD-3-Clause
#ifndef __MEM_REVELATOR_SPECULATION_HH__
#define __MEM_REVELATOR_SPECULATION_HH__

#include <functional>
#include <utility>

namespace gem5
{

/** Shared by one candidate and the coherent packets carrying it. */
class RevelatorSpeculation
{
  public:
    enum class State { Pending, Confirmed, Canceled };

    State state() const { return verdict; }

    void resolve(bool correct)
    {
        if (verdict != State::Pending)
            return;
        verdict = correct ? State::Confirmed : State::Canceled;
        if (onResolve) {
            auto notify = std::move(onResolve);
            onResolve = {};
            notify(correct);
        }
    }

    // Only the private L2 that allocated the line registers a callback.
    std::function<void(bool)> onResolve;

  private:
    State verdict = State::Pending;
};

} // namespace gem5

#endif // __MEM_REVELATOR_SPECULATION_HH__
