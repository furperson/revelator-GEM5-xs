/*
 * Copyright (c) 2007 The Hewlett-Packard Development Company
 * Copyright (c) 2020 Barkhausen Institut
 * All rights reserved.
 *
 * The license below extends only to copyright in the software and shall
 * not be construed as granting a license to any other intellectual
 * property including but not limited to intellectual property relating
 * to a hardware implementation of the functionality of the software
 * licensed hereunder.  You may use the software subject to the license
 * terms below provided that you ensure that this notice is replicated
 * unmodified and in its entirety in all distributions of the software,
 * modified or unmodified, in source code or in binary form.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met: redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer;
 * redistributions in binary form must reproduce the above copyright
 * notice, this list of conditions and the following disclaimer in the
 * documentation and/or other materials provided with the distribution;
 * neither the name of the copyright holders nor the names of its
 * contributors may be used to endorse or promote products derived from
 * this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#ifndef __ARCH_RISCV_TABLE_WALKER_HH__
#define __ARCH_RISCV_TABLE_WALKER_HH__

#include <array>
#include <deque>
#include <initializer_list>
#include <vector>

#include "arch/generic/mmu.hh"
#include "arch/riscv/pagetable.hh"
#include "arch/riscv/pma_checker.hh"
#include "arch/riscv/pmp.hh"
#include "arch/riscv/tlb.hh"
#include "arch/riscv/revelator.hh"
#include "base/statistics.hh"
#include "base/types.hh"
#include "mem/packet.hh"
#include "mem/request.hh"
#include "params/RiscvPagetableWalker.hh"
#include "sim/clocked_object.hh"
#include "sim/faults.hh"
#include "sim/system.hh"

namespace gem5
{

class ThreadContext;
class RevelatorBandwidthMonitor;
struct RevelatorGroupUse;

namespace RiscvISA
{
    enum class RevelatorFilterMode
    {
        FixedBudget,
        Dynamic,
        AccuracyOnly,
    };

    class Walker : public ClockedObject
    {
      protected:
        // Port for accessing memory
        class WalkerPort : public RequestPort
        {
          public:
            WalkerPort(const std::string &_name, Walker * _walker) :
                  RequestPort(_name), walker(_walker)
            {}

          protected:
            Walker *walker;

            bool recvTimingResp(PacketPtr pkt);
            void recvReqRetry();
        };

        friend class WalkerPort;
        WalkerPort port;
        class RevelatorPort : public RequestPort
        {
          public:
            RevelatorPort(const std::string &name, Walker &walker)
                : RequestPort(name), walker(walker)
            {}

          protected:
            bool recvTimingResp(PacketPtr pkt) override;
            void recvReqRetry() override;

          private:
            Walker &walker;
        } revelatorPort;

        class WalkerState;

        struct RevelatorRecord
        {
            RevelatorCandidate candidate;
            std::shared_ptr<RevelatorSpeculation> token;
            bool pending = false;
            bool arrived = false;
            bool authorized = false;
            bool addressMeasured = false;
            bool lineMatch = false;
        };

        // A resolved entry can outlive its demand WalkerState while a
        // speculative response is still outstanding.
        struct RevelatorWalk
        {
            uint64_t id = 0;
            uint64_t decisionId = 0;
            uint64_t generation = 0;
            ThreadContext *tc = nullptr;
            RequestPtr req;
            BaseMMU::Mode mode = BaseMMU::Read;
            TLB::TranslationContext context;
            BaseMMU::Translation *translation = nullptr;
            WalkerState *owner = nullptr;
            Tick missedAt = 0;
            Tick hashReady = MaxTick;
            unsigned nextCandidate = 0;
            bool ptwStarted = false;
            bool queued = false;
            bool leafRequested = false;
            Addr measuredLeafPte = 0;
            Tick firstPtwReadAt = MaxTick;
            std::shared_ptr<RevelatorGroupUse> groupUse;
            std::array<bool, 3> issuedKinds{};
            std::array<bool, 3> exactKinds{};
            std::array<bool, 3> lineKinds{};
            unsigned issuedData = 0;
            std::array<RevelatorRecord, 4> records;
            unsigned count = 0;
            unsigned pending = 0;
            bool resolved = false;
            Addr leafPte = 0;
            Addr leafLine = 0;
        };

        // State to track each walk of the page table
        class WalkerState
        {
          friend class Walker;
          private:
            enum State
            {
                Ready,
                Waiting,
                Translate,
            };

            struct RequestorState
            {
                ThreadContext *tc;
                RequestPtr req;
                BaseMMU::Translation *translation;
                bool fromForwardPreReq;
                bool fromBackPreReq;
                Fault fault;
                bool squashed;

                RequestorState()
                {
                    tc = nullptr;
                    req = nullptr;
                    translation = nullptr;
                    fromForwardPreReq = false;
                    fromBackPreReq = false;
                    fault = NoFault;
                    squashed = false;
                }
                RequestorState(ThreadContext *tc, RequestPtr req, BaseMMU::Translation *translation)
                    : tc(tc),
                      req(req),
                      translation(translation),
                      fromForwardPreReq(false),
                      fromBackPreReq(false),
                      fault(NoFault),
                      squashed(false)
                {}

                void markSquash() { squashed = true; }
            };

            RevelatorWalk *revelator = nullptr;
            // Accuracy-only learning is independent of journal ownership so
            // an overflowed walk can still train the tier mask.
            RevelatorContext revelatorTrainingContext;
            uint64_t revelatorTrainingEpoch = 0;
            bool revelatorTrainingEligible = false;
            bool revelatorTrainingCounted = false;
            bool revelatorLeafReady = false;
            Tick walkStartedAt = MaxTick;
            Tick firstReadAt = MaxTick;
            uint64_t walkLatencyEpoch = 0;
            bool measureMissAdmission = false;
            bool hasEligibleGroup = false;
            bool walkFromNonleaf = false;
            void finishWalkLatency(unsigned outcome);
            void attachRevelatorGroup(const RequestPtr &req);
            void authorizeRevelatorPte(PacketPtr pkt);
            void finishRevelator(Fault fault, bool squashed);
            void finishNativeRequestors();



            std::list<RequestorState> requestors;


          protected:
            Walker *walker;
            RequestPtr mainReq;  // req is renamed to main req
            State state;
            State nextState;
            int level;
            int twoStageLevel;
            unsigned inflight;
            TlbEntry entry;
            TlbEntry inl2Entry;
            PacketPtr read;
            std::vector<PacketPtr> writes;
            Fault mainFault;
            BaseMMU::Mode mode;
            bool isHInst;
            bool isVsatp0Mode;
            SATP satp;
            SATP vsatp;
            STATUS status;
            STATUS vsstatus;
            PrivilegeMode pmode;
            HGATP hgatp;
            bool functional;
            bool timing;
            bool retrying;
            bool started;
            bool squashed;
            bool nextline;
            Addr nextlineRead;
            int nextlineLevel;
            TlbEntry nextlineEntry;
            Addr nextlineVaddr;

            Addr nextlineLevelMask;
            Addr nextlineShift;
            Addr tlbVaddr;
            Addr tlbppn;
            Addr gPaddr;
            int vaddr_choose_flag;
            Addr tlbSizePte;
            bool openNextline;
            bool autoNextlineSign;
            bool finishDefaultTranslate;
            bool preHitInPtw;
            bool fromPre;
            bool fromBackPre;
            bool virt;
            int translateMode;
            bool inGstage;
            bool finishGVA;
            int gpaddrMode;
            bool finishGPA;
            bool GstageFault;
            bool tlbHit;
            PTESv39 tlbHitPte;
            StageLeaf vsLeaf;
            StageLeaf gLeaf;
            TLB::TranslationContext walkContext;
            bool resultStale;
            bool finishing;

            Request::Flags tlbflags;
            bool waitingForPtwLevel;
            int reservedPtwLevel;
            int blockedPtwLevel;
            Addr blockedPtwRead;
            unsigned blockedPtwReadSize;
            Request::Flags blockedPtwFlags;


          public:
            WalkerState(Walker * _walker, BaseMMU::Translation *_translation,
                        const RequestPtr &_req, bool _isFunctional = false) :
                walker(_walker), mainReq(_req), state(Ready),
                nextState(Ready), level(0), twoStageLevel(2),inflight(0),
                functional(_isFunctional), timing(false),
                retrying(false), started(false), squashed(false), nextline(false),
                nextlineRead(0), nextlineLevel(0), nextlineVaddr(0),
                nextlineLevelMask(0), nextlineShift(0), tlbVaddr(0), tlbppn(0),
                gPaddr(0),vaddr_choose_flag(0),
                tlbSizePte(0), openNextline(false), autoNextlineSign(false),
                finishDefaultTranslate(false), preHitInPtw(false), fromPre(false),
                fromBackPre(false),virt(0),translateMode(0),inGstage(false),finishGVA(false),
                gpaddrMode(0),finishGPA(false),GstageFault(false),
                tlbHit(false),tlbHitPte(0),
                vsLeaf(), gLeaf(), walkContext(), resultStale(false), finishing(false),
                tlbflags(Request::PHYSICAL),
                waitingForPtwLevel(false), reservedPtwLevel(-1),
                blockedPtwLevel(-1), blockedPtwRead(0), blockedPtwReadSize(0),
                blockedPtwFlags(Request::PHYSICAL)
            {
                requestors.emplace_back(nullptr, _req, _translation);
            }
            void initState(ThreadContext *_tc, const RequestPtr &_req,BaseMMU::Mode _mode,
                           bool _isTiming = false, bool _from_forward_pre_req = false,
                           bool _from_back_pre_req = false);

            std::pair<bool, Fault> tryCoalesce(
                ThreadContext *_tc, BaseMMU::Translation *translation,
                const RequestPtr &req, BaseMMU::Mode mode, bool from_l2tlb,
                Addr asid, bool from_forward_pre_req, bool from_back_pre_req);

            Fault startWalk(Addr ppn, int f_level, bool from_l2tlb,
                            bool open_nextline, bool auto_openNextline,
                            bool from_forward_pre_req, bool from_back_req);
            Fault startFunctional(Addr &addr, unsigned &logBytes,
                                  bool open_nextline, bool auto_openNextline,
                                  bool from_forward_pre_req,
                                  bool from_back_pre_req);
            bool recvPacket(PacketPtr pkt);
            unsigned numInflight() const;
            bool isRetrying();
            bool wasStarted();
            bool isTiming();
            void retry();
            std::string name() const {return walker->name();}

            bool anyRequestorSquashed() const;
            bool allRequestorSquashed() const;
            Fault setupWalk(Addr ppn, Addr vaddr, int f_level, bool from_l2tlb,
                           bool open_nextline, bool auto_openNextline,
                           bool from_forward_pre_req, bool from_back_pre_req);

          private:
            /** setup the walk state started by a Gstage translation .
                (hgatp + idx as the base address) */
            Fault startTwoStageWalk(Addr ppn, Addr vaddr);
            Fault startTwoStageWalkFromTLBNotInG(Addr ppn, Addr vaddr);
            Fault startTwoStageWalkFromTLBInG(Addr ppn, Addr vaddr);

            Fault twoStageStepWalk(PacketPtr &write);
            Fault twoStageWalk(PacketPtr &write);
            Fault stepWalk(PacketPtr &write);
            void sendPackets();
            void endWalk();
            bool usePtwLevelLimit() const;
            int currentPtwResourceLevel() const;
            bool waitForPtwLevel(int target_level, Addr next_read,
                                 unsigned read_size, Request::Flags flags);
            bool deferPtwLevelRead(int target_level, Addr next_read,
                                   unsigned read_size, Request::Flags flags,
                                   PacketPtr old_read);
            bool retryBlockedPtwLevel();
            Fault endGstageWalk();
            Fault pageFault(bool present, bool G);
            Fault pageFaultOnRequestor(RequestorState &requestor, bool G);
            Addr getGVPNi(Addr vaddr, int level);
            Addr getGVPNi(uint8_t addrXlateMode, Addr vaddr, int level);
            Addr VpniShift(int level);
        };

        struct L2TlbState
        {
              RequestPtr req;
              ThreadContext *tc;

              BaseMMU::Translation *translation;
              BaseMMU::Mode mode;
              Addr paddr;
              TlbEntry entry;
              TLB::TranslationContext context;
        };
        std::list<L2TlbState> L2TLBrequestors;

        struct MissQueueEntry
        {
            ThreadContext *tc;
            BaseMMU::Translation *translation;
            RequestPtr req;
            BaseMMU::Mode mode;
        };

        friend class WalkerState;
        // State for timing and atomic accesses (need multiple per walker in
        // the case of multiple outstanding requests in timing mode)
        std::list<WalkerState *> currStates;
        // State for functional accesses (only need one of these per walker)
        WalkerState funcState;

        // A histogram and exact sum for each mutually exclusive sample class.
        struct LatencyStats : public statistics::Group
        {
            LatencyStats(statistics::Group *parent, const char *name,
                         std::initializer_list<const char *> classes);
            void sample(unsigned index, Tick ticks);

            statistics::Vector count;
            statistics::Vector sum;
            std::vector<std::unique_ptr<statistics::Histogram>> histogram;
        };

        /**
         * PTW memory-side statistics. These counters intentionally track only
         * the requests that leave the walker and the time window during which
         * at least one walker memory request is still outstanding.
         */
        struct WalkerStats : public statistics::Group
        {
            WalkerStats(statistics::Group *parent);

            statistics::Scalar ptwMemCount;
            statistics::Scalar ptwMemCycle;
            statistics::Formula ptwAvgMemLatency;
            statistics::Scalar revelatorEligibleMisses;
            statistics::Scalar revelatorIssuedData;
            statistics::Scalar revelatorIssuedPt;
            statistics::Scalar revelatorSkips;
            statistics::Scalar revelatorFullMatches;
            statistics::Scalar revelatorLineMatches;
            statistics::Scalar revelatorCancellations;
            statistics::Scalar revelatorInvalidations;
            statistics::Scalar revelatorJournalOverflow;
            statistics::Scalar revelatorFaults;
            statistics::Scalar revelatorNoContext;
            statistics::Scalar revelatorDuplicateCandidates;
            statistics::Scalar revelatorResponseErrors;
            statistics::Scalar revelatorPeerSupplied;
            statistics::Scalar revelatorEarlyMatches;
            statistics::Scalar revelatorLateMatches;
            statistics::Scalar revelatorBeforePtw;
            statistics::Scalar revelatorMissToPtwCycles;
            statistics::Scalar revelatorMissToIssueCycles;
            statistics::Scalar revelatorAbortedBeforeIssue;
            statistics::Scalar revelatorLeafAlreadyRequested;
            statistics::Scalar revelatorPlacementWindows;
            statistics::Scalar revelatorPlacementEmpty;
            statistics::Scalar revelatorPlacementPartial;
            statistics::Scalar revelatorPlacementSamples;
            statistics::Scalar revelatorPlacementTier1;
            statistics::Scalar revelatorPlacementTier2;
            statistics::Scalar revelatorPlacementTier3;
            statistics::Scalar revelatorPlacementRegressions;
            statistics::Scalar revelatorDecisions;
            statistics::Scalar revelatorDecisionMaskedTiers;
            statistics::Scalar revelatorDecisionBudget;
            statistics::Scalar revelatorDecisionPlannedData;
            statistics::Scalar revelatorDataSuppressedByPlacement;
            statistics::Scalar revelatorDataSuppressedByBandwidth;
            statistics::Scalar revelatorAccuracyCompletions;
            statistics::Scalar revelatorAccuracyEpochs;
            statistics::Scalar revelatorAccuracyTested1;
            statistics::Scalar revelatorAccuracyTested2;
            statistics::Scalar revelatorAccuracyTested3;
            statistics::Scalar revelatorAccuracyTier1;
            statistics::Scalar revelatorAccuracyTier2;
            statistics::Scalar revelatorAccuracyTier3;
            statistics::Scalar revelatorAccuracyMaskedTiers;
            statistics::Scalar revelatorEligibleGroups;
            statistics::Scalar revelatorEligibleBoundGroups;
            statistics::Scalar revelatorEligibleReadGroups;
            statistics::Scalar revelatorEligibleBoundReadGroups;
            statistics::Scalar revelatorJoinedWalk;
            statistics::Scalar revelatorMissWithoutWalk;
            statistics::Scalar revelatorMissRelookupHit;
            statistics::Scalar revelatorStaleWalks;
            statistics::Vector revelatorDecisionsWithIssue;
            statistics::Vector revelatorGroupsExactMatch;
            statistics::Vector revelatorGroupsLineMatch;
            statistics::Vector revelatorGroupsReused;
            statistics::Vector revelatorIssuedGroupsNoPtw;
            statistics::Vector revelatorCandidatesEvaluable;
            statistics::Vector revelatorCandidatesExactMatch;
            statistics::Vector revelatorCandidatesLineMatch;
            statistics::Vector revelatorAuthorized;
            statistics::Vector revelatorAckFilled;
            statistics::Vector revelatorAckError;
            statistics::Vector revelatorAckPeer;
            statistics::Vector revelatorCandidateSkips;
            statistics::Scalar revelatorJournalAdmissionAttempts;
            statistics::Scalar revelatorJournalAdmitted;
            statistics::Scalar revelatorJournalReleased;
            statistics::Scalar revelatorJournalOpenStart;
            statistics::Scalar revelatorJournalOpenEnd;
            statistics::Scalar revelatorJournalPeak;
            statistics::Scalar revelatorJournalOccupancyTicks;
            statistics::Scalar revelatorJournalLifetimeTicks;
            statistics::Vector revelatorPendingStart;
            statistics::Vector revelatorPendingEnd;
            statistics::Scalar revelatorReadDecisions;
            statistics::Vector revelatorReadBudget;
            statistics::Vector revelatorReadMaskedTiers;
            statistics::Vector revelatorReadPlannedDegree;
            statistics::Vector revelatorReadIssuedDegree;
            statistics::Scalar revelatorPtwStartedGroups;
            statistics::Scalar demandTranslationStarts;
            statistics::Scalar demandL2MissStarts;
            statistics::Scalar ptwWalkStarts;
            statistics::Scalar ptwPacketServiceStarts;
            statistics::Scalar latencyCohortStartTick;
            statistics::Scalar latencyCohortEndTick;
            statistics::Scalar revelatorProvisionalMisses;
            statistics::Scalar demandTranslationPreEpochCompletions;
            statistics::Scalar ptwWalkPreEpochCompletions;
            statistics::Scalar ptwReadPreEpochCompletions;
            LatencyStats demandTranslationLatencyTicks;
            LatencyStats demandL2MissToFinishTicks;
            LatencyStats ptwWalkLatencyTicks;
            LatencyStats ptwMissToAdmissionTicks;
            LatencyStats ptwAdmissionToFirstReadTicks;
            LatencyStats ptwFirstReadToFinishTicks;
            LatencyStats ptwReadLatencyTicks;
        } stats;

        struct WalkerSenderState : public Packet::SenderState
        {
            WalkerState *senderWalk;
            Tick sentAt = 0;
            uint64_t latencyEpoch = 0;
            unsigned packetClass = 0;
            explicit WalkerSenderState(WalkerState *state)
                : senderWalk(state)
            {}
        };

        struct RevelatorSenderState : public Packet::SenderState
        {
            RevelatorWalk &walk;
            const unsigned candidate;
            RevelatorSenderState(RevelatorWalk &walk, unsigned candidate)
                : walk(walk), candidate(candidate)
            {}
        };

      public:
        bool revelatorEnabled() const { return enableRevelator; }
        bool revelatorStateEmpty() const { return revelatorActiveWalks == 0; }
        void beginTimingTranslation(const RequestPtr &req);
        void markTranslationLeafMiss(const RequestPtr &req, bool nonleaf);
        void finishTimingTranslation(Fault fault, const RequestPtr &req,
                                     ThreadContext *tc, BaseMMU::Mode mode,
                                     BaseMMU::Translation *translation);
        void observeRevelatorMiss(ThreadContext *tc,
                                  BaseMMU::Translation *translation,
                                  const RequestPtr &req, BaseMMU::Mode mode);
        void abandonRevelatorMiss(const RequestPtr &req);
        void invalidateRevelator();
        /** Publish a committed BIND/REFRESH counter snapshot to the filter. */
        void revelatorPublish(const RevelatorContext &context, bool bind);

        // Kick off the state machine.
        Fault start(Addr ppn, ThreadContext *_tc,
                    BaseMMU::Translation *translation, const RequestPtr &req,
                    BaseMMU::Mode mode, bool from_forward_pre_req = false,
                    bool frm_back_pre_req = false, int f_level = 2,
                    bool from_l2tlb = false, Addr asid = 0);

        void doL2TLBHitSchedule(const RequestPtr &req, ThreadContext *tc,
                                BaseMMU::Translation *translation,
                                BaseMMU::Mode mode, Addr paddr,
                                const TlbEntry &entry, uint8_t translateMode,
                                const TLB::TranslationContext &context,
                                int delaytick);



        std::pair<bool, Fault> tryCoalesce(ThreadContext *_tc,
                                           BaseMMU::Translation *translation,
                                           const RequestPtr &req,
                                           BaseMMU::Mode mode, bool from_l2tlb,
                                           Addr asid, bool from_forward_pre_req,
                                           bool from_back_pre_req);

        // Fault perm_check ();

        Fault startFunctional(RequestPtr req, ThreadContext * _tc, Addr &addr,
                unsigned &logBytes, BaseMMU::Mode mode);
        Port &getPort(const std::string &if_name,
                      PortID idx=InvalidPortID) override;
      protected:
        // The TLB we're supposed to load.
        TLB * tlb;
        TLB * l2tlb;
        System * sys;
        PMAChecker * pma;
        PMP * pmp;
        RequestorID requestorId;

        // The number of outstanding walks that can be squashed per cycle.
        unsigned numSquashable;
        bool enableL1L2replace;
        bool ptwSquash;
        bool openNextLine;
        bool autoOpenNextLine;
        bool enablePtwLevelLimit;
        std::array<unsigned, 4> ptwLevelLimit;
        std::array<unsigned, 4> ptwLevelActive;
        unsigned ptwMissQueueSize;
        std::deque<MissQueueEntry> ptwMissQueue;
        std::deque<MissQueueEntry> ptwMissQueueWaiters;
        bool retryingPtwMissQueue;
        bool processingPtwMissQueueHint;
        bool ptwMissQueueHeadRequeued;
        /** Last tick at which PTW in-flight time accounting was updated. */
        Tick lastPtwMemCycleTick;
        /** Number of PTW memory requests currently in flight. */
        unsigned outstandingPtwMemReqs;

        const bool enableRevelator;
        const bool revelatorMissTime;
        const Cycles revelatorHashLatency;
        const unsigned revelatorIssueWidth;
        const bool revelatorPredictPt;
        const Addr revelatorRamBase;
        const Addr revelatorRamEnd;
        const unsigned revelatorPageShift;
        const unsigned revelatorLineSize;
        const unsigned revelatorDataTiers;
        const unsigned revelatorDataBudget;
        const unsigned revelatorPlacementThreshold;
        const unsigned revelatorWindowSize;
        const RevelatorFilterMode revelatorFilterMode;
        const bool revelatorPredictData;
        const unsigned revelatorAccuracyMinMatches;
        RevelatorBandwidthMonitor *const revelatorBandwidth;
        RevelatorPlacementWindow revelatorPlacement;
        RevelatorAccuracyWindow revelatorAccuracy;
        const RequestorID revelatorRequestorId;
        const AddrRangeList revelatorRamRanges;
        const AddrRangeList revelatorRomRanges;
        std::vector<RevelatorWalk> revelatorJournal;
        uint64_t nextRevelatorWalkId = 0;
        uint64_t nextRevelatorDecisionId = 0;
        unsigned revelatorActiveWalks = 0;
        std::array<unsigned, 3> revelatorPending{};
        Tick revelatorJournalUpdatedAt = 0;
        Tick statsEpochStart = 0;
        Tick latencyCohortEnd = MaxTick;
        uint64_t latencyEpoch = 1;
        uint64_t activeLatencyEpoch() const
        {
            return latencyCohortEnd == MaxTick ? latencyEpoch : 0;
        }
        void countEligibleGroup(const RequestPtr &req, BaseMMU::Mode mode);
        bool demandPortBlocked = false;
        bool revelatorPortBlocked = false;
        std::shared_ptr<RevelatorEpoch> revelatorEpoch;
        unsigned revelatorIssueCursor = 0;
        EventFunctionWrapper revelatorIssueEvent{
            [this] { serviceRevelator(); }, name() + ".revelatorIssue"};

        RevelatorWalk *findRevelator(const RequestPtr &req);
        bool revelatorActiveWalk(ThreadContext *tc, const RequestPtr &req,
                                 BaseMMU::Mode mode,
                                 const TLB::TranslationContext &context) const;
        void startRevelatorPtw(WalkerState &state);
        void serviceRevelator();
        void wakeRevelator(Tick when);
        void issueRevelator(RevelatorWalk &walk, unsigned index);
        void measureRevelatorAddress(RevelatorWalk &walk, bool table,
                                      Addr actual);
        void updateRevelatorJournalStats();
        void resolveRevelator(RevelatorWalk &walk, const char *reason,
                              bool usable, Addr data = 0);
        bool safeRevelatorLine(Addr line, PrivilegeMode mode) const;

        bool revelatorContextValid(const RevelatorWalk &walk);
        bool revelatorTrainingSample(ThreadContext *tc, const RequestPtr &req,
                                     BaseMMU::Mode mode,
                                     RevelatorContext &out) const;
        unsigned revelatorIssueMask(const RevelatorContext &context,
                                    std::array<bool, 3> &mask,
                                    unsigned &budget, bool &estimateValid);
        void observeRevelatorAccuracy(WalkerState &state,
                                      WalkerState::RequestorState *authority);
        DrainState drain() override;
        void releaseRevelator(RevelatorWalk &walk);
        void recvRevelator(PacketPtr pkt, RevelatorSenderState &sender);

        void updatePtwMemCycleStats();
        bool ptwLevelAvailable(WalkerState *state, int level) const;
        bool reservePtwLevel(WalkerState *state, int level);
        void releasePtwLevel(WalkerState *state);
        void retryPtwLevelBlockedStates();
        bool ptwMissQueueHintMatch(const MissQueueEntry &entry,
                                   const TlbEntry &refill_entry,
                                   uint8_t translateMode) const;
      public:
        bool is_from_pre_req;

        Tick squashHandleTick;

        // Wrapper for checking for squashes before starting a translation.
        //void startWalkWrapper();

        // Checking for squashes
        //void handlePendingSquash();

        void dol2TLBHit();
        void preDumpStats() override;
        void resetStats() override;

        /**
         * Event used to call startWalkWrapper.
         **/


        EventFunctionWrapper doL2TLBHitEvent;

        // Functions for dealing with packets.
        bool recvTimingResp(PacketPtr pkt);
        void recvReqRetry();
        bool sendTiming(WalkerState *sendingState, PacketPtr pkt);
        bool usePtwLevelLimitForStart(bool from_forward_pre_req,
                                      bool from_back_pre_req,
                                      bool is_prefetch) const;
        bool canStartPtwLevel(int level, bool from_forward_pre_req,
                              bool from_back_pre_req,
                              bool is_prefetch);
        bool enqueuePtwMiss(ThreadContext *tc, BaseMMU::Translation *translation,
                            const RequestPtr &req, BaseMMU::Mode mode, bool front = false);
        bool hasPendingPtwMiss() const
        {
            return !ptwMissQueue.empty() || !ptwMissQueueWaiters.empty();
        }
        void notifyTlbRefillHint(const TlbEntry &entry, uint8_t translateMode);
        void retryPtwMissQueue();
        //bool pre_ptw;

      public:

        void setTLB(TLB * _tlb)
        {
            tlb = _tlb;
        }
        void setL2TLB(TLB * _l2tlb)
        {
            l2tlb = _l2tlb;
        }

        using Params = RiscvPagetableWalkerParams;

        static RevelatorFilterMode
        parseFilterMode(const std::string &mode)
        {
            if (mode == "fixed-budget")
                return RevelatorFilterMode::FixedBudget;
            if (mode == "dynamic")
                return RevelatorFilterMode::Dynamic;
            if (mode == "accuracy-only")
                return RevelatorFilterMode::AccuracyOnly;
            panic("Unknown Revelator filter mode '%s'", mode);
        }

        Walker(const Params &params) :
            ClockedObject(params), port(name() + ".port", this),
            revelatorPort(name() + ".revelator_port", *this),
            funcState(this, NULL, NULL, true), stats(this), tlb(NULL),
            sys(params.system),
            pma(params.pma_checker),
            pmp(params.pmp),
            requestorId(sys->getRequestorId(this)),
            numSquashable(params.num_squash_per_cycle),
            enableL1L2replace(params.enable_l1l2_replace),
            ptwSquash(params.ptw_squash),
            openNextLine(params.open_nextline),
            autoOpenNextLine(true),
            enablePtwLevelLimit(params.enable_ptw_level_limit),
            ptwLevelLimit({{
                params.ptw_level0_limit,
                params.ptw_level1_limit,
                params.ptw_level2_limit,
                params.ptw_level3_limit
            }}),
            ptwLevelActive({{0, 0, 0, 0}}),
            ptwMissQueueSize(params.ptw_miss_queue_size),
            retryingPtwMissQueue(false),
            processingPtwMissQueueHint(false),
            ptwMissQueueHeadRequeued(false),
            lastPtwMemCycleTick(0),
            outstandingPtwMemReqs(0),
            enableRevelator(params.enable_revelator),
            revelatorMissTime(params.revelator_trigger == "miss-time"),
            revelatorHashLatency(params.revelator_hash_latency),
            revelatorIssueWidth(params.revelator_issue_width),
            revelatorPredictPt(params.revelator_predict_pt),
            revelatorRamBase(params.revelator_ram_base),
            revelatorRamEnd(params.revelator_ram_end),
            revelatorPageShift(params.revelator_page_shift),
            revelatorLineSize(params.revelator_line_size),
            revelatorDataTiers(params.revelator_tiers),
            revelatorDataBudget(params.revelator_bandwidth_budget),
            revelatorPlacementThreshold(params.revelator_placement_threshold),
            revelatorWindowSize(params.revelator_window_size),
            revelatorFilterMode(parseFilterMode(params.revelator_filter_mode)),
            revelatorPredictData(params.revelator_predict_data),
            revelatorAccuracyMinMatches(
                params.revelator_accuracy_min_matches),
            revelatorBandwidth(params.revelator_bandwidth_monitor),
            revelatorRequestorId(enableRevelator ?
                sys->getRequestorId(this, "revelator") : requestorId),
            revelatorRamRanges(enableRevelator ?
                sys->getPhysMem().getConfAddrRanges() : AddrRangeList{}),
            revelatorRomRanges(enableRevelator ?
                sys->getShadowRomRanges() : AddrRangeList{}),
            revelatorJournal(enableRevelator ? params.revelator_journal_size : 0),
            revelatorEpoch(enableRevelator ? std::make_shared<RevelatorEpoch>()
                                           : nullptr),
            doL2TLBHitEvent([this]{dol2TLBHit();},name())
        {
            panic_if(enableRevelator &&
                     (revelatorHashLatency == Cycles(0) ||
                      revelatorIssueWidth == 0 ||
                      (!revelatorMissTime &&
                       params.revelator_trigger != "walk-start")),
                     "Invalid Revelator hash pipeline configuration");
            panic_if(enableRevelator &&
                     revelatorFilterMode == RevelatorFilterMode::Dynamic &&
                     !revelatorBandwidth,
                     "Dynamic Revelator filter requires a bandwidth monitor");
            panic_if(enableRevelator && revelatorWindowSize == 0,
                     "Revelator placement window must be nonzero");
            panic_if(enableRevelator &&
                     revelatorFilterMode == RevelatorFilterMode::AccuracyOnly &&
                     revelatorAccuracyMinMatches >
                         RevelatorAccuracyWindow::EpochSize,
                     "Revelator accuracy threshold exceeds its epoch");
        }
    };

} // namespace RiscvISA
} // namespace gem5

#endif // __ARCH_RISCV_PAGE_TABLE_WALKER_HH__
