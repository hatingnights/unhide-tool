#pragma once

// Pure classification logic for the DKOM (Direct Kernel Object Manipulation)
// hidden-process detector. Nothing in this header touches the Windows API:
// it only operates on sets of PIDs that the collectors (src/collectors.*)
// gather from the real system. Keeping this layer pure is what makes it
// unit-testable with synthetic data in tests/test_analysis.cpp.

#include <cstdint>
#include <functional>
#include <set>
#include <vector>

namespace unhide {

using Pid = std::uint32_t;

// One pass worth of raw PIDs collected from each independent source.
struct RawSnapshot {
    std::set<Pid> enumProc;     // EnumProcesses (PSAPI)
    std::set<Pid> toolhelp;     // CreateToolhelp32Snapshot
    std::set<Pid> ntQsi;        // NtQuerySystemInformation(SystemProcessInformation)
    std::set<Pid> live;         // PIDs confirmed alive by the OpenProcess bruteforce sweep
    std::set<Pid> handleTable;  // PIDs referenced in SystemExtendedHandleInformation
    std::set<Pid> windowOwners; // PIDs owning at least one top-level window
};

// Result of classifying a single RawSnapshot in isolation. "aplUnion" is the
// union of the three normal process-listing APIs: a rootkit that unlinks a
// process's EPROCESS entry disappears from all three at once, so anything
// absent from this union but still reachable through another channel is a
// candidate signal.
struct Classification {
    std::set<Pid> aplUnion;
    std::set<Pid> hiddenBruteforce; // in `live`, absent from aplUnion
    std::set<Pid> hiddenHandle;     // in `handleTable`, absent from aplUnion
    std::set<Pid> ghostWindow;      // in `windowOwners`, absent from aplUnion
};

Classification Classify(const RawSnapshot& snapshot);

enum class DkomHitReason {
    None,
    HiddenBruteforce, // exists via OpenProcess, missing from every enumeration API
    HiddenHandle,      // referenced in the handle table, missing from every enumeration API
    GhostWindow,       // owns a window, missing from every enumeration API
};

struct DkomHit {
    Pid pid = 0;
    DkomHitReason reason = DkomHitReason::None;
    bool stableInBruteforce = false;
    bool stableInHandleTable = false;
    bool stableInWindows = false;
};

// Combines two independent Classifications (taken moments apart, so a
// process that merely started or exited mid-scan doesn't look like a
// rootkit) and keeps only candidates that are:
//   1. stable - present as a candidate signal in BOTH classifications, and
//   2. absent from the APL union in BOTH, and
//   3. still alive right now, per `isAlive`.
//
// `isAlive` is the single, uniform liveness gate applied to every channel's
// candidates at the end - it is injected rather than hardcoded so this
// function has no Windows API dependency and can be unit tested with
// synthetic data; in production it is backed by a real OpenProcess-based
// check. (The original tool additionally required handle-table candidates
// to already be a member of the bruteforce-derived `live` set inside
// Classify() itself - that made HiddenHandle unreachable, since satisfying
// it always also satisfied the higher-precedence HiddenBruteforce. Fixed
// here: liveness is checked once, uniformly, for every channel.)
//
// Precedence when more than one signal fires for the same PID (matches the
// original tool's behavior): bruteforce > handle table > ghost window.
std::vector<DkomHit> ClassifyStable(
    const Classification& first,
    const Classification& second,
    const std::function<bool(Pid)>& isAlive);

} // namespace unhide
