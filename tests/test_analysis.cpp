#include "unhide/analysis.hpp"

#include <cassert>
#include <cstdio>

using namespace unhide;

namespace {

RawSnapshot CleanSnapshot(std::set<Pid> everyone) {
    // A "clean" snapshot: every PID is visible everywhere. No hidden
    // processes, nothing to find.
    RawSnapshot s;
    s.enumProc = s.toolhelp = s.ntQsi = s.live = everyone;
    s.handleTable = everyone;
    s.windowOwners = {};
    return s;
}

void test_classify_clean_system_has_no_candidates() {
    auto snap = CleanSnapshot({100, 200, 300});
    auto c = Classify(snap);

    assert(c.aplUnion == std::set<Pid>({100, 200, 300}));
    assert(c.hiddenBruteforce.empty());
    assert(c.hiddenHandle.empty());
    assert(c.ghostWindow.empty());
}

void test_classify_flags_live_pid_missing_from_every_enum_api() {
    RawSnapshot snap = CleanSnapshot({100, 200});
    snap.live.insert(666); // alive via OpenProcess, but...
    // ...666 is absent from enumProc/toolhelp/ntQsi: a classic DKOM signal.

    auto c = Classify(snap);

    assert(c.hiddenBruteforce == std::set<Pid>({666}));
    assert(c.hiddenHandle.empty());
    assert(c.ghostWindow.empty());
}

void test_classify_handle_signal_does_not_require_bruteforce_live() {
    // The handle-table channel is independent of the bruteforce channel: a
    // PID referenced in the handle table but absent from every enumeration
    // API is a signal on its own, whether or not the separate OpenProcess
    // bruteforce sweep also happened to confirm it (that's what `live`/
    // hiddenBruteforce tracks). Requiring `live` here would make this
    // signal unreachable in ClassifyStable(), since satisfying it would
    // always also satisfy the higher-precedence HiddenBruteforce signal -
    // this was a dead-code bug in the original tool.
    RawSnapshot snap = CleanSnapshot({100, 200});
    snap.handleTable.insert(777);

    auto c = Classify(snap);
    assert(c.hiddenHandle == std::set<Pid>({777}));
}

void test_classify_ghost_window_does_not_require_live() {
    RawSnapshot snap = CleanSnapshot({100, 200});
    snap.windowOwners.insert(888); // owns a window, missing from every APL
    // source. Note: ghost windows are flagged even without a `live` entry -
    // matching the original tool, final liveness is re-checked later by
    // ClassifyStable's injected isAlive(), not here.

    auto c = Classify(snap);
    assert(c.ghostWindow == std::set<Pid>({888}));
}

void test_classify_pid_visible_in_any_apl_source_is_never_a_candidate() {
    RawSnapshot snap = CleanSnapshot({100});
    snap.ntQsi.insert(999); // visible via NtQuerySystemInformation only
    snap.live.insert(999);
    snap.handleTable.insert(999);
    snap.windowOwners.insert(999);

    auto c = Classify(snap);
    assert(c.hiddenBruteforce.empty());
    assert(c.hiddenHandle.empty());
    assert(c.ghostWindow.empty());
}

void test_classify_stable_requires_the_signal_in_both_passes() {
    RawSnapshot snapA = CleanSnapshot({100});
    snapA.live.insert(42); // candidate in pass 1 only (e.g. a short-lived
    // process that happened to exist for one pass) - must be rejected.
    RawSnapshot snapB = CleanSnapshot({100}); // pass 2: 42 is gone.

    auto c1 = Classify(snapA);
    auto c2 = Classify(snapB);
    auto hits = ClassifyStable(c1, c2, [](Pid) { return true; });

    assert(hits.empty());
}

void test_classify_stable_true_positive_is_reported_once() {
    RawSnapshot snapA = CleanSnapshot({100});
    snapA.live.insert(42);
    RawSnapshot snapB = CleanSnapshot({100});
    snapB.live.insert(42); // stable across both passes.

    auto c1 = Classify(snapA);
    auto c2 = Classify(snapB);
    auto hits = ClassifyStable(c1, c2, [](Pid) { return true; });

    assert(hits.size() == 1);
    assert(hits[0].pid == 42);
    assert(hits[0].reason == DkomHitReason::HiddenBruteforce);
    assert(hits[0].stableInBruteforce);
    assert(!hits[0].stableInHandleTable);
    assert(!hits[0].stableInWindows);
}

void test_classify_stable_rejects_a_pid_that_died_before_final_check() {
    // Stable across both passes, but by the time ClassifyStable's final
    // liveness gate runs the process has exited - must not be reported.
    RawSnapshot snapA = CleanSnapshot({100});
    snapA.live.insert(42);
    RawSnapshot snapB = CleanSnapshot({100});
    snapB.live.insert(42);

    auto c1 = Classify(snapA);
    auto c2 = Classify(snapB);
    auto hits = ClassifyStable(c1, c2, [](Pid pid) { return pid != 42; });

    assert(hits.empty());
}

void test_classify_stable_precedence_bruteforce_over_handle_over_window() {
    // A PID that fires all three signals must be reported once, as the
    // highest-precedence reason (bruteforce), matching the original tool.
    RawSnapshot snapA = CleanSnapshot({100});
    snapA.live.insert(42);
    snapA.handleTable.insert(42);
    snapA.windowOwners.insert(42);
    RawSnapshot snapB = snapA;

    auto c1 = Classify(snapA);
    auto c2 = Classify(snapB);
    auto hits = ClassifyStable(c1, c2, [](Pid) { return true; });

    assert(hits.size() == 1);
    assert(hits[0].reason == DkomHitReason::HiddenBruteforce);
    assert(hits[0].stableInBruteforce);
    assert(hits[0].stableInHandleTable);
    assert(hits[0].stableInWindows);
}

void test_classify_stable_handle_only_signal() {
    RawSnapshot snapA = CleanSnapshot({100});
    snapA.handleTable.insert(55); // handle-table signal only, no bruteforce `live` entry
    RawSnapshot snapB = snapA;

    auto c1 = Classify(snapA);
    auto c2 = Classify(snapB);
    auto hits = ClassifyStable(c1, c2, [](Pid) { return true; });

    assert(hits.size() == 1);
    assert(hits[0].reason == DkomHitReason::HiddenHandle);
}

void test_classify_stable_ghost_window_only_signal() {
    RawSnapshot snapA = CleanSnapshot({100});
    snapA.windowOwners.insert(77);
    RawSnapshot snapB = snapA;

    auto c1 = Classify(snapA);
    auto c2 = Classify(snapB);
    auto hits = ClassifyStable(c1, c2, [](Pid) { return true; });

    assert(hits.size() == 1);
    assert(hits[0].reason == DkomHitReason::GhostWindow);
    assert(hits[0].stableInWindows);
}

void test_classify_stable_multiple_independent_hits() {
    RawSnapshot snapA = CleanSnapshot({100});
    snapA.live.insert(1);
    snapA.windowOwners.insert(2);
    RawSnapshot snapB = snapA;

    auto c1 = Classify(snapA);
    auto c2 = Classify(snapB);
    auto hits = ClassifyStable(c1, c2, [](Pid) { return true; });

    assert(hits.size() == 2);
}

} // namespace

int main() {
    test_classify_clean_system_has_no_candidates();
    test_classify_flags_live_pid_missing_from_every_enum_api();
    test_classify_handle_signal_does_not_require_bruteforce_live();
    test_classify_ghost_window_does_not_require_live();
    test_classify_pid_visible_in_any_apl_source_is_never_a_candidate();
    test_classify_stable_requires_the_signal_in_both_passes();
    test_classify_stable_true_positive_is_reported_once();
    test_classify_stable_rejects_a_pid_that_died_before_final_check();
    test_classify_stable_precedence_bruteforce_over_handle_over_window();
    test_classify_stable_handle_only_signal();
    test_classify_stable_ghost_window_only_signal();
    test_classify_stable_multiple_independent_hits();
    std::printf("All analysis tests passed.\n");
    return 0;
}
