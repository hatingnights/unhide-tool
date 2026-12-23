#include "unhide/analysis.hpp"

namespace unhide {

Classification Classify(const RawSnapshot& snapshot) {
    Classification c;

    c.aplUnion = snapshot.enumProc;
    c.aplUnion.insert(snapshot.toolhelp.begin(), snapshot.toolhelp.end());
    c.aplUnion.insert(snapshot.ntQsi.begin(), snapshot.ntQsi.end());

    for (Pid pid : snapshot.live) {
        if (!c.aplUnion.count(pid)) {
            c.hiddenBruteforce.insert(pid);
        }
    }

    for (Pid pid : snapshot.handleTable) {
        if (!c.aplUnion.count(pid)) {
            c.hiddenHandle.insert(pid);
        }
    }

    for (Pid pid : snapshot.windowOwners) {
        if (!c.aplUnion.count(pid)) {
            c.ghostWindow.insert(pid);
        }
    }

    return c;
}

namespace {

void CollectCandidates(const Classification& c, std::set<Pid>& out) {
    out.insert(c.hiddenBruteforce.begin(), c.hiddenBruteforce.end());
    out.insert(c.hiddenHandle.begin(), c.hiddenHandle.end());
    out.insert(c.ghostWindow.begin(), c.ghostWindow.end());
}

} // namespace

std::vector<DkomHit> ClassifyStable(
    const Classification& first,
    const Classification& second,
    const std::function<bool(Pid)>& isAlive) {
    std::set<Pid> candidates;
    CollectCandidates(first, candidates);
    CollectCandidates(second, candidates);

    std::vector<DkomHit> hits;
    for (Pid pid : candidates) {
        // Must be absent from the normal enumeration APIs in BOTH passes -
        // a PID that briefly vanished from one API due to an enumeration
        // race, but is otherwise visible, is not a DKOM signal.
        if (first.aplUnion.count(pid) || second.aplUnion.count(pid)) {
            continue;
        }

        const bool stableBrute = first.hiddenBruteforce.count(pid) && second.hiddenBruteforce.count(pid);
        const bool stableHandle = first.hiddenHandle.count(pid) && second.hiddenHandle.count(pid);
        const bool stableWindow = first.ghostWindow.count(pid) && second.ghostWindow.count(pid);

        if (!stableBrute && !stableHandle && !stableWindow) {
            continue; // not stable in either pass - likely an enumeration race.
        }

        if (!isAlive(pid)) {
            continue; // gone by the time we did the final check - don't report it.
        }

        DkomHit hit;
        hit.pid = pid;
        hit.stableInBruteforce = stableBrute;
        hit.stableInHandleTable = stableHandle;
        hit.stableInWindows = stableWindow;

        // Precedence matches the original tool: bruteforce > handle table > window.
        if (stableBrute) {
            hit.reason = DkomHitReason::HiddenBruteforce;
        } else if (stableHandle) {
            hit.reason = DkomHitReason::HiddenHandle;
        } else {
            hit.reason = DkomHitReason::GhostWindow;
        }

        hits.push_back(hit);
    }

    return hits;
}

} // namespace unhide
