#include "scanner.hpp"

#include <chrono>
#include <thread>

namespace unhide {

ScanResult RunScan(const ScanOptions& options) {
    auto start = std::chrono::steady_clock::now();

    CollectionResult pass1 = CollectOnePass(options.collection);
    std::this_thread::sleep_for(std::chrono::milliseconds(options.delayMs));
    CollectionResult pass2 = CollectOnePass(options.collection);

    ScanResult result;
    result.summary.enumProcCount = pass1.snapshot.enumProc.size();
    result.summary.toolhelpCount = pass1.snapshot.toolhelp.size();
    result.summary.ntQsiCount = pass1.snapshot.ntQsi.size();
    result.summary.windowCount = pass1.snapshot.windowOwners.size();
    result.summary.bruteforceCount = pass1.snapshot.live.size();

    result.summary.enumProcOk = pass1.diag.enumProcOk;
    result.summary.toolhelpOk = pass1.diag.toolhelpOk;
    result.summary.ntQsiOk = pass1.diag.ntQsiOk;
    result.summary.handleTableOk = pass1.diag.handleTableOk;
    result.summary.windowsOk = pass1.diag.windowsOk;

    result.summary.anySourceWorked =
        pass1.diag.enumProcOk || pass1.diag.toolhelpOk || pass1.diag.ntQsiOk ||
        pass1.diag.windowsOk || !pass1.snapshot.live.empty();

    if (result.summary.anySourceWorked) {
        Classification c1 = Classify(pass1.snapshot);
        Classification c2 = Classify(pass2.snapshot);

        auto hits = ClassifyStable(c1, c2, ProcessExists);
        for (const auto& hit : hits) {
            result.hits.push_back(NamedHit{hit, ResolveProcessName(hit.pid, pass1.names, pass2.names)});
        }
    }

    auto end = std::chrono::steady_clock::now();
    result.summary.elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count();
    return result;
}

} // namespace unhide
