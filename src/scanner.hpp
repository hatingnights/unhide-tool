#pragma once

#include "collectors.hpp"
#include "unhide/analysis.hpp"

#include <string>
#include <vector>

namespace unhide {

struct ScanOptions {
    CollectionOptions collection;
    int delayMs = 150; // gap between the two passes, to reject transient races
};

struct ScanSummary {
    size_t enumProcCount = 0;
    size_t toolhelpCount = 0;
    size_t ntQsiCount = 0;
    size_t windowCount = 0;
    size_t bruteforceCount = 0;
    long long elapsedMs = 0;
    bool anySourceWorked = true;
};

struct NamedHit {
    DkomHit hit;
    std::string name;
};

struct ScanResult {
    ScanSummary summary;
    std::vector<NamedHit> hits;
};

// Runs the full two-pass DKOM scan: collect, wait, collect again, classify,
// keep only stable+still-alive signals, resolve names for anything found.
ScanResult RunScan(const ScanOptions& options);

} // namespace unhide
