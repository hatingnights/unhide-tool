#include "cli.hpp"
#include "collectors.hpp"
#include "scanner.hpp"

#include <cstdio>
#include <fstream>
#include <io.h>

using namespace unhide;

namespace {

bool StdinIsInteractive() {
    return _isatty(_fileno(stdin)) != 0;
}

void PrintReport(const ScanResult& result) {
    std::printf(
        "[+] %zu procs | %zu wins | %lld ms\n",
        result.summary.bruteforceCount != 0 ? result.summary.bruteforceCount : result.summary.enumProcCount,
        result.summary.windowCount,
        result.summary.elapsedMs);

    if (result.hits.empty()) {
        std::printf("[+] No suspicious processes.\n");
        return;
    }

    std::printf("[+] Suspicious: %zu\n\n", result.hits.size());
    for (const auto& h : result.hits) {
        std::printf("[+]   %-6u  %s\n", h.hit.pid, h.name.c_str());
        std::printf("[+]          %s", ReasonLabel(h.hit.reason).c_str());
        if (h.hit.stableInBruteforce) std::printf(" | bruteforce");
        if (h.hit.stableInHandleTable) std::printf(" | handle table");
        if (h.hit.stableInWindows) std::printf(" | window");
        std::printf("\n");
    }
    std::printf("\n");
}

} // namespace

int main(int argc, char** argv) {
    CliOptions opts = ParseArgs(argc - 1, argc > 1 ? argv + 1 : nullptr);

    if (opts.showHelp) {
        std::fputs(HelpText().c_str(), stdout);
        return 0;
    }
    if (opts.showVersion) {
        std::fputs(VersionText().c_str(), stdout);
        return 0;
    }
    if (opts.parseError) {
        std::fprintf(stderr, "error: %s\n\n", opts.parseErrorMessage.c_str());
        std::fputs(HelpText().c_str(), stderr);
        return 2;
    }

    std::printf("\n[+] DKOM Scanner\n\n");

    if (!IsRunningElevated()) {
        std::printf(
            "[!] Not running elevated - handle-table visibility will be reduced.\n"
            "    Re-run from an Administrator console for full coverage.\n\n");
    }

    std::printf("[+] Scanning...\n");
    ScanResult result = RunScan(opts.scan);

    if (!result.summary.enumProcOk) std::printf("[!] EnumProcesses channel unavailable.\n");
    if (!result.summary.toolhelpOk) std::printf("[!] Toolhelp32 channel unavailable.\n");
    if (!result.summary.ntQsiOk) std::printf("[!] NtQuerySystemInformation channel unavailable - native process list and handle table are degraded.\n");
    if (!result.summary.handleTableOk) std::printf("[!] Handle-table channel unavailable.\n");
    if (!result.summary.windowsOk) std::printf("[!] EnumWindows channel unavailable.\n");

    PrintReport(result);

    if (opts.jsonPath) {
        std::ofstream out(*opts.jsonPath, std::ios::binary);
        if (out) {
            out << ToJson(result);
            std::printf("[+] JSON report written to %s\n", opts.jsonPath->c_str());
        } else {
            std::fprintf(stderr, "[!] Could not write JSON report to %s\n", opts.jsonPath->c_str());
        }
    }

    int exitCode = 0;
    if (!result.summary.anySourceWorked) {
        std::fprintf(stderr, "[!] FATAL: no enumeration source returned data.\n");
        exitCode = 3;
    } else if (!result.hits.empty()) {
        exitCode = 1;
    }

    if (!opts.noPause && StdinIsInteractive()) {
        std::printf("[+] Press any key to exit.\n");
        std::getchar();
    }

    return exitCode;
}
