#pragma once

#include "scanner.hpp"

#include <optional>
#include <string>

namespace unhide {

struct CliOptions {
    ScanOptions scan;
    std::optional<std::string> jsonPath;
    bool noPause = false;
    bool showHelp = false;
    bool showVersion = false;
    bool parseError = false;
    std::string parseErrorMessage;
};

// Parses argv (argv[0] excluded - pass argc/argv straight from main, it
// skips index 0 itself). Pure string/number parsing, no Windows API: fully
// unit-testable.
CliOptions ParseArgs(int argc, char** argv);

std::string HelpText();
std::string VersionText();

std::string ReasonLabel(DkomHitReason reason);

// Renders a finished ScanResult as a single JSON object, with no external
// dependency (manual, minimal escaping - this tool has one simple, fully
// controlled shape to serialize).
std::string ToJson(const ScanResult& result);

} // namespace unhide
