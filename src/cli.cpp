#include "cli.hpp"

#include <cstdlib>
#include <sstream>

namespace unhide {
namespace {

bool ParseUInt(const std::string& text, unsigned long& out) {
    if (text.empty()) return false;
    char* end = nullptr;
    unsigned long value = std::strtoul(text.c_str(), &end, 10);
    if (end == text.c_str() || *end != '\0') return false;
    out = value;
    return true;
}

} // namespace

CliOptions ParseArgs(int argc, char** argv) {
    CliOptions opts;

    auto needValue = [&](int i, const char* flag) -> std::optional<std::string> {
        if (i + 1 >= argc) {
            opts.parseError = true;
            opts.parseErrorMessage = std::string(flag) + " requires a value";
            return std::nullopt;
        }
        return std::string(argv[i + 1]);
    };

    for (int i = 0; i < argc && !opts.parseError; i++) {
        std::string arg = argv[i];

        if (arg == "--help" || arg == "-h") {
            opts.showHelp = true;
        } else if (arg == "--version" || arg == "-V") {
            opts.showVersion = true;
        } else if (arg == "--no-pause") {
            opts.noPause = true;
        } else if (arg == "--skip-bruteforce") {
            opts.scan.collection.skipBruteforce = true;
        } else if (arg == "--json") {
            auto value = needValue(i, "--json");
            if (!value) break;
            opts.jsonPath = *value;
            i++;
        } else if (arg == "--delay-ms") {
            auto value = needValue(i, "--delay-ms");
            if (!value) break;
            unsigned long n = 0;
            if (!ParseUInt(*value, n)) {
                opts.parseError = true;
                opts.parseErrorMessage = "--delay-ms expects a non-negative integer, got '" + *value + "'";
                break;
            }
            opts.scan.delayMs = static_cast<int>(n);
            i++;
        } else if (arg == "--pid-min") {
            auto value = needValue(i, "--pid-min");
            if (!value) break;
            unsigned long n = 0;
            if (!ParseUInt(*value, n)) {
                opts.parseError = true;
                opts.parseErrorMessage = "--pid-min expects a non-negative integer, got '" + *value + "'";
                break;
            }
            opts.scan.collection.pidMin = static_cast<Pid>(n);
            i++;
        } else if (arg == "--pid-max") {
            auto value = needValue(i, "--pid-max");
            if (!value) break;
            unsigned long n = 0;
            if (!ParseUInt(*value, n)) {
                opts.parseError = true;
                opts.parseErrorMessage = "--pid-max expects a non-negative integer, got '" + *value + "'";
                break;
            }
            opts.scan.collection.pidMax = static_cast<Pid>(n);
            i++;
        } else if (arg == "--pid-step") {
            auto value = needValue(i, "--pid-step");
            if (!value) break;
            unsigned long n = 0;
            if (!ParseUInt(*value, n)) {
                opts.parseError = true;
                opts.parseErrorMessage = "--pid-step expects a non-negative integer, got '" + *value + "'";
                break;
            }
            opts.scan.collection.pidStep = static_cast<Pid>(n);
            i++;
        } else if (arg == "--threads") {
            auto value = needValue(i, "--threads");
            if (!value) break;
            unsigned long n = 0;
            if (!ParseUInt(*value, n)) {
                opts.parseError = true;
                opts.parseErrorMessage = "--threads expects a non-negative integer, got '" + *value + "'";
                break;
            }
            opts.scan.collection.threads = static_cast<unsigned>(n);
            i++;
        } else {
            opts.parseError = true;
            opts.parseErrorMessage = "unknown option '" + arg + "'";
        }
    }

    return opts;
}

std::string HelpText() {
    return
        "unhide-tool - detects processes hidden via DKOM by cross-checking\n"
        "independent Windows process-enumeration sources.\n"
        "\n"
        "Usage: unhide-tool [options]\n"
        "\n"
        "Options:\n"
        "  -h, --help              Show this help and exit\n"
        "  -V, --version           Show version and exit\n"
        "  --json <path>           Also write a machine-readable JSON report\n"
        "  --delay-ms <n>          Gap between the two scan passes, in ms (default 150)\n"
        "  --pid-min <n>           Lowest PID probed by the bruteforce channel (default 8)\n"
        "  --pid-max <n>           Highest PID probed by the bruteforce channel (default 65535)\n"
        "  --pid-step <n>          Stride between probed PIDs (default 4 - Windows PIDs are\n"
        "                          always multiples of 4; use 1 to probe every integer)\n"
        "  --threads <n>           Worker threads for the bruteforce sweep (default: auto)\n"
        "  --skip-bruteforce       Skip the OpenProcess PID-sweep channel (faster, less thorough)\n"
        "  --no-pause              Don't wait for a keypress before exiting\n"
        "\n"
        "Exit codes: 0 clean, 1 hidden process(es) found, 2 usage error, 3 no source available.\n";
}

std::string VersionText() {
    return "unhide-tool 2.0.0\n";
}

std::string ReasonLabel(DkomHitReason reason) {
    switch (reason) {
        case DkomHitReason::HiddenBruteforce: return "hidden (PID bruteforce)";
        case DkomHitReason::HiddenHandle: return "hidden (handle table)";
        case DkomHitReason::GhostWindow: return "ghost window";
        case DkomHitReason::None: default: return "unknown";
    }
}

namespace {

std::string JsonEscape(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (char ch : in) {
        switch (ch) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(ch) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", ch);
                    out += buf;
                } else {
                    out += ch;
                }
        }
    }
    return out;
}

} // namespace

std::string ToJson(const ScanResult& result) {
    std::ostringstream os;
    os << "{\n";
    os << "  \"summary\": {\n";
    os << "    \"enumProcCount\": " << result.summary.enumProcCount << ",\n";
    os << "    \"toolhelpCount\": " << result.summary.toolhelpCount << ",\n";
    os << "    \"ntQsiCount\": " << result.summary.ntQsiCount << ",\n";
    os << "    \"windowCount\": " << result.summary.windowCount << ",\n";
    os << "    \"bruteforceCount\": " << result.summary.bruteforceCount << ",\n";
    os << "    \"elapsedMs\": " << result.summary.elapsedMs << ",\n";
    os << "    \"anySourceWorked\": " << (result.summary.anySourceWorked ? "true" : "false") << ",\n";
    os << "    \"enumProcOk\": " << (result.summary.enumProcOk ? "true" : "false") << ",\n";
    os << "    \"toolhelpOk\": " << (result.summary.toolhelpOk ? "true" : "false") << ",\n";
    os << "    \"ntQsiOk\": " << (result.summary.ntQsiOk ? "true" : "false") << ",\n";
    os << "    \"handleTableOk\": " << (result.summary.handleTableOk ? "true" : "false") << ",\n";
    os << "    \"windowsOk\": " << (result.summary.windowsOk ? "true" : "false") << "\n";
    os << "  },\n";
    os << "  \"hits\": [";
    for (size_t i = 0; i < result.hits.size(); i++) {
        const auto& h = result.hits[i];
        os << (i == 0 ? "\n" : ",\n");
        os << "    {\n";
        os << "      \"pid\": " << h.hit.pid << ",\n";
        os << "      \"name\": \"" << JsonEscape(h.name) << "\",\n";
        os << "      \"reason\": \"" << ReasonLabel(h.hit.reason) << "\",\n";
        os << "      \"stableInBruteforce\": " << (h.hit.stableInBruteforce ? "true" : "false") << ",\n";
        os << "      \"stableInHandleTable\": " << (h.hit.stableInHandleTable ? "true" : "false") << ",\n";
        os << "      \"stableInWindows\": " << (h.hit.stableInWindows ? "true" : "false") << "\n";
        os << "    }";
    }
    os << (result.hits.empty() ? "]\n" : "\n  ]\n");
    os << "}\n";
    return os.str();
}

} // namespace unhide
