#include "../src/cli.hpp"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace unhide;

namespace {

// Builds an argv-like array (without argv[0], matching ParseArgs's contract)
// from string literals, for convenient test setup.
template <size_t N>
std::vector<char*> MakeArgv(const char* (&args)[N]) {
    std::vector<char*> v;
    for (const char* a : args) v.push_back(const_cast<char*>(a));
    return v;
}

void test_no_args_uses_defaults() {
    auto opts = ParseArgs(0, nullptr);

    assert(!opts.parseError);
    assert(!opts.showHelp);
    assert(!opts.showVersion);
    assert(!opts.noPause);
    assert(!opts.jsonPath.has_value());
    assert(opts.scan.delayMs == 150);
    assert(opts.scan.collection.pidMin == 8);
    assert(opts.scan.collection.pidMax == 65535);
    assert(!opts.scan.collection.skipBruteforce);
}

void test_help_flag() {
    const char* args[] = {"--help"};
    auto argv = MakeArgv(args);
    auto opts = ParseArgs(1, argv.data());
    assert(opts.showHelp && !opts.parseError);

    const char* args2[] = {"-h"};
    auto argv2 = MakeArgv(args2);
    auto opts2 = ParseArgs(1, argv2.data());
    assert(opts2.showHelp);
}

void test_version_flag() {
    const char* args[] = {"--version"};
    auto argv = MakeArgv(args);
    auto opts = ParseArgs(1, argv.data());
    assert(opts.showVersion && !opts.parseError);
}

void test_no_pause_and_skip_bruteforce() {
    const char* args[] = {"--no-pause", "--skip-bruteforce"};
    auto argv = MakeArgv(args);
    auto opts = ParseArgs(2, argv.data());

    assert(!opts.parseError);
    assert(opts.noPause);
    assert(opts.scan.collection.skipBruteforce);
}

void test_numeric_options_parse() {
    const char* args[] = {"--delay-ms", "300", "--pid-min", "4", "--pid-max", "1000"};
    auto argv = MakeArgv(args);
    auto opts = ParseArgs(6, argv.data());

    assert(!opts.parseError);
    assert(opts.scan.delayMs == 300);
    assert(opts.scan.collection.pidMin == 4);
    assert(opts.scan.collection.pidMax == 1000);
}

void test_pid_step_defaults_to_four_and_is_overridable() {
    auto defaults = ParseArgs(0, nullptr);
    assert(defaults.scan.collection.pidStep == 4);

    const char* args[] = {"--pid-step", "1"};
    auto argv = MakeArgv(args);
    auto opts = ParseArgs(2, argv.data());
    assert(!opts.parseError);
    assert(opts.scan.collection.pidStep == 1);
}

void test_threads_option_parses_and_defaults_to_auto() {
    auto defaults = ParseArgs(0, nullptr);
    assert(defaults.scan.collection.threads == 0); // 0 = auto

    const char* args[] = {"--threads", "8"};
    auto argv = MakeArgv(args);
    auto opts = ParseArgs(2, argv.data());
    assert(!opts.parseError);
    assert(opts.scan.collection.threads == 8);
}

void test_json_path_option() {
    const char* args[] = {"--json", "report.json"};
    auto argv = MakeArgv(args);
    auto opts = ParseArgs(2, argv.data());

    assert(!opts.parseError);
    assert(opts.jsonPath.has_value());
    assert(*opts.jsonPath == "report.json");
}

void test_unknown_flag_is_a_parse_error() {
    const char* args[] = {"--definitely-not-a-flag"};
    auto argv = MakeArgv(args);
    auto opts = ParseArgs(1, argv.data());

    assert(opts.parseError);
    assert(!opts.parseErrorMessage.empty());
}

void test_option_missing_its_value_is_a_parse_error() {
    const char* args[] = {"--delay-ms"};
    auto argv = MakeArgv(args);
    auto opts = ParseArgs(1, argv.data());
    assert(opts.parseError);
}

void test_option_with_non_numeric_value_is_a_parse_error() {
    const char* args[] = {"--delay-ms", "soon"};
    auto argv = MakeArgv(args);
    auto opts = ParseArgs(2, argv.data());
    assert(opts.parseError);
}

void test_reason_labels_are_all_distinct_and_non_empty() {
    std::string a = ReasonLabel(DkomHitReason::HiddenBruteforce);
    std::string b = ReasonLabel(DkomHitReason::HiddenHandle);
    std::string c = ReasonLabel(DkomHitReason::GhostWindow);
    assert(!a.empty() && !b.empty() && !c.empty());
    assert(a != b && b != c && a != c);
}

void test_json_rendering_is_well_formed_and_contains_expected_fields() {
    ScanResult result;
    result.summary.enumProcCount = 10;
    result.summary.bruteforceCount = 11;
    result.summary.elapsedMs = 42;

    NamedHit hit;
    hit.hit.pid = 1234;
    hit.hit.reason = DkomHitReason::HiddenHandle;
    hit.hit.stableInHandleTable = true;
    hit.name = "suspicious.exe";
    result.hits.push_back(hit);

    std::string json = ToJson(result);

    // Not a full JSON parser - just check it balances braces/brackets and
    // contains the fields we rendered, since this tool has no JSON
    // dependency to parse with.
    int depth = 0;
    for (char ch : json) {
        if (ch == '{' || ch == '[') depth++;
        if (ch == '}' || ch == ']') depth--;
        assert(depth >= 0);
    }
    assert(depth == 0);

    assert(json.find("\"pid\": 1234") != std::string::npos);
    assert(json.find("suspicious.exe") != std::string::npos);
    assert(json.find("\"elapsedMs\": 42") != std::string::npos);
}

void test_json_rendering_includes_channel_diagnostics() {
    ScanResult result;
    result.summary.ntQsiOk = false;
    result.summary.handleTableOk = false;

    std::string json = ToJson(result);
    assert(json.find("\"ntQsiOk\": false") != std::string::npos);
    assert(json.find("\"handleTableOk\": false") != std::string::npos);
    assert(json.find("\"enumProcOk\": true") != std::string::npos);
}

void test_json_rendering_escapes_quotes_and_backslashes_in_names() {
    ScanResult result;
    NamedHit hit;
    hit.hit.pid = 1;
    hit.name = "weird\"name\\.exe";
    result.hits.push_back(hit);

    std::string json = ToJson(result);
    assert(json.find("weird\\\"name\\\\.exe") != std::string::npos);
}

} // namespace

int main() {
    test_no_args_uses_defaults();
    test_help_flag();
    test_version_flag();
    test_no_pause_and_skip_bruteforce();
    test_numeric_options_parse();
    test_pid_step_defaults_to_four_and_is_overridable();
    test_threads_option_parses_and_defaults_to_auto();
    test_json_path_option();
    test_unknown_flag_is_a_parse_error();
    test_option_missing_its_value_is_a_parse_error();
    test_option_with_non_numeric_value_is_a_parse_error();
    test_reason_labels_are_all_distinct_and_non_empty();
    test_json_rendering_is_well_formed_and_contains_expected_fields();
    test_json_rendering_includes_channel_diagnostics();
    test_json_rendering_escapes_quotes_and_backslashes_in_names();
    std::printf("All CLI tests passed.\n");
    return 0;
}
