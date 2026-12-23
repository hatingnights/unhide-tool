#include "../src/pid_range.hpp"

#include <cassert>
#include <cstdio>

using namespace unhide;

namespace {

void test_empty_when_min_greater_than_max() {
    assert(PidRange(10, 5, 4).empty());
}

void test_single_pid_when_min_equals_max() {
    auto r = PidRange(5, 5, 4);
    assert(r == std::vector<Pid>({5}));
}

void test_steps_by_four_and_lands_exactly_on_max() {
    auto r = PidRange(8, 20, 4);
    assert(r == std::vector<Pid>({8, 12, 16, 20}));
}

void test_steps_by_four_and_still_includes_a_max_off_the_stride() {
    // 8, 12, 16 are on the stride; 20 would be next but exceeds 19, so the
    // exact requested upper bound (19) must still be included explicitly.
    auto r = PidRange(8, 19, 4);
    assert(r == std::vector<Pid>({8, 12, 16, 19}));
}

void test_step_zero_is_treated_as_one() {
    auto r = PidRange(8, 11, 0);
    assert(r == std::vector<Pid>({8, 9, 10, 11}));
}

void test_step_one_covers_every_integer() {
    auto r = PidRange(100, 103, 1);
    assert(r == std::vector<Pid>({100, 101, 102, 103}));
}

void test_realistic_default_range_is_shorter_with_step_four() {
    auto fullSweep = PidRange(8, 65535, 1);
    auto strided = PidRange(8, 65535, 4);
    assert(strided.size() < fullSweep.size());
    // Roughly a quarter: within a small tolerance for the forced max entry.
    assert(strided.size() <= fullSweep.size() / 4 + 2);
}

} // namespace

int main() {
    test_empty_when_min_greater_than_max();
    test_single_pid_when_min_equals_max();
    test_steps_by_four_and_lands_exactly_on_max();
    test_steps_by_four_and_still_includes_a_max_off_the_stride();
    test_step_zero_is_treated_as_one();
    test_step_one_covers_every_integer();
    test_realistic_default_range_is_shorter_with_step_four();
    std::printf("All pid_range tests passed.\n");
    return 0;
}
