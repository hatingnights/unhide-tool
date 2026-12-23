#pragma once

// Pure PID-range generation - no Windows API, unit-testable.

#include "unhide/analysis.hpp"

#include <vector>

namespace unhide {

// Every PID from `min` to `max` inclusive, stepping by `step` (a step of 0
// is treated as 1). `max` itself is always included even if it doesn't
// land exactly on the stride, so a caller-specified upper bound is never
// silently under-covered. Empty if min > max.
//
// A step of 4 (the default used by the bruteforce collector) still covers
// every PID that can actually exist: Windows NT allocates process and
// thread IDs as multiples of 4. Testing the other three integers out of
// every four is wasted work this tool used to do unconditionally.
std::vector<Pid> PidRange(Pid min, Pid max, Pid step);

} // namespace unhide
