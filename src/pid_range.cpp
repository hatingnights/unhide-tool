#include "pid_range.hpp"

namespace unhide {

std::vector<Pid> PidRange(Pid min, Pid max, Pid step) {
    std::vector<Pid> result;
    if (min > max) return result;
    if (step == 0) step = 1;

    for (Pid pid = min; pid <= max;) {
        result.push_back(pid);
        if (max - pid < step) break; // next step would overshoot past max
        pid += step;
    }

    if (result.back() != max) {
        result.push_back(max);
    }

    return result;
}

} // namespace unhide
