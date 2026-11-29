#pragma once

#include "common.hpp"
#include <vector>

namespace antirat {

class HvncAndIpcScanner {
public:
    std::vector<Finding> RunAll() const;

private:
    void ScanWindowStationDesktops(std::vector<Finding>& out) const;
    void ScanNamedPipesForRatIpc(std::vector<Finding>& out) const;
    void ScanLiveRatMutexes(std::vector<Finding>& out) const;
    void ScanHiddenProcesses(std::vector<Finding>& out) const;
};

}
