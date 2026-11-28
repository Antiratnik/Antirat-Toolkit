#pragma once

#include <filesystem>

namespace antirat {

int RunMockImplantPayload();

int RunLiveSelfTest(const std::filesystem::path& self_exe,
                    const std::filesystem::path& rules_dir,
                    const std::filesystem::path& quarantine_dir);

}
