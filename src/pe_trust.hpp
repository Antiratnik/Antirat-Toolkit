#pragma once

#include "common.hpp"
#include <filesystem>

namespace antirat {

TrustStatus VerifyFileTrust(const std::wstring& file_path);
bool IsVerifiedSystemBinary(const std::wstring& file_path);
bool IsOwnedByTrustedInstaller(const std::wstring& file_path);
PEAnalysis AnalyzePEFile(const std::filesystem::path& file_path);

}
