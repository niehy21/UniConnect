#pragma once
#include <string>

namespace ec {
bool startupEnabled();
bool setStartup(bool enabled, std::wstring& error);
} // namespace ec
