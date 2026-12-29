// Light or dark, and the accent colour: what the user has chosen in Windows' settings. The app's own pages go by it, so that
// they look like Windows' (Look.kt).
#pragma once
#include "../nt.hpp"
#include "../registry.hpp"

namespace pn {

// What the registry says now is put where the host finds it for the app. In a session's first process, when the registry is
// there, and after a change.
void colors_tell();
void color_was_set(const RegNode& key, const std::u16string& name);  // some value was

}  // namespace pn
