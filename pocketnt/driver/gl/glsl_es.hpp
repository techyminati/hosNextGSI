// Desktop GLSL (1.10..4.60, including 3.2+ core/compatibility) -> GLSL ES 3.00/3.10 translator
// for PocketNT's OpenGL 3+ daemon.
// Translates desktop `#version` headers into `#version 300 es` (or `#version 310 es` when requested),
// adds default precision qualifiers for fragment shaders when missing, maps legacy 1.x qualifiers and
// sampling builtins (`attribute`, `varying`, `gl_FragColor`, `gl_FragData[N]`, `texture2D`, etc.),
// and strips desktop-only qualifiers/extensions that GLSL ES 3.00 rejects.
#pragma once

#include <string>

namespace pntgl {

// Translates a GLSL shader source string for Android OpenGL ES 3.00 compilation.
// Already-ES 3.x shaders are returned unchanged.
std::string translate_glsl_to_es3(const std::string& src, bool is_fragment);

// Translates a GLSL shader source string targeting `target_es_version` (300 or 310).
// When targeting ES 3.10, explicit `layout(binding = N)` and `std430` qualifiers are preserved.
std::string translate_glsl_to_es(const std::string& src, bool is_fragment, int target_es_version);

}  // namespace pntgl
