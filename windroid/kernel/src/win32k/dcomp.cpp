// Where Direct3D's presents meet DirectComposition's surfaces. The surfaces themselves are the driver's (dcomp/).
#include "dcomp.hpp"

namespace pn::win32k {

std::shared_ptr<Frame> shown_frame(u64) { return nullptr; }
bool show_frame(u64, std::shared_ptr<Frame>) { return false; }
void show_texture(std::shared_ptr<Frame>) {}

}  // namespace pn::win32k
