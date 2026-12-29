// SPDX-License-Identifier: AGPL-3.0-only
// From Droidmony's native/gpu.cc.
// hosnext-gpu: what the driver HarmonyOS draws with (Mesa's Turnip) has to know about Android's, as
// NAME=value for its environment. It says nothing on every GPU but an Adreno 740 whose Android
// driver differs from what Mesa expects.
//
// Register b602 (TPL1_DBG_ECO_CNTL1) belongs to the whole GPU, not to one program. Its bit 18 says
// how compressed pictures are read, and Android's drivers for the 740 differ: some set it, some do
// not. If the two drivers disagree, blocks go missing for single frames. The kernel does not let a
// program read the register, so Android's driver draws one point here, and the commands it wrote
// for that are looked into.
#include <EGL/egl.h>
#include <GLES2/gl2.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

namespace {

constexpr uint32_t kRegister = 0xb602, kBit = 1u << 18;
constexpr size_t kPart = 1 << 16;

int gWith = 0, gWithout = 0;

// The check bit of a command's head.
uint32_t odd(uint32_t v) {
    return ~__builtin_popcount(v) & 1;
}

// The commands name a register in one of two ways: in a list of pairs of register and value, or in
// a head (type 4) with the first register and how many values follow.
void look(const uint32_t* m, size_t n) {
    for (size_t i = 0; i + 1 < n; i++) {
        const uint32_t h = m[i];
        size_t k = 0;
        if (h == kRegister) {
            k = 1;
        } else if (h >> 28 == 4) {
            const uint32_t count = h & 0x7f, first = h >> 8 & 0x3ffff;
            if (first <= kRegister && kRegister < first + count && (h >> 7 & 1) == odd(count) &&
                (h >> 27 & 1) == odd(first)) {
                k = 1 + kRegister - first;
            }
        }
        if (k && i + k < n && !(m[i + k] >> 24)) ++(m[i + k] & kBit ? gWith : gWithout);
    }
}

// Looks into the memory the GPU and this process share. Read through the kernel: other threads may
// give a part of it back at any moment.
void lookAtCommands() {
    FILE* maps = fopen("/proc/self/maps", "re");
    if (!maps) return;
    static uint32_t part[kPart / 4];
    char line[512];
    while (fgets(line, sizeof line, maps)) {
        uint64_t at, end;
        char rights[8];
        if (!strstr(line, "/dev/kgsl-3d0") ||
            sscanf(line, "%" SCNx64 "-%" SCNx64 " %7s", &at, &end, rights) != 3 ||
            rights[0] != 'r' || end - at > 16 << 20) {  // larger ones are pictures
            continue;
        }
        for (; at < end; at += kPart) {
            const iovec to{part, kPart};
            const iovec from{reinterpret_cast<void*>(at), end - at < kPart ? end - at : kPart};
            const ssize_t n = process_vm_readv(getpid(), &to, 1, &from, 1, 0);
            if (n > 0) look(part, size_t(n) / 4);
        }
    }
    fclose(maps);
}

bool adreno740() {
    const char* name = reinterpret_cast<const char*>(glGetString(GL_RENDERER));
    return name && strstr(name, "Adreno") && strstr(name, "740");
}

}  // namespace

int main() {
    const EGLDisplay display = eglGetDisplay(EGL_DEFAULT_DISPLAY);
    if (!eglInitialize(display, nullptr, nullptr)) return 1;
    const EGLint want[] = {EGL_SURFACE_TYPE, EGL_PBUFFER_BIT, EGL_RENDERABLE_TYPE,
                           EGL_OPENGL_ES2_BIT, EGL_NONE};
    const EGLint size[] = {EGL_WIDTH, 16, EGL_HEIGHT, 16, EGL_NONE};
    const EGLint version[] = {EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE};
    EGLConfig config;
    EGLint count = 0;
    if (!eglChooseConfig(display, want, &config, 1, &count) || !count) return 1;
    const EGLSurface surface = eglCreatePbufferSurface(display, config, size);
    const EGLContext context = eglCreateContext(display, config, EGL_NO_CONTEXT, version);
    if (!surface || !context || !eglMakeCurrent(display, surface, surface, context)) return 1;
    if (!adreno740()) return 0;
    glClearColor(1, 0, 0, 1);
    glClear(GL_COLOR_BUFFER_BIT);
    uint32_t point;
    glReadPixels(0, 0, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, &point);
    lookAtCommands();
    if (gWith > gWithout) puts("FD_DEV_FEATURES=enable_tp_ubwc_flag_hint=1");
    return 0;
}
