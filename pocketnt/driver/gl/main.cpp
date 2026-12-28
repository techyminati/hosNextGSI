// pntgl: Android-side OpenGL ES 3.x probe and triangle self-test daemon.
// First step toward OpenGL 3+ for Windows programs (mGBA, Teeworlds, etc.):
// verifies hardware-accelerated EGL + GLES 3.x directly on the phone's GPU
// before adding the Windows ICD / GLSL translation layer.
//
// Usage:
//   pntgl --probe      prints vendor, renderer, version, glsl, GL 3.2+ capabilities, ok
//   pntgl --triangle   renders a 64x64 offscreen red triangle and verifies pixels
//   pntgl --gl32       runs an OpenGL 3.2+ (GLSL 150/330) VAO+VBO+UBO+texture test
#include "glsl_es.hpp"

#include <EGL/egl.h>
#include <GLES3/gl3.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

constexpr int kSize = 64;

struct EglContext {
    EGLDisplay display = EGL_NO_DISPLAY;
    EGLSurface surface = EGL_NO_SURFACE;
    EGLContext context = EGL_NO_CONTEXT;

    ~EglContext() {
        if (display != EGL_NO_DISPLAY) {
            eglMakeCurrent(display, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
            if (context != EGL_NO_CONTEXT) eglDestroyContext(display, context);
            if (surface != EGL_NO_SURFACE) eglDestroySurface(display, surface);
            eglTerminate(display);
        }
    }

    bool init(int width, int height) {
        display = eglGetDisplay(EGL_DEFAULT_DISPLAY);
        if (display == EGL_NO_DISPLAY) {
            std::puts("no: eglGetDisplay failed");
            return false;
        }
        EGLint major = 0, minor = 0;
        if (!eglInitialize(display, &major, &minor)) {
            std::puts("no: eglInitialize failed");
            return false;
        }
        if (!eglBindAPI(EGL_OPENGL_ES_API)) {
            std::puts("no: eglBindAPI(GLES) failed");
            return false;
        }

        const EGLint cfg_attr[] = {
            EGL_SURFACE_TYPE, EGL_PBUFFER_BIT,
            EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT,
            EGL_RED_SIZE, 8,
            EGL_GREEN_SIZE, 8,
            EGL_BLUE_SIZE, 8,
            EGL_ALPHA_SIZE, 8,
            EGL_NONE,
        };
        EGLConfig cfg = nullptr;
        EGLint num = 0;
        if (!eglChooseConfig(display, cfg_attr, &cfg, 1, &num) || num < 1) {
            std::puts("no: no EGL OpenGL ES 3 config");
            return false;
        }

        const EGLint pbuf_attr[] = {
            EGL_WIDTH, width,
            EGL_HEIGHT, height,
            EGL_NONE,
        };
        surface = eglCreatePbufferSurface(display, cfg, pbuf_attr);
        if (surface == EGL_NO_SURFACE) {
            std::puts("no: eglCreatePbufferSurface failed");
            return false;
        }

        const EGLint ctx_attr[] = {
            EGL_CONTEXT_CLIENT_VERSION, 3,
            EGL_NONE,
        };
        context = eglCreateContext(display, cfg, EGL_NO_CONTEXT, ctx_attr);
        if (context == EGL_NO_CONTEXT) {
            std::puts("no: eglCreateContext(ES3) failed");
            return false;
        }

        if (!eglMakeCurrent(display, surface, surface, context)) {
            std::puts("no: eglMakeCurrent failed");
            return false;
        }
        return true;
    }
};

GLuint compile_shader(GLenum type, const char* src) {
    GLuint sh = glCreateShader(type);
    if (!sh) return 0;
    glShaderSource(sh, 1, &src, nullptr);
    glCompileShader(sh);
    GLint ok = 0;
    glGetShaderiv(sh, GL_COMPILE_STATUS, &ok);
    if (!ok) {
        char log[512] = {};
        glGetShaderInfoLog(sh, sizeof(log) - 1, nullptr, log);
        std::printf("no: shader compile failed: %s\n", log);
        glDeleteShader(sh);
        return 0;
    }
    return sh;
}

int run_probe(EglContext& egl) {
    if (!egl.init(1, 1)) return 1;
    const auto str = [](GLenum e) {
        const GLubyte* s = glGetString(e);
        return s ? reinterpret_cast<const char*>(s) : "unknown";
    };
    GLint major = 0, minor = 0, max_tex = 0, max_ubo = 0;
    GLint max_attribs = 0, max_draw_buffers = 0, max_combined_tex = 0, max_samples = 0;
    glGetIntegerv(GL_MAJOR_VERSION, &major);
    glGetIntegerv(GL_MINOR_VERSION, &minor);
    glGetIntegerv(GL_MAX_TEXTURE_SIZE, &max_tex);
    glGetIntegerv(GL_MAX_UNIFORM_BLOCK_SIZE, &max_ubo);
    glGetIntegerv(GL_MAX_VERTEX_ATTRIBS, &max_attribs);
    glGetIntegerv(GL_MAX_DRAW_BUFFERS, &max_draw_buffers);
    glGetIntegerv(GL_MAX_COMBINED_TEXTURE_IMAGE_UNITS, &max_combined_tex);
    glGetIntegerv(GL_MAX_SAMPLES, &max_samples);
    const bool gl32_capable = major >= 3 && max_attribs >= 16 && max_draw_buffers >= 4;
    std::printf(
        "vendor %s\nrenderer %s\nversion %s\nglsl %s\ngles %d.%d\n"
        "gl_32_capable %s\nmax_texture %d\nmax_ubo %d\nmax_vertex_attribs %d\n"
        "max_draw_buffers %d\nmax_combined_tex_units %d\nmax_samples %d\nok\n",
        str(GL_VENDOR), str(GL_RENDERER), str(GL_VERSION), str(GL_SHADING_LANGUAGE_VERSION),
        major, minor, gl32_capable ? "yes" : "no", max_tex, max_ubo, max_attribs,
        max_draw_buffers, max_combined_tex, max_samples);
    return 0;
}

int run_triangle(EglContext& egl) {
    if (!egl.init(kSize, kSize)) return 1;
    const GLubyte* renderer = glGetString(GL_RENDERER);
    std::printf("gpu %s\n", renderer ? reinterpret_cast<const char*>(renderer) : "unknown");

    // Author as desktop OpenGL 3.3 Core and translate to GLSL ES 3.00 to test the full path.
    static const char* kVertSrc =
        "#version 330 core\n"
        "void main() {\n"
        "    vec2 p = vec2(0.0, 0.6);\n"
        "    if (gl_VertexID == 0) p = vec2(-0.6, -0.6);\n"
        "    else if (gl_VertexID == 1) p = vec2(0.6, -0.6);\n"
        "    gl_Position = vec4(p, 0.0, 1.0);\n"
        "}\n";
    static const char* kFragSrc =
        "#version 330 core\n"
        "out vec4 outColor;\n"
        "void main() {\n"
        "    outColor = vec4(1.0, 0.0, 0.0, 1.0);\n"
        "}\n";

    const std::string vs_es = pntgl::translate_glsl_to_es3(kVertSrc, false);
    const std::string fs_es = pntgl::translate_glsl_to_es3(kFragSrc, true);
    GLuint vs = compile_shader(GL_VERTEX_SHADER, vs_es.c_str());
    GLuint fs = vs ? compile_shader(GL_FRAGMENT_SHADER, fs_es.c_str()) : 0;
    if (!vs || !fs) {
        if (vs) glDeleteShader(vs);
        if (fs) glDeleteShader(fs);
        return 1;
    }

    GLuint prog = glCreateProgram();
    glAttachShader(prog, vs);
    glAttachShader(prog, fs);
    glLinkProgram(prog);
    glDeleteShader(vs);
    glDeleteShader(fs);

    GLint linked = 0;
    glGetProgramiv(prog, GL_LINK_STATUS, &linked);
    if (!linked) {
        char log[512] = {};
        glGetProgramInfoLog(prog, sizeof(log) - 1, nullptr, log);
        std::printf("no: program link failed: %s\n", log);
        glDeleteProgram(prog);
        return 1;
    }

    GLuint vao = 0;
    glGenVertexArrays(1, &vao);
    glBindVertexArray(vao);

    glViewport(0, 0, kSize, kSize);
    glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    glUseProgram(prog);
    glDrawArrays(GL_TRIANGLES, 0, 3);
    glFinish();

    std::vector<uint8_t> pixels(static_cast<size_t>(kSize) * kSize * 4, 0);
    glReadPixels(0, 0, kSize, kSize, GL_RGBA, GL_UNSIGNED_BYTE, pixels.data());

    glBindVertexArray(0);
    glDeleteVertexArrays(1, &vao);
    glDeleteProgram(prog);

    const GLenum err = glGetError();
    if (err != GL_NO_ERROR) {
        std::printf("no: GL error 0x%x\n", static_cast<unsigned>(err));
        return 1;
    }

    const size_t center_off = (static_cast<size_t>(kSize / 2) * kSize + (kSize / 2)) * 4;
    const uint8_t cr = pixels[center_off], cg = pixels[center_off + 1], cb = pixels[center_off + 2];
    const uint8_t br = pixels[0], bg = pixels[1], bb = pixels[2];
    std::printf("center %u,%u,%u\ncorner %u,%u,%u\n", cr, cg, cb, br, bg, bb);

    const bool center_red = cr > 200 && cg < 50 && cb < 50;
    const bool corner_black = br < 50 && bg < 50 && bb < 50;
    if (center_red && corner_black) {
        std::puts("triangle ok");
        return 0;
    }
    std::puts("no: unexpected triangle pixels");
    return 1;
}

int run_gl32_test(EglContext& egl) {
    if (!egl.init(kSize, kSize)) return 1;
    GLint major = 0, minor = 0;
    glGetIntegerv(GL_MAJOR_VERSION, &major);
    glGetIntegerv(GL_MINOR_VERSION, &minor);
    const int target_es = (major > 3 || (major == 3 && minor >= 1)) ? 310 : 300;
    std::printf("gl32 target es %d (device gles %d.%d)\n", target_es, major, minor);

    // Desktop GLSL 1.50 (OpenGL 3.2 Core) vertex + fragment shaders with VBO, UBO (std140),
    // and texture sampling.
    static const char* kVertSrc =
        "#version 150 core\n"
        "in vec2 aPos;\n"
        "in vec2 aUv;\n"
        "out vec2 vUv;\n"
        "layout(std140) uniform Transform {\n"
        "    vec2 uScale;\n"
        "};\n"
        "void main() {\n"
        "    vUv = aUv;\n"
        "    gl_Position = vec4(aPos * uScale, 0.0, 1.0);\n"
        "}\n";
    static const char* kFragSrc =
        "#version 150 core\n"
        "in vec2 vUv;\n"
        "uniform sampler2D uTex;\n"
        "out vec4 outColor;\n"
        "void main() {\n"
        "    outColor = texture(uTex, vUv);\n"
        "}\n";

    const std::string vs_es = pntgl::translate_glsl_to_es(kVertSrc, false, target_es);
    const std::string fs_es = pntgl::translate_glsl_to_es(kFragSrc, true, target_es);
    GLuint vs = compile_shader(GL_VERTEX_SHADER, vs_es.c_str());
    GLuint fs = vs ? compile_shader(GL_FRAGMENT_SHADER, fs_es.c_str()) : 0;
    if (!vs || !fs) {
        if (vs) glDeleteShader(vs);
        if (fs) glDeleteShader(fs);
        return 1;
    }

    GLuint prog = glCreateProgram();
    glAttachShader(prog, vs);
    glAttachShader(prog, fs);
    glBindAttribLocation(prog, 0, "aPos");
    glBindAttribLocation(prog, 1, "aUv");
    glLinkProgram(prog);
    glDeleteShader(vs);
    glDeleteShader(fs);

    GLint linked = 0;
    glGetProgramiv(prog, GL_LINK_STATUS, &linked);
    if (!linked) {
        char log[512] = {};
        glGetProgramInfoLog(prog, sizeof(log) - 1, nullptr, log);
        std::printf("no: gl32 program link failed: %s\n", log);
        glDeleteProgram(prog);
        return 1;
    }

    // Bind UBO Transform to binding point 0.
    const GLuint block_idx = glGetUniformBlockIndex(prog, "Transform");
    if (block_idx != GL_INVALID_INDEX) {
        glUniformBlockBinding(prog, block_idx, 0);
    }

    const float ubo_data[4] = {1.0f, 1.0f, 0.0f, 0.0f};
    GLuint ubo = 0;
    glGenBuffers(1, &ubo);
    glBindBuffer(GL_UNIFORM_BUFFER, ubo);
    glBufferData(GL_UNIFORM_BUFFER, sizeof(ubo_data), ubo_data, GL_STATIC_DRAW);
    glBindBufferBase(GL_UNIFORM_BUFFER, 0, ubo);

    // 1x1 green RGBA texture.
    const uint8_t texel[4] = {0, 255, 0, 255};
    GLuint tex = 0;
    glGenTextures(1, &tex);
    glBindTexture(GL_TEXTURE_2D, tex);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, 1, 1, 0, GL_RGBA, GL_UNSIGNED_BYTE, texel);

    const float verts[] = {
        -1.0f, -1.0f, 0.0f, 0.0f,
         1.0f, -1.0f, 1.0f, 0.0f,
         1.0f,  1.0f, 1.0f, 1.0f,
        -1.0f, -1.0f, 0.0f, 0.0f,
         1.0f,  1.0f, 1.0f, 1.0f,
        -1.0f,  1.0f, 0.0f, 1.0f,
    };
    GLuint vao = 0, vbo = 0;
    glGenVertexArrays(1, &vao);
    glGenBuffers(1, &vbo);
    glBindVertexArray(vao);
    glBindBuffer(GL_ARRAY_BUFFER, vbo);
    glBufferData(GL_ARRAY_BUFFER, sizeof(verts), verts, GL_STATIC_DRAW);
    glEnableVertexAttribArray(0);
    glVertexAttribPointer(0, 2, GL_FLOAT, GL_FALSE, 4 * sizeof(float), nullptr);
    glEnableVertexAttribArray(1);
    glVertexAttribPointer(1, 2, GL_FLOAT, GL_FALSE, 4 * sizeof(float), reinterpret_cast<const void*>(2 * sizeof(float)));

    glViewport(0, 0, kSize, kSize);
    glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    glUseProgram(prog);
    glUniform1i(glGetUniformLocation(prog, "uTex"), 0);
    glDrawArrays(GL_TRIANGLES, 0, 6);
    glFinish();

    std::vector<uint8_t> pixels(static_cast<size_t>(kSize) * kSize * 4, 0);
    glReadPixels(0, 0, kSize, kSize, GL_RGBA, GL_UNSIGNED_BYTE, pixels.data());

    glBindVertexArray(0);
    glDeleteBuffers(1, &vbo);
    glDeleteBuffers(1, &ubo);
    glDeleteTextures(1, &tex);
    glDeleteVertexArrays(1, &vao);
    glDeleteProgram(prog);

    const GLenum err = glGetError();
    if (err != GL_NO_ERROR) {
        std::printf("no: GL error 0x%x\n", static_cast<unsigned>(err));
        return 1;
    }

    const size_t center_off = (static_cast<size_t>(kSize / 2) * kSize + (kSize / 2)) * 4;
    const uint8_t r = pixels[center_off], g = pixels[center_off + 1], b = pixels[center_off + 2];
    std::printf("center %u,%u,%u\n", r, g, b);
    if (r < 50 && g > 200 && b < 50) {
        std::puts("gl32 ok");
        return 0;
    }
    std::puts("no: unexpected gl32 pixels");
    return 1;
}

}  // namespace

int main(int argc, char** argv) {
    EglContext egl;
    if (argc > 1 && std::strcmp(argv[1], "--triangle") == 0) {
        return run_triangle(egl);
    }
    if (argc > 1 && std::strcmp(argv[1], "--gl32") == 0) {
        return run_gl32_test(egl);
    }
    return run_probe(egl);
}
