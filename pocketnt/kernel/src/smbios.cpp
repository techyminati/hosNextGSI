#include "smbios.hpp"

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

#include "boot.hpp"
#include "hardware.hpp"
#include "hostinfo.hpp"

namespace pn {

namespace {

template <typename T>
void put(std::vector<u8>& b, size_t at, T v) {
    if (at + sizeof(T) <= b.size()) std::memcpy(b.data() + at, &v, sizeof(T));
}

struct Builder {
    std::vector<u8> data;
    u16 next_handle = 0;

    struct Strings {
        std::vector<std::string> all;
        u8 add(const std::string& s) {
            if (s.empty()) return 0;
            all.push_back(s);
            return static_cast<u8>(all.size());
        }
    };

    u16 add(u8 type, const std::vector<u8>& body, const Strings& strings) {
        const u16 handle = next_handle++;
        data.push_back(type);
        data.push_back(static_cast<u8>(4 + body.size()));
        data.push_back(static_cast<u8>(handle));
        data.push_back(static_cast<u8>(handle >> 8));
        data.insert(data.end(), body.begin(), body.end());
        for (const std::string& s : strings.all) {
            data.insert(data.end(), s.begin(), s.end());
            data.push_back(0);
        }
        data.push_back(0);
        if (strings.all.empty()) data.push_back(0);
        return handle;
    }
};

u32 mb_of(u64 bytes) {
    u64 mb = (bytes + (1ull << 20) - 1) >> 20;
    return static_cast<u32>(std::min<u64>(mb, 0xFFFFFFFFull));
}

std::string clamp_text(const std::string& s, size_t n) {
    if (s.size() <= n) return s;
    return s.substr(0, n - 1);
}

}  // namespace

std::vector<u8> smbios_table() {
    const HostCpuInfo& cpu = host_cpu();
    const HostSystemInfo& sys = host_system();
    const HostMemory mem = host_memory();
    const u32 threads = g_config.cpus ? g_config.cpus : 1;
    const u32 cores = static_cast<u32>(std::max<size_t>(1, cpu.cores.empty() ? threads : cpu.cores.size()));

    Builder smbios;

    // Type 0: BIOS information.
    {
        Builder::Strings s;
        u16 vendor = s.add(sys.bios_vendor.empty() ? sys.manufacturer : sys.bios_vendor);
        u16 version = s.add(sys.bios_version.empty() ? "PocketNT" : sys.bios_version);
        u16 date = s.add(sys.bios_date);
        std::vector<u8> b(0x14, 0);
        b[0] = static_cast<u8>(vendor);
        b[1] = static_cast<u8>(version);
        put<u16>(b, 2, 0);
        b[4] = static_cast<u8>(date);
        b[5] = 0xFF;                         // ROM size unknown (16 MB)
        put<u64>(b, 6, 0);                   // characteristics
        put<u16>(b, 14, 0);                  // extended characteristics
        b[16] = b[17] = 0;                   // BIOS major/minor unknown
        b[18] = b[19] = 0xFF;                // EC firmware unknown
        smbios.add(0, b, s);
    }

    // Type 1: System information.
    {
        Builder::Strings s;
        u16 manufacturer = s.add(sys.manufacturer);
        u16 product = s.add(sys.model);
        u16 version = s.add(sys.version);
        u16 sku = s.add(sys.sku);
        u16 family = s.add(sys.family);
        std::vector<u8> b(0x17, 0);
        b[0] = static_cast<u8>(manufacturer);
        b[1] = static_cast<u8>(product);
        b[2] = static_cast<u8>(version);
        b[3] = 0;  // no serial number: Android does not let an app read one reliably
        std::memset(b.data() + 4, 0xFF, 16);  // UUID not present
        b[20] = 6;  // power switch wake-up type
        b[21] = static_cast<u8>(sku);
        b[22] = static_cast<u8>(family);
        smbios.add(1, b, s);
    }

    // Type 3: Chassis (hand held).
    u16 chassis_handle = 0;
    {
        Builder::Strings cs;
        u16 cm = cs.add(sys.manufacturer);
        std::vector<u8> b(0x11, 0);
        b[0] = static_cast<u8>(cm);
        b[1] = 0x0B;  // hand held
        b[2] = 0;     // version
        b[3] = b[4] = 0;
        b[5] = b[6] = b[7] = b[8] = 3;  // safe boot/power/thermal/security state
        put<u32>(b, 9, 0);
        b[13] = b[14] = b[15] = b[16] = 0;
        chassis_handle = smbios.add(3, b, cs);
    }

    // Type 2: Baseboard.
    {
        Builder::Strings s;
        u16 manufacturer = s.add(sys.board_manufacturer);
        u16 product = s.add(sys.board_product);
        u16 version = s.add(sys.board_version);
        std::vector<u8> b(0x0B, 0);
        b[0] = static_cast<u8>(manufacturer);
        b[1] = static_cast<u8>(product);
        b[2] = static_cast<u8>(version);
        b[3] = b[4] = 0;          // serial, asset tag
        b[5] = 0;                 // feature flags
        b[6] = 0;                 // location
        put<u16>(b, 7, chassis_handle);
        b[9] = 0x0A;              // motherboard
        b[10] = 0;
        smbios.add(2, b, s);
    }

    // Type 4: Processor.
    u32 max_mhz = 0;
    for (u32 m : cpu.max_mhz) max_mhz = std::max(max_mhz, m);
    std::vector<CpuTimes> times = cpu_times();
    u32 cur_mhz = times.empty() ? 0 : times[0].mhz;
    if (!cur_mhz) cur_mhz = max_mhz;
    const u64 midr = u64(cpu.implementer) << 24 | u64(cpu.variant) << 20 | 0xF0000 | u64(cpu.part) << 4 | cpu.revision;
    {
        Builder::Strings s;
        u16 socket = s.add("SoC");
        u16 vendor = s.add(cpu.vendor.empty() ? "ARM Limited" : cpu.vendor);
        u16 version = s.add(clamp_text(cpu.name, 64));
        std::vector<u8> b(0x2C, 0);
        b[0] = static_cast<u8>(socket);
        b[1] = 3;                           // central processor
        b[2] = 0xFE;                        // processor family 2 is used
        b[3] = static_cast<u8>(vendor);
        put<u64>(b, 4, midr);
        b[12] = static_cast<u8>(version);
        b[13] = 0;                          // voltage unknown
        put<u16>(b, 14, static_cast<u16>(std::min<u32>(65535, max_mhz)));
        put<u16>(b, 16, static_cast<u16>(std::min<u32>(65535, max_mhz)));
        put<u16>(b, 18, static_cast<u16>(std::min<u32>(65535, cur_mhz)));
        b[20] = 0x41;                       // populated and enabled
        b[21] = 2;                          // upgrade unknown
        put<u16>(b, 22, 0xFFFF);
        put<u16>(b, 24, 0xFFFF);
        put<u16>(b, 26, 0xFFFF);
        b[28] = b[29] = b[30] = 0;
        b[31] = static_cast<u8>(std::min<u32>(255, cores));
        b[32] = static_cast<u8>(std::min<u32>(255, cores));
        b[33] = static_cast<u8>(std::min<u32>(255, threads));
        u16 characteristics = 1 << 2;  // 64-bit
        if (cores > 1) characteristics |= 1 << 3;
        if (threads > cores) characteristics |= 1 << 4;
        put<u16>(b, 34, characteristics);
        put<u16>(b, 36, 0x101);  // SMBIOS Processor Family 2: ARMv8
        put<u16>(b, 38, static_cast<u16>(std::min<u32>(0xFFFF, cores)));
        put<u16>(b, 40, static_cast<u16>(std::min<u32>(0xFFFF, cores)));
        put<u16>(b, 42, static_cast<u16>(std::min<u32>(0xFFFF, threads)));
        smbios.add(4, b, s);
    }

    // Type 16: Physical memory array.
    u64 total_kb = mem.total / 1024;
    u16 array_handle = 0;
    {
        Builder::Strings none;
        std::vector<u8> b(0x13, 0);
        b[0] = 3;  // system board
        b[1] = 3;  // system memory
        b[2] = 3;  // no error correction
        put<u32>(b, 3, static_cast<u32>(std::min<u64>(total_kb, 0x7FFFFFFFull)));
        put<u16>(b, 7, 0xFFFE);
        put<u16>(b, 9, 1);
        put<u64>(b, 11, total_kb);
        array_handle = smbios.add(16, b, none);
        // The device uses a few strings of its own.
    }

    // Type 17: One integrated memory device (phones solder their RAM).
    {
        Builder::Strings ms;
        u16 locator = ms.add("Integrated memory");
        std::vector<u8> b(0x24, 0);
        put<u16>(b, 0, array_handle);
        put<u16>(b, 2, 0xFFFE);
        put<u16>(b, 4, 0xFFFF);
        put<u16>(b, 6, 0xFFFF);
        u32 size = mb_of(mem.total);
        if (size > 0x7FFE) {
            put<u16>(b, 8, 0x7FFF);
            put<u32>(b, 24, size);
        } else {
            put<u16>(b, 8, static_cast<u16>(size));
        }
        b[10] = 0x02;  // form factor unknown
        b[11] = 0;
        b[12] = static_cast<u8>(locator);
        b[13] = 0;
        b[14] = 0x02;  // memory type unknown
        put<u16>(b, 15, 0);
        put<u16>(b, 17, 0);
        b[19] = b[20] = b[21] = b[22] = 0;
        b[23] = 0;
        put<u32>(b, 24, size > 0x7FFE ? size : 0);
        smbios.add(17, b, ms);
    }

    // Type 32: System boot information.
    {
        Builder::Strings none;
        std::vector<u8> b(0x10, 0);
        smbios.add(32, b, none);
    }

    // Type 127: End of table.
    {
        Builder::Strings none;
        std::vector<u8> b;
        smbios.add(127, b, none);
    }

    std::vector<u8> out(8, 0);
    out[0] = 0;  // SMBIOS calling method
    out[1] = 3;  // SMBIOS 3.0
    out[2] = 0;
    out[3] = 0;
    const u32 len = static_cast<u32>(smbios.data.size());
    std::memcpy(out.data() + 4, &len, 4);
    out.insert(out.end(), smbios.data.begin(), smbios.data.end());
    return out;
}

}  // namespace pn
