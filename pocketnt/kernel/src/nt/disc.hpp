// A disc image (.iso) as a drive. Mounting makes the tree of the disc beside the root, in ROOT.disc/files: its directories,
// and files of the right size with nothing in them that say where on the disc their contents are. So everything that asks
// for names, sizes and attributes works as for any other file, and needs no space. Reading reads from the image; a file
// that is mapped, as programs are, is copied first.
#pragma once
#include <optional>
#include <string>

#include "../file.hpp"
#include "../fs.hpp"

namespace pn {

struct Disc {
    u64 id = 0;
    u64 bytes = 0;
    std::string image;  // the .iso, on the host
    std::string system; // CDFS or UDF
    std::u16string label;
};

void disc_init(const std::string& root);  // adds the drive; after the others
std::optional<Disc> disc_info();          // what is mounted
NTSTATUS disc_mount(const std::string& image);
NTSTATUS disc_eject();
inline bool present(const Volume& v) { return v.listed && (!v.optical || disc_info()); }

// Reads a file of the disc. False if f is an ordinary file, to be read as any other.
bool disc_read(File& f, void* to, size_t len, u64 at, ssize_t& got);  // got -1 and errno, as pread
// The file is about to be used as a whole. True for ordinary files, and when everything went well.
bool disc_fill(const std::string& host_path);
bool on_disc(const std::string& host_path);

}  // namespace pn
