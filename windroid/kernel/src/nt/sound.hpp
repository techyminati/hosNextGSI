// The session's sound device: what Windows' audio service finds, and the memory in which our endpoint plugin
// (driver/speaker) hands over what it has mixed. The other side is Android's (driver/common/sound.hpp).
#pragma once
#include "../nt.hpp"
#include "../registry.hpp"

namespace pn {

namespace speaker {  // our endpoint plugin
constexpr char16_t kFile[] = u"pntspeaker.dll";
constexpr char16_t kClass[] = u"{5B6C2F5E-2C1B-4E0B-9C5A-7B1D9E1F4A10}";
}  // namespace speaker

bool speaker_is_on_the_drive();
void sound_init();       // in a session's first process, when the registry is there
void sound_host_init();  // in the host
bool sound_plays();
bool volume_is_full();  // Windows' own, for what programs play: only Android can make it louder
void value_was_set(const RegNode& key, const std::u16string& name, u32 type, const void* data, size_t size);  // for that
NTSTATUS sound_ioctl(u32 code, u64 out, u32 out_len, u64& info);  // \Device\PntSpeaker, for the plugin

}  // namespace pn
