#pragma once
// The phone's time zone as one that Windows knows. It is Android's, as a phone would take its operator's, until somebody
// chooses one in Windows. The switch "Set time zone automatically" of Windows' settings says which of the two holds.
#include <string>

#include "nt.hpp"

namespace pn {

struct TimeZone {
    std::u16string key = u"UTC";  // its name in the registry
    std::u16string standard = u"Coordinated Universal Time", daylight = u"Coordinated Universal Time";
    i32 bias = 0, standard_bias = 0, daylight_bias = 0;  // minutes, UTC = local time + bias
    u16 standard_date[8] = {}, daylight_date[8] = {};    // TIME_FIELDS; no month: no daylight saving time
    bool fixed = false;                                  // stays like this, whatever the registry has for another year
};

void timezone_init();  // when the registry is there
TimeZone timezone();
// What to add to local time now, in 100 ns; id: 0 no daylight saving time, 1 standard time, 2 daylight time.
i64 timezone_bias(u32& id);
void update_timezone();  // brings KUSER_SHARED_DATA up to date (boot.cpp)
// When there is another zone: this process finds it out, and one of the session's tells Windows' programs.
bool timezone_late();  // it has not found out yet
bool timezone_follow();
void timezone_tell();
// A program of Windows sets the zone: from now on Windows' own zone holds.
void timezone_choose(const TimeZone& z);
// Somebody has written the value of the switch.
bool is_timezone_switch(const std::u16string& value_name);
void timezone_switched();

}  // namespace pn
