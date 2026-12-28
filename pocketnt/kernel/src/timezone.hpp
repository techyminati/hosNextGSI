#pragma once
// The phone's time zone as one that Windows knows.
#include <string>

#include "nt.hpp"

namespace pn {

struct TimeZone {
    std::u16string key = u"UTC";  // its name in the registry
    std::u16string standard = u"Coordinated Universal Time", daylight = u"Coordinated Universal Time";
    i32 bias = 0, standard_bias = 0, daylight_bias = 0;  // minutes, UTC = local time + bias
    u16 standard_date[8] = {}, daylight_date[8] = {};    // TIME_FIELDS; no month: no daylight saving time
};

void timezone_init();  // when the registry is there
const TimeZone& timezone();
// What to add to local time now, in 100 ns; id: 0 no daylight saving time, 1 standard time, 2 daylight time.
i64 timezone_bias(u32& id);

}  // namespace pn
