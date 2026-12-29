#include "timezone.hpp"

#include <sys/system_properties.h>

#include <cstdlib>
#include <cstring>
#include <ctime>
#include <mutex>
#include <string_view>

#include "log.hpp"
#include "phone.hpp"
#include "registry.hpp"
#include "syscall.hpp"

namespace pn {

namespace {

constexpr u64 kZoneChanged = 0x41C61439A3BC1875ull;  // WNF_TZ_TIMEZONE_CHANGED, as from SetDynamicTimeZoneInformation
constexpr u64 kZoneEvent = 0x41840B3EA3BC3875ull;    // WNF_SEB_TIME_ZONE_CHANGE, as from the kernel

// The switch of Windows' settings, which the phone has here, and what Windows keeps of its zone.
constexpr char16_t kSwitchKey[] = u"\\REGISTRY\\MACHINE\\SYSTEM\\State\\DateTime", kSwitch[] = u"NetworkTime TimeZone Sync",
                   kInformation[] = u"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation",
                   kZones[] = u"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones";

std::mutex g_mu;
TimeZone g_zone;
u32 g_news = 0;  // which news of the zone it is of

// Windows' zones and the places in them, as the tz database names these. Some names there are older ones
// of the same place.
struct Places {
    const char *zone, *places;
};
constexpr Places kPlaces[] = {
    {"UTC", "UTC Etc/UTC Etc/GMT GMT Etc/UCT Etc/Zulu"},
    {"China Standard Time", "Asia/Shanghai Asia/Hong_Kong Asia/Macau Asia/Chongqing Asia/Harbin PRC Hongkong"},
    {"Taipei Standard Time", "Asia/Taipei"},
    {"Singapore Standard Time", "Asia/Singapore Asia/Kuala_Lumpur Asia/Kuching Asia/Manila Asia/Brunei Asia/Makassar Singapore"},
    {"W. Australia Standard Time", "Australia/Perth"},
    {"Aus Central W. Standard Time", "Australia/Eucla"},
    {"Ulaanbaatar Standard Time", "Asia/Ulaanbaatar Asia/Choibalsan"},
    {"North Asia East Standard Time", "Asia/Irkutsk"},
    {"Tokyo Standard Time", "Asia/Tokyo Asia/Jayapura Asia/Dili Pacific/Palau Japan"},
    {"Korea Standard Time", "Asia/Seoul ROK"},
    {"North Korea Standard Time", "Asia/Pyongyang"},
    {"Yakutsk Standard Time", "Asia/Yakutsk Asia/Khandyga"},
    {"Transbaikal Standard Time", "Asia/Chita"},
    {"SE Asia Standard Time", "Asia/Bangkok Asia/Ho_Chi_Minh Asia/Saigon Asia/Jakarta Asia/Pontianak Asia/Phnom_Penh Asia/Vientiane Indian/Christmas"},
    {"North Asia Standard Time", "Asia/Krasnoyarsk Asia/Novokuznetsk"},
    {"N. Central Asia Standard Time", "Asia/Novosibirsk"},
    {"Tomsk Standard Time", "Asia/Tomsk"},
    {"Altai Standard Time", "Asia/Barnaul"},
    {"W. Mongolia Standard Time", "Asia/Hovd"},
    {"Myanmar Standard Time", "Asia/Yangon Asia/Rangoon Indian/Cocos"},
    {"Bangladesh Standard Time", "Asia/Dhaka Asia/Thimphu"},
    {"Central Asia Standard Time", "Asia/Bishkek Asia/Urumqi Indian/Chagos Asia/Kashgar"},
    {"Omsk Standard Time", "Asia/Omsk"},
    {"Nepal Standard Time", "Asia/Kathmandu Asia/Katmandu"},
    {"India Standard Time", "Asia/Kolkata Asia/Calcutta"},
    {"Sri Lanka Standard Time", "Asia/Colombo"},
    {"Pakistan Standard Time", "Asia/Karachi"},
    {"West Asia Standard Time", "Asia/Tashkent Asia/Samarkand Asia/Ashgabat Asia/Dushanbe Indian/Maldives Indian/Kerguelen"},
    {"Qyzylorda Standard Time", "Asia/Qyzylorda Asia/Almaty Asia/Aqtau Asia/Aqtobe Asia/Atyrau Asia/Oral Asia/Qostanay"},
    {"Ekaterinburg Standard Time", "Asia/Yekaterinburg"},
    {"Afghanistan Standard Time", "Asia/Kabul"},
    {"Arabian Standard Time", "Asia/Dubai Asia/Muscat"},
    {"Azerbaijan Standard Time", "Asia/Baku"},
    {"Caucasus Standard Time", "Asia/Yerevan"},
    {"Georgian Standard Time", "Asia/Tbilisi"},
    {"Mauritius Standard Time", "Indian/Mauritius Indian/Reunion Indian/Mahe"},
    {"Astrakhan Standard Time", "Europe/Astrakhan Europe/Ulyanovsk"},
    {"Saratov Standard Time", "Europe/Saratov"},
    {"Russia Time Zone 3", "Europe/Samara"},
    {"Iran Standard Time", "Asia/Tehran"},
    {"Arab Standard Time", "Asia/Riyadh Asia/Kuwait Asia/Aden Asia/Bahrain Asia/Qatar"},
    {"Arabic Standard Time", "Asia/Baghdad"},
    {"Belarus Standard Time", "Europe/Minsk"},
    {"E. Africa Standard Time", "Africa/Nairobi Africa/Addis_Ababa Africa/Asmara Africa/Dar_es_Salaam Africa/Djibouti Africa/Kampala Africa/Mogadishu Indian/Antananarivo Indian/Comoro Indian/Mayotte"},
    {"Russian Standard Time", "Europe/Moscow Europe/Kirov Europe/Simferopol"},
    {"Volgograd Standard Time", "Europe/Volgograd"},
    {"Turkey Standard Time", "Europe/Istanbul Asia/Istanbul Turkey"},
    {"Jordan Standard Time", "Asia/Amman"},
    {"Syria Standard Time", "Asia/Damascus"},
    {"Middle East Standard Time", "Asia/Beirut"},
    {"West Bank Standard Time", "Asia/Gaza Asia/Hebron"},
    {"Israel Standard Time", "Asia/Jerusalem Israel"},
    {"Egypt Standard Time", "Africa/Cairo"},
    {"E. Europe Standard Time", "Europe/Chisinau"},
    {"FLE Standard Time", "Europe/Kiev Europe/Kyiv Europe/Helsinki Europe/Riga Europe/Sofia Europe/Tallinn Europe/Vilnius Europe/Mariehamn"},
    {"GTB Standard Time", "Europe/Bucharest Europe/Athens Asia/Nicosia Asia/Famagusta"},
    {"Kaliningrad Standard Time", "Europe/Kaliningrad"},
    {"Libya Standard Time", "Africa/Tripoli"},
    {"Namibia Standard Time", "Africa/Windhoek"},
    {"South Africa Standard Time", "Africa/Johannesburg Africa/Blantyre Africa/Bujumbura Africa/Gaborone Africa/Harare Africa/Kigali Africa/Lubumbashi Africa/Lusaka Africa/Maputo Africa/Maseru Africa/Mbabane"},
    {"South Sudan Standard Time", "Africa/Juba"},
    {"Sudan Standard Time", "Africa/Khartoum"},
    {"W. Europe Standard Time", "Europe/Berlin Europe/Amsterdam Europe/Andorra Europe/Busingen Europe/Gibraltar Europe/Luxembourg Europe/Malta Europe/Monaco Europe/Oslo Europe/Rome Europe/San_Marino Europe/Stockholm Europe/Vaduz Europe/Vatican Europe/Vienna Europe/Zurich Arctic/Longyearbyen"},
    {"Romance Standard Time", "Europe/Paris Europe/Brussels Europe/Copenhagen Europe/Madrid Africa/Ceuta"},
    {"Central Europe Standard Time", "Europe/Budapest Europe/Belgrade Europe/Bratislava Europe/Ljubljana Europe/Podgorica Europe/Prague Europe/Tirane"},
    {"Central European Standard Time", "Europe/Warsaw Europe/Sarajevo Europe/Skopje Europe/Zagreb Poland"},
    {"W. Central Africa Standard Time", "Africa/Lagos Africa/Algiers Africa/Bangui Africa/Brazzaville Africa/Douala Africa/Kinshasa Africa/Libreville Africa/Luanda Africa/Malabo Africa/Ndjamena Africa/Niamey Africa/Porto-Novo Africa/Tunis"},
    {"Morocco Standard Time", "Africa/Casablanca Africa/El_Aaiun"},
    {"GMT Standard Time", "Europe/London Europe/Dublin Europe/Lisbon Europe/Guernsey Europe/Isle_of_Man Europe/Jersey Atlantic/Canary Atlantic/Faeroe Atlantic/Faroe Atlantic/Madeira GB"},
    {"Greenwich Standard Time", "Atlantic/Reykjavik Africa/Abidjan Africa/Accra Africa/Bamako Africa/Banjul Africa/Bissau Africa/Conakry Africa/Dakar Africa/Freetown Africa/Lome Africa/Monrovia Africa/Nouakchott Africa/Ouagadougou Atlantic/St_Helena"},
    {"Sao Tome Standard Time", "Africa/Sao_Tome"},
    {"Azores Standard Time", "Atlantic/Azores"},
    {"Cape Verde Standard Time", "Atlantic/Cape_Verde"},
    {"UTC-02", "America/Noronha Atlantic/South_Georgia"},
    {"Greenland Standard Time", "America/Godthab America/Nuuk"},
    {"E. South America Standard Time", "America/Sao_Paulo"},
    {"SA Eastern Standard Time", "America/Cayenne America/Fortaleza America/Belem America/Maceio America/Recife America/Santarem America/Paramaribo Atlantic/Stanley"},
    {"Argentina Standard Time", "America/Buenos_Aires America/Argentina/Buenos_Aires America/Argentina/Cordoba America/Argentina/Mendoza America/Argentina/Salta America/Argentina/Tucuman America/Argentina/Ushuaia"},
    {"Bahia Standard Time", "America/Bahia"},
    {"Tocantins Standard Time", "America/Araguaina"},
    {"Montevideo Standard Time", "America/Montevideo"},
    {"Magallanes Standard Time", "America/Punta_Arenas"},
    {"Saint Pierre Standard Time", "America/Miquelon"},
    {"Newfoundland Standard Time", "America/St_Johns"},
    {"Atlantic Standard Time", "America/Halifax America/Glace_Bay America/Goose_Bay America/Moncton America/Thule Atlantic/Bermuda"},
    {"Central Brazilian Standard Time", "America/Cuiaba America/Campo_Grande"},
    {"Paraguay Standard Time", "America/Asuncion"},
    {"Pacific SA Standard Time", "America/Santiago"},
    {"SA Western Standard Time", "America/La_Paz America/Manaus America/Puerto_Rico America/Santo_Domingo America/Barbados America/Martinique America/Port_of_Spain America/Curacao America/Guyana America/Porto_Velho America/Boa_Vista America/Anguilla America/Antigua America/Aruba America/Dominica America/Grenada America/Guadeloupe America/Montserrat America/St_Kitts America/St_Lucia America/St_Thomas America/St_Vincent America/Tortola"},
    {"Venezuela Standard Time", "America/Caracas"},
    {"Eastern Standard Time", "America/New_York America/Detroit America/Toronto America/Montreal America/Nassau America/Louisville America/Kentucky/Louisville America/Iqaluit US/Eastern"},
    {"US Eastern Standard Time", "America/Indiana/Indianapolis America/Indianapolis America/Fort_Wayne"},
    {"Cuba Standard Time", "America/Havana Cuba"},
    {"Haiti Standard Time", "America/Port-au-Prince"},
    {"Turks And Caicos Standard Time", "America/Grand_Turk"},
    {"Eastern Standard Time (Mexico)", "America/Cancun"},
    {"SA Pacific Standard Time", "America/Bogota America/Lima America/Guayaquil America/Panama America/Jamaica America/Cayman America/Rio_Branco America/Coral_Harbour"},
    {"Central Standard Time", "America/Chicago America/Winnipeg America/Menominee America/Matamoros America/Indiana/Knox America/North_Dakota/Center US/Central"},
    {"Central Standard Time (Mexico)", "America/Mexico_City America/Monterrey America/Merida America/Bahia_Banderas"},
    {"Canada Central Standard Time", "America/Regina America/Swift_Current"},
    {"Central America Standard Time", "America/Guatemala America/Belize America/Costa_Rica America/El_Salvador America/Managua America/Tegucigalpa Pacific/Galapagos"},
    {"Easter Island Standard Time", "Pacific/Easter"},
    {"Mountain Standard Time", "America/Denver America/Boise America/Edmonton America/Yellowknife America/Ciudad_Juarez US/Mountain"},
    {"Mountain Standard Time (Mexico)", "America/Mazatlan America/Chihuahua"},
    {"US Mountain Standard Time", "America/Phoenix America/Hermosillo America/Creston America/Dawson_Creek"},
    {"Yukon Standard Time", "America/Whitehorse America/Dawson"},
    {"Pacific Standard Time", "America/Los_Angeles America/Vancouver US/Pacific"},
    {"Pacific Standard Time (Mexico)", "America/Tijuana"},
    {"UTC-08", "Pacific/Pitcairn"},
    {"Alaskan Standard Time", "America/Anchorage America/Juneau America/Nome America/Sitka America/Yakutat"},
    {"UTC-09", "Pacific/Gambier"},
    {"Marquesas Standard Time", "Pacific/Marquesas"},
    {"Hawaiian Standard Time", "Pacific/Honolulu Pacific/Tahiti Pacific/Rarotonga Pacific/Johnston US/Hawaii"},
    {"Aleutian Standard Time", "America/Adak"},
    {"UTC-11", "Pacific/Pago_Pago Pacific/Niue Pacific/Midway"},
    {"Dateline Standard Time", "Etc/GMT+12"},
    {"AUS Central Standard Time", "Australia/Darwin"},
    {"Cen. Australia Standard Time", "Australia/Adelaide Australia/Broken_Hill"},
    {"AUS Eastern Standard Time", "Australia/Sydney Australia/Melbourne Australia/Canberra"},
    {"E. Australia Standard Time", "Australia/Brisbane Australia/Lindeman"},
    {"Tasmania Standard Time", "Australia/Hobart Antarctica/Macquarie"},
    {"Lord Howe Standard Time", "Australia/Lord_Howe"},
    {"West Pacific Standard Time", "Pacific/Port_Moresby Pacific/Guam Pacific/Saipan Pacific/Truk Pacific/Chuuk"},
    {"Vladivostok Standard Time", "Asia/Vladivostok Asia/Ust-Nera"},
    {"Bougainville Standard Time", "Pacific/Bougainville"},
    {"Magadan Standard Time", "Asia/Magadan"},
    {"Sakhalin Standard Time", "Asia/Sakhalin"},
    {"Russia Time Zone 10", "Asia/Srednekolymsk"},
    {"Russia Time Zone 11", "Asia/Kamchatka Asia/Anadyr"},
    {"Norfolk Standard Time", "Pacific/Norfolk"},
    {"Central Pacific Standard Time", "Pacific/Guadalcanal Pacific/Noumea Pacific/Efate Pacific/Ponape Pacific/Pohnpei Pacific/Kosrae"},
    {"New Zealand Standard Time", "Pacific/Auckland Antarctica/McMurdo NZ"},
    {"Fiji Standard Time", "Pacific/Fiji"},
    {"UTC+12", "Pacific/Tarawa Pacific/Majuro Pacific/Kwajalein Pacific/Funafuti Pacific/Nauru Pacific/Wake Pacific/Wallis"},
    {"Chatham Islands Standard Time", "Pacific/Chatham"},
    {"Tonga Standard Time", "Pacific/Tongatapu"},
    {"Samoa Standard Time", "Pacific/Apia"},
    {"UTC+13", "Pacific/Enderbury Pacific/Kanton Pacific/Fakaofo"},
    {"Line Islands Standard Time", "Pacific/Kiritimati"},
};

// Android's zone: what the app has said last, before that what the session began with. Only the session's first process
// may ask the environment, for use_place() changes that, and the others inherit it.
std::string host_zone() {
    win32k::UserGuard g;
    char* place = phone().place;
    if (*place) return place;
    static_assert(sizeof phone().place < PROP_VALUE_MAX);
    char value[PROP_VALUE_MAX] = "";
    if (const char* tz = std::getenv("TZ"); tz && *tz) std::snprintf(value, sizeof value, "%s", tz + (*tz == ':'));
    else __system_property_get("persist.sys.timezone", value);
    std::snprintf(place, sizeof phone().place, "%s", value);
    return place;
}

// From here on localtime_r() is of this place.
void use_place(const std::string& place) {
    static char tz[80] = "TZ=";  // the environment refers to this very text, so that another place needs no other environment
    if (place.empty() || place.size() + 4 > sizeof tz) return;
    std::strcpy(tz + 3, place.c_str());
    ::putenv(tz);
    ::tzset();
}

const char* zone_of(const std::string& place) {
    if (place.empty()) return nullptr;
    for (auto& p : kPlaces) {
        std::string_view all = p.places;
        for (size_t at = 0; at < all.size();) {
            size_t end = std::min(all.find(' ', at), all.size());
            if (all.substr(at, end - at) == place) return p.zone;
            at = end + 1;
        }
    }
    return nullptr;
}

i32 minutes_east(time_t t) {
    tm local{};
    localtime_r(&t, &local);
    return static_cast<i32>(local.tm_gmtoff / 60);
}

// SYSTEMTIME has the day of the week in third place, TIME_FIELDS at the end.
void to_fields(const u16* d, u16* fields) {
    const u16 f[8] = {d[0], d[1], d[3], d[4], d[5], d[6], d[7], d[2]};
    std::memcpy(fields, f, 16);
}

std::u16string text_of(const RegValue* v, size_t most) {
    std::u16string s;
    if (v) s.assign(reinterpret_cast<const char16_t*>(v->data.data()), v->data.size() / 2);
    return s.substr(0, std::min(s.find(u'\0'), most));
}

i32 number_of(const RegValue* v, i32 without) {
    if (v && v->data.size() >= 4) std::memcpy(&without, v->data.data(), 4);
    return without;
}

// A zone from the registry's list of them
bool load(RegNode& n, TimeZone& z, int year) {
    const RegValue* v = reg_value(n, u"TZI");  // bias, standard, daylight, SYSTEMTIME twice
    // Zones whose rules have changed have a value for every year up to the last change.
    if (RegNode* years = reg_child(n, u"Dynamic DST"))
        if (const RegValue* last = reg_value(*years, u"LastEntry"); last && last->data.size() >= 4) {
            int end;
            std::memcpy(&end, last->data.data(), 4);
            if (const RegValue* rule = reg_value(*years, widen(std::to_string(std::min(year, end))))) v = rule;
        }
    if (!v || v->data.size() < 44) return false;
    i32 bias[3];
    std::memcpy(bias, v->data.data(), 12);
    z.key = n.name;
    z.bias = bias[0];
    z.standard_bias = bias[1];
    z.daylight_bias = bias[2];
    for (int i = 0; i < 2; ++i) {
        u16 d[8];
        std::memcpy(d, v->data.data() + 12 + 16 * i, 16);
        to_fields(d, i ? z.daylight_date : z.standard_date);
    }
    auto text = [&](const char16_t* name, const char16_t* other) {
        const RegValue* t = reg_value(n, name);
        return text_of(t ? t : reg_value(n, other), 31);
    };
    z.standard = text(u"MUI_Std", u"Std");  // "@tzres.dll,-572": kernelbase.dll finds the name in the language
    z.daylight = text(u"MUI_Dlt", u"Dlt");
    return true;
}

// The zone that was chosen in Windows. False: the switch is on, or was never there.
bool load_chosen(TimeZone& z, int year) {
    std::shared_ptr<RegNode> state, kept, all;
    if (!nt_success(reg_open(kSwitchKey, false, state)) || number_of(reg_value(*state, kSwitch), 1)) return false;
    if (!nt_success(reg_open(kInformation, false, kept))) return false;
    z.fixed = number_of(reg_value(*kept, u"DynamicDaylightTimeDisabled"), 0);
    const std::u16string key = text_of(reg_value(*kept, u"TimeZoneKeyName"), 127);
    if (!z.fixed && !key.empty() && nt_success(reg_open(kZones, false, all)))
        if (RegNode* n = reg_child(*all, key); n && load(*n, z, year)) return true;
    z.key = key;
    z.bias = number_of(reg_value(*kept, u"Bias"), 0);
    z.standard_bias = number_of(reg_value(*kept, u"StandardBias"), 0);
    z.daylight_bias = number_of(reg_value(*kept, u"DaylightBias"), 0);
    z.standard = text_of(reg_value(*kept, u"StandardName"), 31);
    z.daylight = text_of(reg_value(*kept, u"DaylightName"), 31);
    for (int i = 0; i < 2; ++i)
        if (const RegValue* v = reg_value(*kept, i ? u"DaylightStart" : u"StandardStart"); v && v->data.size() >= 16) {
            u16 d[8];
            std::memcpy(d, v->data.data(), 16);
            to_fields(d, i ? z.daylight_date : z.standard_date);
        }
    return true;
}

// The same rules in the form that localtime_r() knows: WST8WDT7,M3.2.0/2:0:0,M11.1.0/2:0:0
std::string for_localtime(const TimeZone& z) {
    auto west = [](i32 minutes) {
        return std::string(minutes < 0 ? "-" : "") + std::to_string(std::abs(minutes) / 60) + ":" + std::to_string(std::abs(minutes) % 60);
    };
    auto date = [](const u16* f) {  // year, month, day, hour, minute, second, ..., day of the week
        static constexpr u16 kBefore[] = {0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334};
        // Without a year the day is the week of the month, 5 the last. A date of one year only is the day of any.
        const std::string day = f[0] ? "J" + std::to_string(kBefore[(f[1] - 1) % 12] + f[2])
                                     : "M" + std::to_string(f[1]) + "." + std::to_string(f[2]) + "." + std::to_string(f[7]);
        return "," + day + "/" + std::to_string(f[3]) + ":" + std::to_string(f[4]) + ":" + std::to_string(f[5]);
    };
    std::string s = "WST" + west(z.bias + z.standard_bias);
    if (z.standard_date[1] && z.daylight_date[1]) s += "WDT" + west(z.bias + z.daylight_bias) + date(z.daylight_date) + date(z.standard_date);
    return s;
}

i32 east(const TimeZone& z, bool daylight) { return -(z.bias + (daylight ? z.daylight_bias : z.standard_bias)); }

// Whether it gives the phone's time in January and in July.
bool fits(const TimeZone& z, i32 january, i32 july) {
    bool saves = z.standard_date[1] != 0, south = z.daylight_date[1] > z.standard_date[1];
    return east(z, saves && south) == january && east(z, saves && !south) == july;
}

}  // namespace

TimeZone timezone() {
    std::lock_guard lk(g_mu);
    return g_zone;
}

i64 timezone_bias(u32& id) {
    std::lock_guard lk(g_mu);
    i32 now = minutes_east(time(nullptr));
    id = !g_zone.standard_date[1] ? 0 : now == east(g_zone, false) ? 1 : 2;
    return -static_cast<i64>(now) * 600'000'000;
}

bool timezone_late() {
    std::lock_guard lk(g_mu);
    return g_news != phone().zone;
}

bool timezone_follow() {
    static std::mutex one;  // the thread that waits for the news, and those that a program asks with
    std::lock_guard lk(one);
    if (!timezone_late()) return false;
    timezone_init();
    return true;
}

// Android's zone in Windows' words
static TimeZone zone_for(const std::string& place, const tm& t) {
    TimeZone z;
    RegistryLock lk;
    std::shared_ptr<RegNode> all;
    if (!nt_success(reg_open(kZones, false, all))) return z;
    tm jan{}, jul{};
    jan.tm_year = jul.tm_year = t.tm_year;
    jan.tm_mday = jul.tm_mday = 1;
    jul.tm_mon = 6;
    i32 january = minutes_east(timegm(&jan)), july = minutes_east(timegm(&jul));
    int year = t.tm_year + 1900;
    bool found = false;
    if (const char* name = zone_of(place))
        if (RegNode* n = reg_child(*all, widen(name))) found = load(*n, z, year) && fits(z, january, july);
    // A place that is not in the table, or whose rules have changed: any zone with the same time.
    if (!found) {
        reg_load(*all);
        for (auto& k : all->kids)
            if ((found = load(*k, z, year) && fits(z, january, july))) break;
    }
    if (!found) {
        z = {};
        z.bias = -minutes_east(time(nullptr));
    }
    return z;
}

void timezone_init() {
    const u32 news = phone().zone;
    const time_t now = time(nullptr);
    tm t{};
    gmtime_r(&now, &t);
    TimeZone z;
    bool chosen;
    {
        RegistryLock lk;
        chosen = load_chosen(z, t.tm_year + 1900);
    }
    const std::string android = host_zone(), place = chosen ? for_localtime(z) : android;
    use_place(place);
    if (!chosen) z = zone_for(place, t);
    PN_INFO("[time] %s%s is \"%s\"", chosen ? "chosen in Windows: " : "", place.c_str(), narrow(z.key).c_str());
    std::lock_guard zone(g_mu);
    g_zone = z;
    g_news = news;
}

// What Windows keeps of its zone
static void keep(const TimeZone& z, i32 east) {
    std::shared_ptr<RegNode> current;
    if (!nt_success(reg_open(kInformation, false, current))) return;
    auto set = [&](const char16_t* name, u32 type, const void* data, size_t size) {
        reg_set_value(*current, name, type, static_cast<const u8*>(data), size);
    };
    auto number = [&](const char16_t* name, i32 v) { set(name, reg::REG_DWORD, &v, 4); };
    auto text = [&](const char16_t* name, const std::u16string& s) { set(name, reg::REG_SZ, s.c_str(), 2 * s.size() + 2); };
    number(u"Bias", z.bias);
    number(u"StandardBias", z.standard_bias);
    number(u"DaylightBias", z.daylight_bias);
    number(u"ActiveTimeBias", -east);
    number(u"DynamicDaylightTimeDisabled", z.fixed);
    text(u"TimeZoneKeyName", z.key);
    text(u"StandardName", z.standard);
    text(u"DaylightName", z.daylight);
    for (int i = 0; i < 2; ++i) {
        const u16* f = i ? z.daylight_date : z.standard_date;
        u16 d[8] = {f[0], f[1], f[7], f[2], f[3], f[4], f[5], f[6]};
        set(i ? u"DaylightStart" : u"StandardStart", reg::REG_BINARY, d, 16);
    }
}

void timezone_choose(const TimeZone& z) {
    {
        RegistryLock lk;
        use_place(for_localtime(z));
        keep(z, minutes_east(time(nullptr)));
        std::shared_ptr<RegNode> state;
        bool created;
        const u32 off = 0;
        if (nt_success(reg_create(kSwitchKey, 0, u"", state, created)))
            reg_set_value(*state, kSwitch, reg::REG_DWORD, reinterpret_cast<const u8*>(&off), sizeof off);
    }
    timezone_switched();
}

bool is_timezone_switch(const std::u16string& value_name) { return value_name.size() == std::size(kSwitch) - 1 && upcase(value_name) == upcase(kSwitch); }

void timezone_switched() {
    {
        win32k::UserGuard g;
        ++phone().zone;
    }
    timezone_follow();
    update_timezone();
    phone().changed.notify_all();
}

void timezone_tell() {
    TimeZone z;
    u32 of;
    {
        std::lock_guard lk(g_mu);
        z = g_zone;
        of = g_news;
    }
    const i32 east = minutes_east(time(nullptr));
    // Once for each zone and for each change to daylight saving time and back; a process that is late has nothing to tell.
    const u32 news = (of + 1) << 12 | static_cast<u32>(east + 1024);
    u32 before = phone().zone_told;
    do {
        if (before == news || before >> 12 > of + 1) return;
    } while (!phone().zone_told.compare_exchange_weak(before, news));

    {
        RegistryLock lk;
        keep(z, east);
    }
    if (!before) return;  // the session begins
    publish_wnf(kZoneChanged, nullptr, 0);
    const u32 what[2] = {0, ~0u};
    publish_wnf(kZoneEvent, what, sizeof what);
}

}  // namespace pn
