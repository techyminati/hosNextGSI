// pntwifi.dll: a service in the process of Windows' own Wi-Fi service (WlanSvc). It keeps Windows connected with the
// network that Android uses. Windows would connect by itself only with networks whose password it has; nobody shall have
// to type again what Android knows, so this asks WlanSvc to connect, with a profile that has no password in it but a
// placeholder: the adapter (kernel/src/nt/wifi.cpp) is already in that network.
//
// The profile is a kept one, as the connection manager (Wcmsvc) tells the others of the internet behind a network only
// if it has a profile for it. Which networks are known is Android's business, though: Windows has this one profile only.
//
// The adapter's device has a file for this, \\.\NativeWiFiP\ANDROID: a read ends when Android uses another network than
// the one that the last read told of.
#include "windows.h"

typedef struct { u32 security, length; u8 ssid[32]; } Network;

static HANDLE g_stop, g_changed, g_status;
static SERVICE_STATUS g_now = {0x20 /*shares its process*/, SERVICE_START_PENDING};

static void tell(u32 state) {
    g_now.state = state;
    g_now.accepts = state == SERVICE_RUNNING ? 1 /*stop*/ : 0;
    SetServiceStatus(g_status, &g_now);
}

static u32 control(u32 what, u32 type, void* data, void* context) {
    if (what == 1) tell(SERVICE_STOP_PENDING), SetEvent(g_stop);
    return what == 1 || what == 4 ? 0 : 120 /*ERROR_CALL_NOT_IMPLEMENTED*/;
}

static void wlan_news(const WlanNews* n, void* context) {
    if (n->source == 8 /*WLAN_NOTIFICATION_SOURCE_ACM*/ || n->code == 7 /*of _MSM: a radio is switched*/) SetEvent(g_changed);
}

// ---- a profile ---------------------------------------------------------------------------------

static u16* add(u16* to, const u16* s) {
    while (*s) *to++ = *s++;
    return *to = 0, to;
}
static u16* add_text(u16* to, const u16* s) {  // as XML
    for (; *s; ++s) {
        if (*s == '<') to = add(to, L"&lt;");
        else if (*s == '>') to = add(to, L"&gt;");
        else if (*s == '&') to = add(to, L"&amp;");
        else *to++ = *s;
    }
    return *to = 0, to;
}

// `name` gets the profile's, which is the network's if that is text
static void profile(const Network* n, u16* to, u16 name[65]) {
    static const u16 kHex[] = L"0123456789ABCDEF";
    u16 hex[65];
    u32 k;
    for (k = 0; k < n->length; ++k) hex[2 * k] = kHex[n->ssid[k] >> 4], hex[2 * k + 1] = kHex[n->ssid[k] & 15];
    hex[2 * k] = 0;
    k = (u32)MultiByteToWideChar(65001 /*UTF-8*/, 8 /*nothing else*/, n->ssid, (int)n->length, name, 32);
    name[k] = 0;
    for (u32 i = 0; i < k; ++i)
        if (name[i] < ' ') k = 0;
    if (!k) add(name, hex);
    to = add(to, L"<?xml version=\"1.0\"?><WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\"><name>");
    to = add_text(to, name);
    to = add(to, L"</name><SSIDConfig><SSID><hex>");
    to = add(to, hex);
    to = add(to, L"</hex></SSID></SSIDConfig><connectionType>ESS</connectionType><connectionMode>manual</connectionMode>"
                 L"<MSM><security><authEncryption><authentication>");
    to = add(to, n->security ? L"WPA2PSK</authentication><encryption>AES" : L"open</authentication><encryption>none");
    to = add(to, L"</encryption><useOneX>false</useOneX></authEncryption>");
    if (n->security) to = add(to, L"<sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>known to Android</keyMaterial></sharedKey>");
    add(to, L"</security></MSM></WLANProfile>");
}

// ---- keeping connected -------------------------------------------------------------------------

typedef struct {
    HANDLE wlan;
    GUID adapter;
} Wlan;

static int open_wlan(Wlan* w) {
    u32 version;
    WlanInterfaces* all = 0;
    if (w->wlan) return 1;
    if (WlanOpenHandle(2, 0, &version, &w->wlan)) return w->wlan = 0, 0;
    if (!WlanEnumInterfaces(w->wlan, 0, &all)) {
        const u32 count = all->count;
        w->adapter = all->one[0].id;
        WlanFreeMemory(all);
        if (count && !WlanRegisterNotification(w->wlan, 8 | 16, 1, wlan_news, 0, 0, 0)) return 1;
    }
    WlanCloseHandle(w->wlan, 0);
    return w->wlan = 0, 0;
}

enum { kThere, kBusy, kElsewhere, kNoService };

static int where(Wlan* w, const Network* n) {
    u32 bytes, state, *p;
    WlanConnection* now;
    if (!open_wlan(w)) return kNoService;
    if (WlanQueryInterface(w->wlan, &w->adapter, 6 /*its state*/, 0, &bytes, (void**)&p, 0)) {
        WlanCloseHandle(w->wlan, 0);
        w->wlan = 0;
        return kNoService;
    }
    state = *p;
    WlanFreeMemory(p);
    if (state == 4 /*disconnected*/) return kElsewhere;
    if (state != 1 /*connected*/ || WlanQueryInterface(w->wlan, &w->adapter, 7 /*the connection*/, 0, &bytes, (void**)&now, 0)) return kBusy;
    int there = now->ssid.length == n->length;
    for (u32 i = 0; there && i < n->length; ++i) there = now->ssid.ssid[i] == n->ssid[i];
    WlanFreeMemory(now);
    return there ? kThere : kElsewhere;
}

static int same(const u16* a, const u16* b) {
    while (*a && *a == *b) ++a, ++b;
    return *a == *b;
}

// Deletes the profiles of all networks but `name`
static void forget(Wlan* w, const u16* name) {
    WlanProfiles* all;
    if (WlanGetProfileList(w->wlan, &w->adapter, 0, &all)) return;
    for (u32 i = 0; i < all->count; ++i)
        if (!same(all->one[i].name, name)) WlanDeleteProfile(w->wlan, &w->adapter, all->one[i].name, 0);
    WlanFreeMemory(all);
}

// Switches Wi-Fi on in Windows. WlanSvc keeps how the switch was, and Android's Wi-Fi may have been off in the last session.
static void switch_on(Wlan* w) {
    WlanRadio* r;
    u32 bytes;
    if (WlanQueryInterface(w->wlan, &w->adapter, 4 /*the radio*/, 0, &bytes, (void**)&r, 0)) return;
    for (u32 i = 0; i < r->count && i < 64; ++i) {
        r->one[i].software = r->one[i].software != 1 ? 1 : 0;
        if (r->one[i].software) WlanSetInterface(w->wlan, &w->adapter, 4, sizeof r->one[i], &r->one[i], 0);
    }
    WlanFreeMemory(r);
}

static void join(Wlan* w, const Network* n) {
    static u16 xml[1200];
    u16 name[65];
    u32 reason;
    WlanConnectionParameters p = {0 /*a profile that is kept*/, name, 0, 0, 1 /*with access points*/, 0};
    profile(n, xml, name);
    forget(w, name);
    if (!WlanSetProfile(w->wlan, &w->adapter, 0, xml, 0, 1, 0, &reason)) WlanConnect(w->wlan, &w->adapter, &p, 0);
}

static u32 work(void* unused) {
    static Network next;
    static OVERLAPPED o;
    Wlan w = {0};
    Network n = {0};
    HANDLE device = CreateFileW(L"\\\\.\\NativeWiFiP\\ANDROID", 0x80000000, 3, 0, 3, 0x40000000 /*overlapped*/, 0);
    HANDLE all[3] = {g_stop, CreateEventW(0, 1, 0, 0), g_changed};
    u32 failures = 0, wait = INFINITE;
    // How often Wi-Fi is still switched on, until Windows is connected: at its start WlanSvc switches it off some time after
    // it can be asked. Later nobody does: who switches it off in Windows has it off until Android uses another network.
    u32 switches = 0;
    o.hEvent = all[1];
    if (device != INVALID_HANDLE_VALUE) ReadFile(device, &next, sizeof next, 0, &o);
    while (device != INVALID_HANDLE_VALUE) {
        const u32 what = WaitForMultipleObjects(3, all, 0, wait);
        if (what == 0) break;
        if (what == 1) {
            n = next, failures = 0, switches = 8;
            ReadFile(device, &next, sizeof next, 0, &o);
        } else if (what == 2) {  // Windows is at work; when it is done there is no more news
            wait = n.length ? 1500 : INFINITE;
            continue;
        }
        wait = INFINITE;
        if (!n.length) {
            if (open_wlan(&w)) forget(&w, L"");
            continue;
        }
        if (switches && open_wlan(&w)) switch_on(&w), --switches;
        switch (where(&w, &n)) {
            case kThere: failures = switches = 0; break;
            case kBusy: wait = 3000; break;
            case kNoService: wait = 5000; break;
            case kElsewhere:
                join(&w, &n);
                wait = ++failures < 6 ? 5000 : 60000;
        }
    }
    CancelIoEx(device, 0);
    CloseHandle(device);
    if (w.wlan) WlanCloseHandle(w.wlan, 0);
    tell(SERVICE_STOPPED);
    return 0;
}

EXPORT void ServiceMain(u32 argc, u16** argv) {
    g_status = RegisterServiceCtrlHandlerExW(L"pntwifi", control, 0);
    if (!g_status) return;
    g_stop = CreateEventW(0, 1, 0, 0), g_changed = CreateEventW(0, 0, 0, 0);
    HANDLE t = CreateThread(0, 0, work, 0, 0, 0);
    tell(t ? SERVICE_RUNNING : SERVICE_STOPPED);
    if (t) CloseHandle(t);
}

BOOL DllMain(HANDLE self, u32 why, void* reserved) { return 1; }
