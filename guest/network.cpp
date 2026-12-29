// SPDX-License-Identifier: AGPL-3.0-only
// The connection without Android's framework: the kernel's interfaces and routes, and
// hosnext-wifi for the network's name. From Droidmony's Net.java.
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../recovery/wifi/protocol.h"
#include "files.h"
#include "guest.h"

namespace hosnext {
namespace {

// One request to hosnext-wifi; empty when it is not there. It answers root only.
std::string askWifi(const std::string& request) {
    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    memcpy(a.sun_path + 1, kSocket, strlen(kSocket));
    const socklen_t length = offsetof(sockaddr_un, sun_path) + 1 + strlen(kSocket);
    const timeval timeout{2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    std::string reply;
    const std::string line = request + "\n";
    ucred peer{};
    socklen_t size = sizeof(peer);
    // follow() has put its rights aside, and takes them back for this alone.
    const uid_t self = geteuid();
    const bool root = getuid() == 0 && self != 0 && seteuid(0) == 0;
    const bool connected = connect(fd, reinterpret_cast<sockaddr*>(&a), length) == 0;
    if (root && seteuid(self) != 0) _exit(1);
    // The name is anyone's to take while hosnext-wifi is not up.
    if (connected &&
        getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0 && peer.uid == 0 &&
        write(fd, line.data(), line.size()) == static_cast<ssize_t>(line.size())) {
        char buffer[512];
        for (ssize_t n; (n = read(fd, buffer, sizeof(buffer))) > 0;) reply.append(buffer, n);
    }
    close(fd);
    return reply;
}

Wifi wifiNow() {
    Wifi w;
    const auto state = fields(askWifi("STATUS"), '\t');
    if (state.size() < 3 || state[0] != "STATE" || state[1] != "online" || state[2] == "-") {
        return w;
    }
    // LINK bssid MHz dBm Mbit/s security
    const auto link = fields(askWifi("LINK"), '\t');
    if (link.size() < 6 || link[0] != "LINK") return w;
    const int security = securityNumber(link[5]);
    if (security < 0) return w;  // a login HarmonyOS could not show stays a cable
    w.ssid = fromHex(state[2]);
    w.bssid = link[1];
    w.security = security;
    if (link[2] != "-") w.freq = atoi(link[2].c_str());
    if (link[3] != "-") w.rssi = atoi(link[3].c_str());
    if (link[4] != "-") w.speed = atoi(link[4].c_str());
    return w;
}

struct Route {
    int index = 0;
    uint32_t gateway = 0;
};

// The IPv4 default routes of every table: netd's way of routing keeps none in the main one.
std::vector<Route> defaultRoutes() {
    std::vector<Route> out;
    const int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) return out;
    struct {
        nlmsghdr header;
        rtmsg route;
    } request{};
    request.header.nlmsg_len = sizeof(request);
    request.header.nlmsg_type = RTM_GETROUTE;
    request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.route.rtm_family = AF_INET;
    const timeval timeout{1, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    bool done = send(fd, &request, sizeof(request), 0) != sizeof(request);
    alignas(nlmsghdr) char buffer[8192];
    while (!done) {
        int n = static_cast<int>(recv(fd, buffer, sizeof(buffer), 0));
        if (n <= 0) break;
        for (auto* h = reinterpret_cast<nlmsghdr*>(buffer); NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) {
                done = true;
                break;
            }
            auto* r = static_cast<rtmsg*>(NLMSG_DATA(h));
            if (r->rtm_dst_len != 0 || r->rtm_type != RTN_UNICAST) continue;
            Route route;
            int left = RTM_PAYLOAD(h);
            for (auto* a = RTM_RTA(r); RTA_OK(a, left); a = RTA_NEXT(a, left)) {
                if (a->rta_type == RTA_OIF) memcpy(&route.index, RTA_DATA(a), 4);
                if (a->rta_type == RTA_GATEWAY) memcpy(&route.gateway, RTA_DATA(a), 4);
            }
            if (route.index) out.push_back(route);
        }
    }
    close(fd);
    return out;
}

bool mobile(const std::string& name) {
    return name.rfind("rmnet", 0) == 0 || name.rfind("ccmni", 0) == 0;
}

}  // namespace

Connection connection(const Container& c, Wifi* wifi, std::string* iface) {
    *wifi = wifiNow();
    Connection out;
    iface->clear();
    ifaddrs* all = nullptr;
    if (getifaddrs(&all) != 0) all = nullptr;
    const auto routes = defaultRoutes();
    // The interface of a default route; on Wi-Fi, wlan's before any other.
    int best = 0;
    for (ifaddrs* a = all; a; a = a->ifa_next) {
        if (!a->ifa_addr || a->ifa_addr->sa_family != AF_INET) continue;
        if ((a->ifa_flags & IFF_LOOPBACK) || !(a->ifa_flags & IFF_UP)) continue;
        const std::string name = a->ifa_name;
        const unsigned index = if_nametoindex(a->ifa_name);
        for (const Route& r : routes) {
            if (static_cast<unsigned>(r.index) != index) continue;
            const int score = !wifi->ssid.empty() && name.rfind("wlan", 0) == 0 ? 2 : 1;
            if (score <= best) continue;
            best = score;
            *iface = name;
            out.ip = reinterpret_cast<sockaddr_in*>(a->ifa_addr)->sin_addr.s_addr;
            out.gateway = r.gateway;
            if (a->ifa_netmask) {
                out.prefix = __builtin_popcount(
                        reinterpret_cast<sockaddr_in*>(a->ifa_netmask)->sin_addr.s_addr);
            }
        }
    }
    if (all) freeifaddrs(all);
    if (!wifi->ssid.empty()) {
        out.kind = kWifi;
    } else if (!iface->empty()) {
        out.kind = !c.pc && mobile(*iface) ? kMobile : kCable;
    }
    // HarmonyOS only needs something to show: the data takes the host's way.
    if (!out.ip) out.ip = inet_addr("192.0.0.2");
    if (!out.gateway) out.gateway = inet_addr("192.0.0.1");
    // The DHCP server's resolvers go to netd and are not to be read back.
    out.dns = inet_addr(property("net.dns1", "8.8.8.8").c_str());
    if (out.dns == INADDR_NONE) out.dns = inet_addr("8.8.8.8");
    return out;
}

void tellNetwork(const Container& c, const Connection& now, const Wifi& wifi) {
    const std::string line = netLine(now);
    replaceFile(c.run + "/net", line);
    replaceFile(c.msh + "/net", line);
    replaceFile(c.msh + "/wifi", wifiText(wifi));
    // No card without the framework: absent, in both places.
    replaceFile(c.msh + "/sim", "state=1\n");
    replaceFile(c.msh + "/sim1", "state=1\n");
    if (wifi.ssid.empty()) return;
    const std::string folder = c.root + "/data/service/el1/public/wifi";
    makeDirs(folder);
    const std::string file = folder + "/device_config.conf";
    const std::string old = readFile(file), known = knownNetworks(old, wifi);
    if (known != old) writeFile(file, known);
}

}  // namespace hosnext
