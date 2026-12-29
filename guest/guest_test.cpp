// SPDX-License-Identifier: GPL-3.0-or-later
// On the host: clang++ -std=c++20 guest_test.cpp -o /tmp/guest_test && /tmp/guest_test
#include <assert.h>
#include <stdio.h>

#include "identity.h"
#include "state.h"
#include "text.h"

using namespace hosnext;

int main() {
    assert(displayConfig("<dpi>480</dpi><cutoutArea>1 2 3 4</cutoutArea>"
                         "<defaultDisplayCutoutPath>M0</defaultDisplayCutoutPath>", 170) ==
           "<dpi>170</dpi><cutoutArea>0 0 0 0</cutoutArea>"
           "<defaultDisplayCutoutPath></defaultDisplayCutoutPath>");
    assert(standardPpi("\"standard_ppi\": 240.5,", "99.0000") == "\"standard_ppi\": 99.0000,");
    const std::string off = noHibernate(
            "[\n    { \"name\": \"settings.power.enable_hibernate\", \"value\" : \"1\" }\n]");
    assert(off.find("hibernate_flag\", \"value\": \"0\"") < off.find("enable_hibernate"));
    assert(off.find("\"value\" : \"0\"") != std::string::npos);
    assert(noHibernate(off) == off);
    assert(bootSound("\"cust.bootanimation.sounds\": \"\"", "/a.ogg") ==
           "\"cust.bootanimation.sounds\": \"/a.ogg\"");
    assert(plainMicrophone("<a>\n  <devicePort type=\"DEVICE_TYPE_MIC\" "
                           "effectChain=\"EFFECTCHAIN_TRANS\"/>\n</a>") == "<a>\n</a>");

    const std::string sn = newSerial();
    assert(validSerial(sn) && sn.size() == 16 && sn.rfind("DRMY", 0) == 0);
    const std::string n = imei(sn, 0);
    assert(n.size() == 15 && n != imei(sn, 1));
    assert(meid(sn, 0).size() == 14);
    assert(cmdline("a=1 ohos.boot.sn=old quiet", "DRMYX", "Europe/Paris", "HBN-AL10", "hw/cn") ==
           "a=1 devmodel=HBN-AL10 certifiedModel=HBN-AL10 vendorcountry=hw/cn oemSn=DRMYX "
           "ohos.boot.msh_zone=Europe/Paris ohos.boot.sn=DRMYX quiet\n");
    assert(firstParameters("x=1\nconst.hds.immersive_material_level=2\n") ==
           "const.hds.immersive_material_level=0\n");
    assert(firstParameters("x=1\n").empty());
    assert(variantOf({{"A", "const.product.name=Other"},
                      {"B", "const.product.name=\"HUAWEI Pura 70 Pro+\""}},
                     "Pura 70 Pro+") == "B");
    assert(phoneDpi(1080) == 480);
    assert(pcDpi(1080, 400) == 288);
    assert(standardMousePpi(1080, 2340, 400) > 250);

    Connection c;
    c.ip = 0x0200a8c0;
    c.kind = kWifi;
    assert(netLine(c) == "33597632 24 0 0 2\n");
    assert(dotted(c.ip) == "192.168.0.2" && netmask(24) == "255.255.255.0");
    Wifi w;
    w.ssid = "Home";
    w.bssid = "aa:bb:cc:dd:ee:ff";
    w.security = 2;
    const std::string known = knownNetworks("", w);
    assert(known.find("[WifiDeviceConfig_1]") == 0 && known.find("HexSsid=486f6d65\n") != known.npos);
    assert(knownNetworks(known, w) == known);
    Traffic t;
    assert(deviceTraffic("Inter-|\n wlan0: 100 2 0 0 0 0 0 0 300 4 0 0 0 0 0 0\n", "wlan0", &t));
    assert(t.rxBytes == 100 && t.rxPackets == 2 && t.txBytes == 300 && t.txPackets == 4);
    assert(brightness(60) == 153 && brightness(0) == 3 && brightness(200) == 255);
    Battery b;
    b.capacity = 80;
    assert(batteryEvent(b).find("POWER_SUPPLY_CAPACITY=80\n") != std::string::npos);
    puts("guest_test: ok");
}
