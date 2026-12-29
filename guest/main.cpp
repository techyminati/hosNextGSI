// SPDX-License-Identifier: GPL-3.0-or-later
//   hosnext-guest prepare KIND   the container's files, before each start (user 2900)
//   hosnext-guest follow         network, battery, zone, brightness while HarmonyOS runs (root)
#include <signal.h>
#include <stdio.h>
#include <string.h>

#include "guest.h"

int main(int argc, char** argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc == 3 && !strcmp(argv[1], "prepare") &&
        (!strcmp(argv[2], "phone") || !strcmp(argv[2], "pc"))) {
        return hosnext::prepare(hosnext::containerOf(argv[2]), argv[2]);
    }
    if (argc == 2 && !strcmp(argv[1], "follow")) {
        const std::string kind = hosnext::property("persist.hosnext.system", "phone");
        return hosnext::follow(hosnext::containerOf(kind == "pc" ? "pc" : "phone"));
    }
    fprintf(stderr, "usage: hosnext-guest prepare phone|pc | follow\n");
    return 2;
}
