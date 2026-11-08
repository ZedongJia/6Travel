#include "capture.h"
#include "cmdline.h"
#include "conf.h"
#include "controller.h"
#include "utils.h"
#include "modules/module.h"
#include <cstdlib>
#include <ctime>

int main(int argc, char *argv[])
{
    init_modules();

    CommandLineParser::parse(argc, argv);
    // RNG is seeded inside parse() (before the run event is written).
    
    check_root();

    AsyncSniffer::start_capture();

    ProbeController controller;

    controller.perform_probe();

    AsyncSniffer::stop_capture();

    CommandLineParser::release();

    free_modules();
    return 0;
}