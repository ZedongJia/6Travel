#include "capture.h"
#include "cmdline.h"
#include "conf.h"
#include "controller.h"
#include "utils.h"
#include "modules/module.h"

int main(int argc, char *argv[])
{
    check_root();

    init_modules();

    CommandLineParser::parse(argc, argv);

    AsyncSniffer::start_capture();

    ProbeController controller;

    if (!Conf::skip_preprobe)
    {
        info("Perform preprobe...");
        controller.perform_pre_probe(Conf::inlist);
    }
    else
    {
        info("Skipping preprobe...");
    }

    info("Perform probe...");
    controller.perform_probe(Conf::inlist);

    AsyncSniffer::stop_capture();

    free_modules();
    return 0;
}