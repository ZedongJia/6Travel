#include "capture.h"
#include "cmdline.h"
#include "conf.h"
#include "controller.h"
#include "utils.h"
#include "modules/module.h"

int main(int argc, char *argv[])
{    
    init_modules();
    
    CommandLineParser::parse(argc, argv);
    
    check_root();

    AsyncSniffer::start_capture();

    ProbeController controller;

    controller.perform_probe(Conf::inlist);

    AsyncSniffer::stop_capture();

    free_modules();
    return 0;
}