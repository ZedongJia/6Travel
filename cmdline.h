#ifndef CMDLINE_H
#define CMDLINE_H

class CommandLineParser
{
  public:

    static int parse(int argc, char *argv[]);

    static void release();

    static void showHelp(const char *programName, int code);
};

#endif // CMDLINE_H