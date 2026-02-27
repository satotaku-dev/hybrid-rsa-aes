#ifndef DEBUG_H
#define DEBUG_H

#include <stdio.h>
#include <string.h>

static inline void debug_printf(const char* func_name, const char* fmt)
{
    if (   strcmp(func_name, "") == 0
	    //|| strcmp(func_name, "generatePrime") == 0
        || strcmp(func_name, "modPow") == 0
        || strcmp(func_name, "main") == 0)
    {
        printf("[%s] %s\n", func_name, fmt);
        fflush(stdout);
    }
}

#endif