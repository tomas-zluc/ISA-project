#include <stdio.h>
#include <stdlib.h>

#include "args.h"

int main(int argc, char **argv){

    args_struct args;

    //Checks, if arguments were passed correctly
    if(parse_args(argc, argv, &args) != 0){
        free_args(&args);
        return 1;
    }

    if(args.help == 1){
        print_help();
        free_args(&args);
        return 0;
    }

        // Debug: print parsed arguments
    printf("\n========== PARSED ARGUMENTS ==========\n");

    printf("DoH URL:    %s\n", args.doh_url != NULL ? args.doh_url : "(not set)");
    printf("Address:    %s\n", args.address != NULL ? args.address : "(not set)");
    printf("Port:       %u\n", args.port);
    printf("Timeout:    %u\n", args.timeout);
    printf("Insecure:   %s\n", args.insecure ? "true" : "false");
    printf("Help:       %s\n", args.help ? "true" : "false");

    printf("\nZone files (%d):\n", args.zone_files_count);

    for (int i = 0; i < args.zone_files_count; i++) {
        printf("  [%d] %s\n", i, args.zone_files[i]);
    }

    printf("\nBlocklist files (%d):\n", args.blocklist_files_count);

    for (int i = 0; i < args.blocklist_files_count; i++) {
        printf("  [%d] %s\n", i, args.blocklist_files[i]);
    }

    printf("======================================\n\n");

    free_args(&args);

    return 0;
}