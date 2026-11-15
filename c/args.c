#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "args.h"

#define DEFAULT_TIMEOUT 3
#define DEFAULT_PORT 53
#define UPPER_TIMEOUT_LIMIT 3600
#define LOWER_TIMEOUT_LIMIT 1
#define UPPER_PORT_LIMIT 65535
#define LOWER_PORT_LIMIT 1

static int add_file(char ***files, int *count, const char *filename){
    char **new_files = realloc(*files, (*count +1) * sizeof(char *));

    if(new_files == NULL){
        return 1;
    }

    *files = new_files;

    char *filename_copy = strdup(filename);

    if (filename_copy == NULL) {
        return 1;
    }

    (*files)[*count] = filename_copy;
    (*count)++;

    return 0;
}


//ret 0 - ok, ret 1 - error
int parse_args(int argc, char **argv, args_struct *args){

    memset(args, 0, sizeof(args_struct));
    args->timeout = DEFAULT_TIMEOUT;
    args->port = DEFAULT_PORT;

    int port_set = 0;
    int timeout_set = 0;
    int url_set = 0;
    int address_set = 0;

    for(int i = 1; i < argc; i++){

        //Parse help flag
        if(strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0){
            args->help = 1;
            return 0;
        }

        else if(strcmp(argv[i], "-p") == 0){
            if(argc == (i + 1) || argv[i+1][0] == '-'){
                fprintf(stderr, "ERROR: -p requires a value! \n");
                return 1;
            }

            if(port_set == 1){
                fprintf(stderr, "ERROR: Port must be inputted only once! \n");
                return 1;
            }

            if(is_number(argv[i+1]) != 0){
                fprintf(stderr, "ERROR: -p requires a number value \n");
                return 1;
            }

            int port = atoi(argv[i+1]);

            if(port > UPPER_PORT_LIMIT || port < LOWER_PORT_LIMIT){
                fprintf(stderr, "ERROR: Port nubmber out of bouds! \n");
                return 1;
            }

            args->port = port;
            port_set = 1;
            i++;
        }

        else if(strcmp(argv[i], "--insecure") == 0){
            args->insecure = 1;
        }

        else if(strcmp(argv[i], "-w") == 0){
            
            if(argc == (i + 1) || argv[i+1][0] == '-'){
                fprintf(stderr, "ERROR: -w requires a value! \n");
                return 1;
            }
            
            if(timeout_set == 1){
                fprintf(stderr, "ERROR: Timeout must be inputted only once! \n");
                return 1;
            }

            if(is_number(argv[i+1]) != 0){
                fprintf(stderr, "ERROR: Timeout must be a number!\n");
                return 1;
            }

            int timeout = atoi(argv[i+1]);

            if(UPPER_TIMEOUT_LIMIT < timeout || timeout < LOWER_TIMEOUT_LIMIT){
                fprintf(stderr, "ERROR: Timeout out of bounds! \n");
                return 1;
            }

            args->timeout = timeout;
            i++;
            timeout_set = 1;
        }

        else if(strcmp(argv[i], "-u") == 0){
         
            if(argc == (i + 1) || argv[i+1][0] == '-'){
                fprintf(stderr, "ERROR: -u requires a value! \n");
                return 1;
            }

            if(url_set == 1){
                fprintf(stderr, "ERROR: DOH URL must be inputted only once! \n");
                return 1;
            }
            
            args->doh_url = strdup(argv[i + 1]);

            if (args->doh_url == NULL) {
                fprintf(stderr, "ERROR: Memory allocation failed!\n");
                return 1;
            }

            i++;
            url_set = 1;
        }

        else if(strcmp(argv[i], "-a") == 0){
         
            if(argc == (i + 1) || argv[i+1][0] == '-'){
                fprintf(stderr, "ERROR: -a requires a value! \n");
                return 1;
            }

            if(address_set == 1){
                fprintf(stderr, "ERROR: Address must be inputted only once! \n");
                return 1;
            }

            args->address = strdup(argv[i + 1]);

            if (args->address == NULL) {
                fprintf(stderr, "ERROR: Memory allocation failed!\n");
                return 1;
            }

            i++;
            address_set = 1;
        }
 
        else if (strcmp(argv[i], "-z") == 0) {

            if (i + 1 >= argc || argv[i + 1][0] == '-') {
                fprintf(stderr, "ERROR: -z requires a filename!\n");
                return 1;
            }

            if (add_file(&args->zone_files, &args->zone_files_count, argv[i + 1]) != 0) {
                fprintf(stderr, "ERROR: Failed to allocate memory for zone file!\n");
                return 1;
            }

            i++;
        }

        else if (strcmp(argv[i], "-b") == 0) {

            if (i + 1 >= argc || argv[i + 1][0] == '-') {
                fprintf(stderr, "ERROR: -b requires a filename!\n");
                free_args(args);
                return 1;
            }

            if (add_file(&args->blocklist_files,
                        &args->blocklist_files_count,
                        argv[i + 1]) != 0) {
                fprintf(stderr, "ERROR: Failed to allocate memory for blocklist file!\n");
                free_args(args);
                return 1;
            }

            i++;
        }

        else{
            fprintf(stderr, "ERROR: Unknown argument passed! \n");
            return 1;
        }
    }

    if (url_set == 0) {
        fprintf(stderr, "ERROR: Missing required argument -u!\n");
        return 1;
    }

    return 0;
}

int is_number(const char *argument) {
    if (argument == NULL || argument[0] == '\0') {
        return 1;
    }

    for (int i = 0; argument[i] != '\0'; i++) {
        if (argument[i] < '0' || argument[i] > '9') {
            return 1;
        }
    }

    return 0;
}

void print_help(void) {
    printf(
        "Usage:\n"
        "  ./isa-dnsproxy -u DOH_URL [OPTIONS]\n"
        "  ./isa-dnsproxy -h | --help\n"
        "\n"
        "Required arguments:\n"
        "  -u DOH_URL          URL of the DNS-over-HTTPS server.\n"
        "                      Must use http:// or https://.\n"
        "\n"
        "Optional arguments:\n"
        "  -p PORT             UDP and TCP port (1-65535, default: 53).\n"
        "  -a ADDRESS          IPv4 or IPv6 address to listen on.\n"
        "  -z ZONEFILE         Zone file. Can be specified multiple times.\n"
        "  -b BLOCKLIST        Blocklist file. Can be specified multiple times.\n"
        "  -w TIMEOUT          Timeout in seconds (1-3600, default: 3).\n"
        "  --insecure          Disable TLS certificate verification.\n"
        "  -h, --help          Display this help message.\n"
        "\n"
        "Examples:\n"
        "  ./isa-dnsproxy -u https://cloudflare-dns.com/dns-query\n"
        "  ./isa-dnsproxy -u https://cloudflare-dns.com/dns-query -p 5353\n"
        "  ./isa-dnsproxy -u https://cloudflare-dns.com/dns-query -z zones.txt\n"
        "  ./isa-dnsproxy -u https://cloudflare-dns.com/dns-query -b blocklist.txt\n"
    );
}

void free_args(args_struct *args){
    if (args == NULL) {
        return;
    }

    free(args->doh_url);
    free(args->address);

    for (int i = 0; i < args->zone_files_count; i++) {
        free(args->zone_files[i]);
    }

    free(args->zone_files);

    for (int i = 0; i < args->blocklist_files_count; i++) {
        free(args->blocklist_files[i]);
    }

    free(args->blocklist_files);

    args->doh_url = NULL;
    args->address = NULL;

    args->zone_files = NULL;
    args->zone_files_count = 0;

    args->blocklist_files = NULL;
    args->blocklist_files_count = 0;
}