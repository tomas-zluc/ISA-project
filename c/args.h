#ifndef ARGS_H
#define ARGS_H

typedef struct {
    char *doh_url;
    char *address;

    unsigned int port;
    unsigned int timeout;

    char **zone_files;
    int zone_files_count;

    char **blocklist_files;
    int blocklist_files_count;

    int insecure;
    int help;

}args_struct;

int parse_args(int argc, char **argv, args_struct *args);
int is_number(const char *argument);
void print_help(void);
void free_args(args_struct *args);

#endif