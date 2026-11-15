#ifndef BLOCKLIST_H
#define BLOCKLIST_H

#include <stddef.h>

#define BLOCKLIST_ERROR_MESSAGE_SIZE 256

typedef struct {
    char **entries;
    size_t count;
    size_t capacity;
} blocklist_database;

typedef struct {
    const char *filename;
    size_t line;
    char message[BLOCKLIST_ERROR_MESSAGE_SIZE];
} blocklist_error;

// Initializes an empty blocklist database.
void blocklist_database_init(blocklist_database *db);

// Loads all blocklist files, returns 0 on success, -1 on error
int blocklist_database_load_files(
    blocklist_database *db,
    const char *const *filenames,
    size_t file_count,
    blocklist_error *error
);

// Checks whether a domain is blocked.
int blocklist_contains(const blocklist_database *db, const char *domain);

// Frees the entire database.
void blocklist_database_free(blocklist_database *db);

#endif