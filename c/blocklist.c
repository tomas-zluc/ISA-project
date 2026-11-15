#include "blocklist.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>

// Initializes database.
void blocklist_database_init(blocklist_database *db) {
    if (db == NULL) {
        return;
    }

    memset(db, 0, sizeof(*db));
}

// Frees database.
void blocklist_database_free(blocklist_database *db) {
    if (db == NULL) {
        return;
    }

    for (size_t i = 0; i < db->count; i++) {
        free(db->entries[i]);
    }

    free(db->entries);
    memset(db, 0, sizeof(*db));
}

// Sets error information.
static void set_error(blocklist_error *error, const char *filename, size_t line, const char *message) {
    if (error == NULL) {
        return;
    }

    error->filename = filename;
    error->line = line;

    snprintf(error->message, sizeof(error->message), "%s", message);
}

// Checks whether token contains only digits and dots.
static int is_numeric_address(const char *token) {
    if (token == NULL || *token == '\0') {
        return 0;
    }

    for (size_t i = 0; token[i] != '\0'; i++) {
        if (!isdigit((unsigned char)token[i]) && token[i] != '.') {
            return 0;
        }
    }

    return 1;
}

// Checks whether a name is a hosts header name.
static int is_hosts_header(const char *name) {
    static const char *ignored[] = {
        "localhost",
        "localhost.localdomain",
        "local",
        "broadcasthost",
        "ip6-localhost",
        "ip6-loopback",
        "ip6-localnet",
        "ip6-mcastprefix",
        "ip6-allnodes",
        "ip6-allrouters",
        "ip6-allhosts"
    };

    size_t count = sizeof(ignored) / sizeof(ignored[0]);

    for (size_t i = 0; i < count; i++) {
        if (strcmp(name, ignored[i]) == 0) {
            return 1;
        }
    }

    return 0;
}

// Validates and normalizes a domain name, removes trailing dot and lowercases
// Returns 0 on success, -1 on invalid name.
static int normalize_domain(const char *input, char output[254]) {
    if (input == NULL || output == NULL) {
        return -1;
    }

    size_t length = strlen(input);

    // Remove optional trailing dot.
    if (length > 0 && input[length - 1] == '.') {
        length--;
    }

    if (length == 0 || length > 253) {
        return -1;
    }

    size_t label_length = 0;
    size_t label_count = 1;

    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char)input[i];

        if (c == '.') {
            if (label_length == 0 || label_length > 63) {
                return -1;
            }

            label_length = 0;
            label_count++;
            continue;
        }

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) {
            return -1;
        }

        label_length++;
    }

    if (label_length == 0 || label_length > 63 || label_count > 127) {
        return -1;
    }

    for (size_t i = 0; i < length; i++) {
        output[i] = (char)tolower((unsigned char)input[i]);
    }

    output[length] = '\0';

    return 0;
}

// Adds an entry to the database.
static int append_entry(blocklist_database *db, const char *domain) {
    if (db->count == db->capacity) {
        size_t new_capacity = db->capacity == 0 ? 64 : db->capacity * 2;

        char **new_entries = realloc(
            db->entries,
            new_capacity * sizeof(char *)
        );

        if (new_entries == NULL) {
            return -1;
        }

        db->entries = new_entries;
        db->capacity = new_capacity;
    }

    char *copy = strdup(domain);

    if (copy == NULL) {
        return -1;
    }

    db->entries[db->count++] = copy;

    return 0;
}

// Parses one token and adds it if it is a valid domain
static int process_token(blocklist_database *db, const char *token, const char *filename, size_t line, blocklist_error *error) {
    // Ignore IPv4 addresses and other numeric/dot-only tokens
    if (is_numeric_address(token)) {
        return 0;
    }

    char normalized[254];

    if (normalize_domain(token, normalized) != 0) {
        set_error(error, filename, line, "invalid domain name");
        return -1;
    }

    // Ignore hosts header names.
    if (is_hosts_header(normalized)) {
        return 0;
    }

    if (append_entry(db, normalized) != 0) {
        set_error(error, filename, line, "out of memory");
        return -1;
    }

    return 0;
}

// Loads one file into a temporary database
static int load_file(blocklist_database *db, const char *filename, blocklist_error *error) {
    FILE *file = fopen(filename, "r");

    if (file == NULL) {
        set_error(error, filename, 0, "cannot open file");
        return -1;
    }

    char *line = NULL;
    size_t line_capacity = 0;
    ssize_t length;

    size_t line_number = 0;
    int status = 0;

    while ((length = getline(&line, &line_capacity, file)) != -1) {
        line_number++;

        // Remove comments
        char *comment = strchr(line, '#');

        if (comment != NULL) {
            *comment = '\0';
        }

        // Get first token
        char *saveptr = NULL;
        char *token = strtok_r(line, " \t\r\n\v\f", &saveptr);

        if (token == NULL) {
            continue;
        }

        // Published IPv6 hosts entries are ignored entirely.
        if (strchr(token, ':') != NULL) {
            continue;
        }

        // Process all tokens on the line.
        while (token != NULL) {
            if (process_token(db, token, filename, line_number, error) != 0) {
                status = -1;
                break;
            }

            token = strtok_r(NULL, " \t\r\n\v\f", &saveptr);
        }

        if (status != 0) {
            break;
        }
    }

    if (status == 0 && ferror(file)) {
        set_error(error, filename, line_number, "error reading file");
        status = -1;
    }

    free(line);
    fclose(file);

    return status;
}

// Compares two entries
static int compare_entries(const void *a, const void *b) {
    const char *const *entry_a = a;
    const char *const *entry_b = b;

    return strcmp(*entry_a, *entry_b);
}

// Sorts entries and removes duplicates
static void sort_and_deduplicate(blocklist_database *db) {
    if (db->count == 0) {
        return;
    }

    qsort(db->entries, db->count, sizeof(char *), compare_entries);

    size_t unique_count = 1;

    for (size_t i = 1; i < db->count; i++) {
        if (strcmp(db->entries[i], db->entries[unique_count - 1]) == 0) {
            free(db->entries[i]);
            continue;
        }

        db->entries[unique_count++] = db->entries[i];
    }

    db->count = unique_count;
}

// Loads all files 
int blocklist_database_load_files(blocklist_database *db, const char *const *filenames, size_t file_count, blocklist_error *error) {
    if (db == NULL || (file_count > 0 && filenames == NULL)) {
        return -1;
    }

    blocklist_database temporary;
    blocklist_database_init(&temporary);

    for (size_t i = 0; i < file_count; i++) {
        if (load_file(&temporary, filenames[i], error) != 0) {
            blocklist_database_free(&temporary);
            return -1;
        }
    }

    sort_and_deduplicate(&temporary);

    // Replace old database only after successful loading
    blocklist_database_free(db);
    *db = temporary;

    return 0;
}

// Binary search in db
static int entry_exists(const blocklist_database *db, const char *domain) {
    size_t left = 0;
    size_t right = db->count;

    while (left < right) {
        size_t middle = left + (right - left) / 2;

        int comparison = strcmp(domain, db->entries[middle]);

        if (comparison == 0) {
            return 1;
        }

        if (comparison < 0) {
            right = middle;
        }else {
            left = middle + 1;
        }
    }

    return 0;
}

// Checks exact domain and all parent domains
int blocklist_contains(const blocklist_database *db, const char *domain) {
    if (db == NULL || domain == NULL) {
        return 0;
    }

    char normalized[254];

    if (normalize_domain(domain, normalized) != 0) {
        return 0;
    }

    char *candidate = normalized;

    while (*candidate != '\0') {
        if (entry_exists(db, candidate)) {
            return 1;
        }

        char *dot = strchr(candidate, '.');

        if (dot == NULL) {
            break;
        }

        candidate = dot + 1;
    }

    return 0;
}
