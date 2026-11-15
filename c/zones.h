#ifndef ZONES_H
#define ZONES_H

#include <stddef.h>
#include <stdint.h>

#include "dns.h"

#define ZONE_ERROR_MESSAGE_SIZE 256
#define MAX_ZONE_TOKENS 16

//Parsed zone record struct
typedef struct {
    char *owner;
    uint32_t ttl;
    uint16_t type;
    char **rdata_tokens;
    size_t rdata_count;
    int supported;
} parsed_zone_record;

// loaded DNS zone 
typedef struct {
    char *origin;

    uint32_t default_ttl;
    int has_default_ttl;

    dns_rr *records;
    size_t record_count;
    size_t record_capacity;

    char **owners;
    size_t owner_count;
    size_t owner_capacity;

    size_t soa_index;
    size_t soa_line;

} dns_zone;


// Zones database
typedef struct {
    dns_zone *zones;
    size_t zone_count;
    size_t zone_capacity;
} zone_database;


// Zone load error
typedef struct {
    const char *filename;
    size_t line;
    char message[ZONE_ERROR_MESSAGE_SIZE];
} zone_error;


// Initializes an empty zone database
void zone_database_init(zone_database *db);


// Loads one zone file into the database, returns 1 on success, 0 on error
int zone_database_add_file(zone_database *db, const char *filename, zone_error *error);

// Loads and validates all zone files, Returns 0 on success, -1 on error
int zone_database_load_files(zone_database *db, const char *const *filenames, size_t file_count, zone_error *error);

// Frees all memory allocated by a zone
void zone_free(dns_zone *zone);

// Frees the whole zone database
void zone_database_free(zone_database *db);

// Checks if domain belongs to a zone
int zone_name_in_zone(const dns_zone *zone, const char *domain);

// Finds zone best matching a domain
const dns_zone *zone_database_find_best(const zone_database *db, const char *domain);

//normalize domain name to lowercase, returns 0 on success, -1 on error.
int zone_normalize_name(const char *name, const char *origin, char **result);

#endif