#ifndef RESOLVER_H
#define RESOLVER_H

#include <stddef.h>
#include <stdint.h>

#include "dns.h"
#include "zones.h"
#include "blocklist.h"

#define MAX_CNAME_HOPS 8

// DNS resolution result statuses
typedef enum {
    RESOLVER_LOCAL,
    RESOLVER_BLOCKED,
    RESOLVER_FORWARD,
    RESOLVER_ERROR
} resolver_status;

// Resolver result
typedef struct {
    resolver_status status;

    uint8_t rcode;
    int authoritative;

    dns_rr *answers;
    size_t answer_count;

    dns_rr *authority;
    size_t authority_count;

} resolver_result;

// initializes resolver result
void resolver_result_init(resolver_result *result);

// Frees resources allocated by resolver
void resolver_result_free(resolver_result *result);

// Processes dns request locally
int resolver_resolve(const zone_database *db, const dns_message *message, resolver_result *result);

//
int resolver_resolve_with_blocklist(
    const zone_database *zones,
    const blocklist_database *blocklist,
    const dns_message *message,
    resolver_result *result
);

#endif