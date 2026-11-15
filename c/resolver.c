#include "resolver.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>


void resolver_result_init(resolver_result *result) {
    if (result == NULL) {
        return;
    }

    memset(result, 0, sizeof(*result));
    result->status = RESOLVER_ERROR;
}

void resolver_result_free(resolver_result *result) {
    if (result == NULL) {
        return;
    }

    free(result->answers);
    free(result->authority);

    memset(result, 0, sizeof(*result));
}

//Adds dns record to the records array
static int append_record(dns_rr **records, size_t *count, const dns_rr *record) {
    dns_rr *new_records = realloc(*records, (*count + 1) * sizeof(dns_rr));

    if (new_records == NULL) {
        return -1;
    }

    *records = new_records;
    (*records)[*count] = *record;

    (*count)++;

    return 0;
}

//Verifies domain existance in zone
static int zone_owner_exists(const dns_zone *zone, const char *domain) {
    for (size_t i = 0; i < zone->owner_count; i++) {
        if (strcasecmp(zone->owners[i], domain) == 0) {
            return 1;
        }
    }

    return 0;
}

// Corresponding dns record lookup
static int find_records(const dns_zone *zone, const char *domain, uint16_t qtype, resolver_result *result) {
    for (size_t i = 0; i < zone->record_count; i++) {
        const dns_rr *record = &zone->records[i];

        // Domain must be same
        if (strcasecmp(record->name, domain) != 0) {
            continue;
        }

        // ANY returns all record types
        if (qtype != DNS_TYPE_ANY && record->type != qtype) {
            continue;
        }

        if (append_record(&result->answers, &result->answer_count, record) != 0) {
            return -1;
        }
    }

    return 0;
}

// Helper function, decodes dns name from RDATA CNAME
static char *decode_dns_name(const uint8_t *data, size_t length) {
    if (data == NULL || length == 0) {
        return NULL;
    }

    char *name = malloc(256);

    if (name == NULL) {
        return NULL;
    }

    size_t pos = 0;
    size_t name_len = 0;

    while (pos < length) {
        uint8_t label_len = data[pos++];

        // CNAME RDATA shouldnt contain compression pointer
        if ((label_len & 0xC0) != 0 || label_len > 63) {
            free(name);
            return NULL;
        }

        if (label_len == 0) {
            if (pos != length) {
                free(name);
                return NULL;
            }

            if (name_len == 0) {
                name[name_len++] = '.';
            }

            name[name_len] = '\0';
            return name;
        }

        if (pos + label_len > length || name_len + label_len + 1 >= 256) {
            free(name);
            return NULL;
        }

        memcpy(name + name_len, data + pos, label_len);

        name_len += label_len;
        name[name_len++] = '.';

        pos += label_len;
    }

    free(name);
    return NULL;
}

// Finds CNAME record for given domain
static const dns_rr *find_cname(const dns_zone *zone, const char *domain) {
    for (size_t i = 0; i < zone->record_count; i++) {
        const dns_rr *record = &zone->records[i];

        if (record->type == DNS_TYPE_CNAME &&
            strcasecmp(record->name, domain) == 0) {
            return record;
        }
    }

    return NULL;
}

// adds SOA record to authority section
static int append_soa(const dns_zone *zone, resolver_result *result) {
    if (zone == NULL || result == NULL || zone->soa_index >= zone->record_count) {
        return -1;
    }

    // Get SOA record
    dns_rr soa = zone->records[zone->soa_index];

    if (soa.type != DNS_TYPE_SOA || soa.rdlength < 4) {
        return -1;
    }

    size_t offset = soa.rdlength - 4;

    uint32_t minimum =
        ((uint32_t)soa.rdata[offset] << 24) |
        ((uint32_t)soa.rdata[offset + 1] << 16) |
        ((uint32_t)soa.rdata[offset + 2] << 8) |
        (uint32_t)soa.rdata[offset + 3];

    // TTL = min(SOA TTL, SOA MINIMUM)
    if (minimum < soa.ttl) {
        soa.ttl = minimum;
    }

    return append_record(&result->authority, &result->authority_count, &soa);
}

// keeps track of CNAME string
static int resolve_cname_chain(const zone_database *db, const char *initial_domain, uint16_t qtype, resolver_result *result) {
    char *visited[MAX_CNAME_HOPS + 1] = {0};
    size_t visited_count = 0;

    char *current = strdup(initial_domain);

    if (current == NULL) {
        return -1;
    }

    unsigned int hops = 0;
    int status = 0;
    int finished = 0;

    while (!finished && status == 0) {
        // checks if domain was already visited
        int already_visited = 0;

        for (size_t i = 0; i < visited_count; i++) {
            if (strcasecmp(visited[i], current) == 0) {
                already_visited = 1;
                break;
            }
        }

        if (already_visited) {
            finished = 1;
            continue;
        }

        // Save current domain to visited
        visited[visited_count++] = current;

        // Find zone containnig current domain
        const dns_zone *zone = zone_database_find_best(db, current);

        if (zone == NULL) {
            finished = 1;
            continue;
        }

        // Verify target domain existance
        if (!zone_owner_exists(zone, current)) {
            result->rcode = DNS_RCODE_NXDOMAIN;

            if (append_soa(zone, result) != 0) {
                status = -1;
            }

            finished = 1;
            continue;
        }

        // Attempt to find targeted record type
        size_t answers_before = result->answer_count;

        if (find_records(zone, current, qtype, result) != 0) {
            status = -1;
            continue;
        }

        if (result->answer_count > answers_before) {
            result->rcode = DNS_RCODE_NOERROR;
            finished = 1;
            continue;
        }

        // Max hops check
        if (hops >= MAX_CNAME_HOPS) {
            result->rcode = DNS_RCODE_NOERROR;
            finished = 1;
            continue;
        }

        // Find CNAME record
        const dns_rr *cname = find_cname(zone, current);

        if (cname == NULL) {
            result->rcode = DNS_RCODE_NOERROR;

            if (append_soa(zone, result) != 0) {
                status = -1;
            }

            finished = 1;
            continue;
        }

        // Add CNAME to response
        if (append_record(&result->answers, &result->answer_count, cname) != 0) {
            status = -1;
            continue;
        }

        // Decode target domain
        char *target = decode_dns_name(cname->rdata, cname->rdlength);

        if (target == NULL) {
            status = -1;
            continue;
        }

        current = target;
        hops++;
    }

    // Free visited domains 
    for (size_t i = 0; i < visited_count; i++) {
        free(visited[i]);
    }

    if (status != 0) {
        return -1;
    }

    return 0;
}

int resolver_resolve(const zone_database *db, const dns_message *message, resolver_result *result) {
    if (db == NULL || message == NULL || result == NULL ||
        message->question.qname == NULL) {
        return -1;
    }

    resolver_result_init(result);

    const char *qname = message->question.qname;
    uint16_t qtype = message->question.qtype;

    const dns_zone *zone = zone_database_find_best(db, qname);

    // Name does not belong to any loaded zone.
    if (zone == NULL) {
        result->status = RESOLVER_FORWARD;
        return 0;
    }

    result->status = RESOLVER_LOCAL;
    result->authoritative = 1;
    result->rcode = DNS_RCODE_NOERROR;

    // Name does not exist in the zone.
    if (!zone_owner_exists(zone, qname)) {
        result->rcode = DNS_RCODE_NXDOMAIN;

        if (append_soa(zone, result) != 0) {
            resolver_result_free(result);
            return -1;
        }

        return 0;
    }

    // CNAME and ANY queries return records directly
    // They must not trigger CNAME chain resolution
    if (qtype == DNS_TYPE_CNAME || qtype == DNS_TYPE_ANY) {
        if (find_records(zone, qname, qtype, result) != 0) {
            resolver_result_free(result);
            return -1;
        }

        return 0;
    }

    // For other query types, check whether the owner has a CNAME.
    const dns_rr *cname = find_cname(zone, qname);

    if (cname != NULL) {
        if (resolve_cname_chain(db, qname, qtype, result) != 0) {
            resolver_result_free(result);
            return -1;
        }

        return 0;
    }

    // Normal query without a CNAME.
    if (find_records(zone, qname, qtype, result) != 0) {
        resolver_result_free(result);
        return -1;
    }

    // Name exists, but does not own the requested record type.
    if (result->answer_count == 0) {
        result->rcode = DNS_RCODE_NOERROR;

        if (append_soa(zone, result) != 0) {
            resolver_result_free(result);
            return -1;
        }
    }

    return 0;
}

// Resolves a query using local zones first, then blocklist, otherwise forwarding
int resolver_resolve_with_blocklist(
    const zone_database *zones,
    const blocklist_database *blocklist,
    const dns_message *message,
    resolver_result *result
) {
    if (zones == NULL || blocklist == NULL || message == NULL || result == NULL) {
        return -1;
    }

    // First, check if local zone
    if (resolver_resolve(zones, message, result) != 0) {
        return -1;
    }

    // Local has priority
    if (result->status == RESOLVER_LOCAL) {
        return 0;
    }

    // Check for blocklist
    if (result->status == RESOLVER_FORWARD && blocklist_contains(blocklist, message->question.qname)) {
        result->status = RESOLVER_BLOCKED;
        result->rcode = DNS_RCODE_NXDOMAIN;
        result->authoritative = 0;
    }

    return 0;
}