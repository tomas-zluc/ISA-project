#include "zones.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <stdio.h>
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>

//Helper function, dupes a string
static char *string_duplicate(const char *str){
    if (str == NULL){
        return NULL;
    }

    size_t len = strlen(str) + 1;
    char *copy = malloc(len);

    if (copy == NULL){
        return NULL;
    }

    memcpy(copy, str, len);
    return copy;
}

// Helper function, checks if a normalized name is valid
static int validate_domain_name(const char *name){
    if (name == NULL || name[0] == '\0'){
        return -1;
    }

    if (strcmp(name, ".") == 0){
        return 0;
    }

    size_t name_len = strlen(name);

    if (name[name_len - 1] != '.'){
        return -1;
    }

    size_t label_len = 0;
    size_t wire_len = 1; 

    for (size_t i = 0; i < name_len; i++){
        unsigned char c = (unsigned char)name[i];

        if (c == '.'){
            if (label_len == 0){
                return -1;
            }

            // Label max - 63
            if (label_len > 63){
                return -1;
            }

            wire_len += label_len + 1;
            label_len = 0;
            continue;
        }


        // Reject whitespace and control characters.
        if (c <= 0x20 || c >= 0x7F || c == '\\'){
            return -1;
        }

        label_len++;
    }

    // Max wire name - 255
    if (wire_len > 255){
        return -1;
    }

    return 0;
}

//Helper function, reallocs array size
static int grow_array(void **array, size_t *capacity, size_t element_size){
    if (array == NULL || capacity == NULL || element_size == 0){
        return -1;
    }

    size_t new_capacity = (*capacity == 0) ? 8 : (*capacity * 2);

    if (new_capacity < *capacity || new_capacity > SIZE_MAX / element_size){
        return -1;
    }

    void *new_array = realloc(
        *array,
        new_capacity * element_size
    );

    if (new_array == NULL){
        return -1;
    }

    *array = new_array;
    *capacity = new_capacity;

    return 0;
}

//Adds owner
static int zone_add_single_owner(dns_zone *zone, const char *owner){
    // Check for duplicates.
    for (size_t i = 0; i < zone->owner_count; i++){
        if (strcasecmp(zone->owners[i], owner) == 0){
            return 0;
        }
    }

    // Grow array if necessary.
    if (zone->owner_count == zone->owner_capacity){
        if (grow_array((void **)&zone->owners, &zone->owner_capacity, sizeof(char *)) != 0){
            return -1;
        }
    }

    char *owner_copy = string_duplicate(owner);

    if (owner_copy == NULL){
        return -1;
    }

    zone->owners[zone->owner_count++] = owner_copy;

    return 0;
}

// Adds owner and all its ancestors
static int zone_add_owner(dns_zone *zone, const char *owner){
    if (zone == NULL || owner == NULL || zone->origin == NULL){
        return -1;
    }

    size_t original_count = zone->owner_count;
    const char *suffix = owner;

    while (1){
        if (zone_add_single_owner(zone, suffix) != 0){
            // Roll back owners added during this call
            while (zone->owner_count > original_count){
                free(zone->owners[--zone->owner_count]);
            }

            return -1;
        }

        // Stop after adding the zone apex.
        if (strcasecmp(suffix, zone->origin) == 0){
            break;
        }

        // Move to the next ancestor.
        const char *dot = strchr(suffix, '.');

        if (dot == NULL){
            while (zone->owner_count > original_count){
                free(zone->owners[--zone->owner_count]);
            }

            return -1;
        }

        suffix = dot + 1;
    }

    return 0;
}

//Helper function to write a 16bit value from two 8bit ones
static void write_uint16(uint8_t *buffer, uint16_t value){
    buffer[0] = (uint8_t)(value >> 8);
    buffer[1] = (uint8_t)value;
}

//Helper function to write a 32bit value from four 8bit ones
static void write_uint32(uint8_t *buffer, uint32_t value){
    buffer[0] = (uint8_t)(value >> 24);
    buffer[1] = (uint8_t)(value >> 16);
    buffer[2] = (uint8_t)(value >> 8);
    buffer[3] = (uint8_t)value;
}

//Helper function, translate domain name to dns wire format
static int encode_dns_name(uint8_t *buffer, size_t capacity, size_t *offset, const char *name){
    if (buffer == NULL || offset == NULL || name == NULL){
        return -1;
    }

    if (strcmp(name, ".") == 0){
        if (*offset >= capacity){
            return -1;
        }

        buffer[(*offset)++] = 0;
        return 0;
    }

    size_t name_len = strlen(name);

    if (name_len == 0 || name[name_len - 1] != '.'){
        return -1;
    }

    size_t pos = 0;

    while (pos < name_len){
        size_t label_start = pos;

        while (pos < name_len && name[pos] != '.'){
            pos++;
        }

        size_t label_len = pos - label_start;

        if (label_len == 0 || label_len > 63){
            return -1;
        }

        if (*offset > capacity || capacity - *offset < label_len + 1){
            return -1;
        }

        buffer[(*offset)++] = (uint8_t)label_len;
        memcpy(buffer + *offset, name + label_start, label_len);
        *offset += label_len;

        if (pos < name_len){
            pos++;
        }

        if (pos == name_len){
            break;
        }
    }

    if (*offset >= capacity){
        return -1;
    }

    buffer[(*offset)++] = 0;
    return 0;
}

//Helper function, checks for valid inputs
static int parse_unsigned(const char *text, uint64_t max_value, uint64_t *result){
    if (text == NULL || result == NULL || text[0] == '\0'){
        return -1;
    }

    // Only decimal digits are accepted
    for (size_t i = 0; text[i] != '\0'; i++){
        if (text[i] < '0' || text[i] > '9'){
            return -1;
        }
    }

    errno = 0;
    char *end = NULL;
    unsigned long long value = strtoull(text, &end, 10);

    if (errno == ERANGE || end == text || *end != '\0'){
        return -1;
    }

    if (value > max_value){
        return -1;
    }

    *result = (uint64_t)value;
    return 0;
}

// Builds RDATA based on the type
static int zone_build_rdata(
    uint16_t type,
    char **tokens,
    size_t token_count,
    const char *origin,
    uint8_t **result,
    uint16_t *result_len
){
    if (tokens == NULL || result == NULL || result_len == NULL){
        return -1;
    }

    *result = NULL;
    *result_len = 0;

    // Maximum required size: SOA = 2 * 255 bytes + 20 bytes
    uint8_t buffer[530];

    size_t offset = 0;
    switch (type){
        // A
        case DNS_TYPE_A:
        {
            if (token_count != 1){
                return -1;
            }

            uint8_t address[4];

            if (inet_pton(AF_INET, tokens[0], address) != 1){
                return -1;
            }

            memcpy(buffer, address, sizeof(address));
            offset = sizeof(address);

            break;
        }

        // AAAA
        case DNS_TYPE_AAAA:
        {
            if (token_count != 1){
                return -1;
            }

            uint8_t address[16];

            if (inet_pton(AF_INET6, tokens[0], address) != 1){
                return -1;
            }

            memcpy(buffer, address, sizeof(address));
            offset = sizeof(address);

            break;
        }

        // NS and CNAME
        case DNS_TYPE_NS:
        case DNS_TYPE_CNAME:
        {
            if (token_count != 1){
                return -1;
            }

            char *name = NULL;

            if (zone_normalize_name(tokens[0], origin, &name ) != 0){
                return -1;
            }

            int status = encode_dns_name(buffer, sizeof(buffer), &offset, name);
            free(name);

            if (status != 0){
                return -1;
            }

            break;
        }

        // MX
        case DNS_TYPE_MX:
        {
            if (token_count != 2){
                return -1;
            }

            uint64_t preference;

            if (parse_unsigned(tokens[0], UINT16_MAX, &preference ) != 0){
                return -1;
            }

            write_uint16(buffer, (uint16_t)preference);
            offset = 2;

            char *exchange = NULL;

            if (zone_normalize_name(tokens[1], origin, &exchange) != 0){
                return -1;
            }

            int status = encode_dns_name(buffer, sizeof(buffer), &offset, exchange);

            free(exchange);

            if (status != 0){
                return -1;
            }

            break;
        }

        // SOA
        case DNS_TYPE_SOA:
        {
            if (token_count != 7){
                return -1;
            }

            char *mname = NULL;
            char *rname = NULL;

            if (zone_normalize_name(tokens[0], origin, &mname ) != 0){
                return -1;
            }

            if (zone_normalize_name(tokens[1], origin, &rname) != 0){
                free(mname);
                return -1;
            }

            int status = encode_dns_name(buffer, sizeof(buffer), &offset, mname);

            if (status == 0){
                status = encode_dns_name(buffer, sizeof(buffer), &offset, rname);
            }

            free(mname);
            free(rname);

            if (status != 0){
                return -1;
            }

            uint64_t values[5];

            for (size_t i = 0; i < 5; i++){
                uint64_t max_value = (i == 4) ? 2147483647ULL : UINT32_MAX;

                if (parse_unsigned(tokens[i + 2], max_value, &values[i]) != 0){
                    return -1;
                }

                if (offset + 4 > sizeof(buffer)){
                    return -1;
                }

                write_uint32(buffer + offset, (uint32_t)values[i]);

                offset += 4;
            }

            break;
        }

        default:
            return -1;
    }

    if (offset > UINT16_MAX){
        return -1;
    }

    uint8_t *data = malloc(offset);

    if (data == NULL && offset > 0){
        return -1;
    }

    if (offset > 0){
        memcpy(data, buffer, offset);
    }

    *result = data;
    *result_len = (uint16_t)offset;

    return 0;
}

// Helper function, Splits a zone file line into tokens
//1 - line contains tokens, 0 - empty line, -1 - too many tokens

static int tokenize_zone_line(
    char *line,
    char **tokens,
    size_t max_tokens,
    size_t *token_count,
    int *owner_omitted
) {
    *token_count = 0;
    *owner_omitted = 0;

    // Check whether the original line starts with whitespace.
    if (isspace((unsigned char)line[0])) {
        *owner_omitted = 1;
    }

    size_t len = strlen(line);

    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
        line[--len] = '\0';
    }

    // Remove comments.
    char *comment = strchr(line, ';');

    if (comment != NULL) {
        *comment = '\0';
    }

    char *ptr = line;

    while (*ptr != '\0') {
        // Skip whitespace.
        while (*ptr != '\0' && isspace((unsigned char)*ptr)) {
            ptr++;
        }

        if (*ptr == '\0') {
            break;
        }

        if (*token_count >= max_tokens) {
            return -1;
        }

        // Save the beginning of the token.
        tokens[*token_count] = ptr;
        (*token_count)++;

        // Find the end of the token.
        while (*ptr != '\0' && !isspace((unsigned char)*ptr)) {
            ptr++;
        }

        if (*ptr != '\0') {
            *ptr = '\0';
            ptr++;
        }
    }

    return (*token_count > 0) ? 1 : 0;
}

//Helper function, decides record type
// Helper function, decides record type.
static int parse_record_type(const char *text, uint16_t *type){
    if (text == NULL || type == NULL){
        return 0;
    }

    // Supported record types.
    if (strcasecmp(text, "A") == 0){
        *type = DNS_TYPE_A;
    }
    else if (strcasecmp(text, "AAAA") == 0){
        *type = DNS_TYPE_AAAA;
    }
    else if (strcasecmp(text, "NS") == 0){
        *type = DNS_TYPE_NS;
    }
    else if (strcasecmp(text, "CNAME") == 0){
        *type = DNS_TYPE_CNAME;
    }
    else if (strcasecmp(text, "SOA") == 0){
        *type = DNS_TYPE_SOA;
    }
    else if (strcasecmp(text, "MX") == 0){
        *type = DNS_TYPE_MX;
    }
    else {
        // Registered but unsupported record types.
        static const struct {
            const char *name;
            uint16_t value;
        } unsupported_types[] = {
            {"MD", 3},
            {"MF", 4},
            {"MB", 7},
            {"MG", 8},
            {"MR", 9},
            {"NULL", 10},
            {"WKS", 11},
            {"PTR", 12},
            {"HINFO", 13},
            {"MINFO", 14},
            {"TXT", 16},
            {"RP", 17},
            {"AFSDB", 18},
            {"X25", 19},
            {"ISDN", 20},
            {"RT", 21},
            {"NSAP", 22},
            {"NSAP-PTR", 23},
            {"SIG", 24},
            {"KEY", 25},
            {"PX", 26},
            {"GPOS", 27},
            {"LOC", 29},
            {"NXT", 30},
            {"EID", 31},
            {"NIMLOC", 32},
            {"SRV", 33},
            {"ATMA", 34},
            {"NAPTR", 35},
            {"KX", 36},
            {"CERT", 37},
            {"A6", 38},
            {"DNAME", 39},
            {"SINK", 40},
            {"OPT", 41},
            {"APL", 42},
            {"DS", 43},
            {"SSHFP", 44},
            {"IPSECKEY", 45},
            {"RRSIG", 46},
            {"NSEC", 47},
            {"DNSKEY", 48},
            {"DHCID", 49},
            {"NSEC3", 50},
            {"NSEC3PARAM", 51},
            {"TLSA", 52},
            {"SMIMEA", 53},
            {"DELEGPARAM", 54},
            {"HIP", 55},
            {"NINFO", 56},
            {"RKEY", 57},
            {"TALINK", 58},
            {"CDS", 59},
            {"CDNSKEY", 60},
            {"OPENPGPKEY", 61},
            {"CSYNC", 62},
            {"ZONEMD", 63},
            {"SVCB", 64},
            {"HTTPS", 65},
            {"DSYNC", 66},
            {"HHIT", 67},
            {"BRID", 68},
            {"UNECE", 69},
            {"ISO", 70},
            {"SPF", 99},
            {"UINFO", 100},
            {"UID", 101},
            {"GID", 102},
            {"UNSPEC", 103},
            {"NID", 104},
            {"L32", 105},
            {"L64", 106},
            {"LP", 107},
            {"EUI48", 108},
            {"EUI64", 109},
            {"NXNAME", 128},
            {"TKEY", 249},
            {"TSIG", 250},
            {"IXFR", 251},
            {"AXFR", 252},
            {"MAILB", 253},
            {"MAILA", 254},
            {"URI", 256},
            {"CAA", 257},
            {"AVC", 258},
            {"DOA", 259},
            {"AMTRELAY", 260},
            {"RESINFO", 261},
            {"WALLET", 262},
            {"CLA", 263},
            {"IPN", 264},
            {"TA", 32768},
            {"DLV", 32769},
            {"DELEG", 61440}
        };

        for (size_t i = 0; i < sizeof(unsupported_types) / sizeof(unsupported_types[0]); i++){

            if (strcasecmp(text, unsupported_types[i].name) == 0){
                *type = unsupported_types[i].value;
                return 2;
            }
        }

        return 0;
    }

    return 1;
}

//Helper function, checks ttl range
static int is_ttl_token(const char *text){
    if (*text == '\0'){
        return 0;
    }

    for (size_t i = 0; text[i] != '\0'; i++) {
        if (!isdigit((unsigned char)text[i])){
            return 0;
        }
    }

    return 1;
}

//Parses record
static int parse_zone_record(
    char **tokens,
    size_t token_count,
    int owner_omitted,
    const char *previous_owner,
    const char *origin,
    uint32_t default_ttl,
    int has_default_ttl,
    parsed_zone_record *record,
    char *error_message,
    size_t error_size
) {
    size_t pos = 0;

    record->owner = NULL;
    record->ttl = default_ttl;
    record->type = 0;
    record->rdata_tokens = NULL;
    record->rdata_count = 0;

    // Parse owner
    if (owner_omitted) {
        if (previous_owner == NULL) {
            snprintf(error_message, error_size, "First record cannot omit owner");
            return 0;
        }
        record->owner = string_duplicate(previous_owner);
    } else {
        record->owner = NULL;
    }

    if (owner_omitted && record->owner == NULL) {
        snprintf(error_message, error_size, "Memory allocation failed");
        return 0;
    }

    if (!owner_omitted) {
        if (pos >= token_count) {
            snprintf(error_message, error_size, "Missing owner");
            return 0;
        }

        if (zone_normalize_name(tokens[pos], origin, &record->owner) != 0) {
            snprintf(error_message, error_size, "Invalid owner name");
            return 0;
        }

        pos++;
    }

    // Parse optional TTL
    if (pos < token_count && is_ttl_token(tokens[pos])) {
        uint64_t ttl;

        if (parse_unsigned(tokens[pos], 2147483647ULL, &ttl) != 0) {
            snprintf(error_message, error_size, "Invalid TTL");
            free(record->owner);
            record->owner = NULL;
            return 0;
        }

        record->ttl = (uint32_t)ttl;
        pos++;
    } else if (!has_default_ttl) {
        snprintf(error_message, error_size, "Missing TTL and no default TTL");
        free(record->owner);
        record->owner = NULL;
        return 0;
    }

    // Parse optional class.
    if (pos < token_count && strcasecmp(tokens[pos], "IN") == 0) {
        pos++;
    }

    // Parse record type.
    int type_status = 0;

    if (pos >= token_count ||
        (type_status = parse_record_type(tokens[pos], &record->type)) == 0) {

        snprintf(error_message, error_size, "Unknown DNS record type");
        free(record->owner);
        record->owner = NULL;
        return 0;
    }

    record->supported = (type_status == 1);

    pos++;

    // RDATA.
    record->rdata_tokens = &tokens[pos];
    record->rdata_count = token_count - pos;

    return 1;
}

static int zone_add_record(dns_zone *zone, const dns_rr *record){
    if (zone == NULL || record == NULL || record->name == NULL || (record->rdlength > 0 && record->rdata == NULL)){
        return -1;
    }

    // Check existing records belonging to this owner
    for (size_t i = 0; i < zone->record_count; i++){
        const dns_rr *existing = &zone->records[i];

        if (strcasecmp(existing->name, record->name) != 0){
            continue;
        }

        // Records of the same type - same TTL
        if (existing->type == record->type && existing->ttl != record->ttl){
            return -1;
        }

        // CNAME cant exist with other types
        if (existing->type == DNS_TYPE_CNAME && record->type != DNS_TYPE_CNAME){
            return -1;
        }

        if (record->type == DNS_TYPE_CNAME && existing->type != DNS_TYPE_CNAME){
            return -1;
        }
    }


    if (zone_add_owner(zone, record->name) != 0){
        return -1;
    }

    // Grow records array if necessary
    if (zone->record_count == zone->record_capacity){
        if (grow_array((void **)&zone->records, &zone->record_capacity, sizeof(dns_rr)) != 0){
            return -1;
        }
    }

    dns_rr copy = *record;

    copy.name = string_duplicate(record->name);
    copy.rdata = NULL;

    if (copy.name == NULL){
        return -1;
    }

    if (record->rdlength > 0){
        copy.rdata = malloc(record->rdlength);

        if (copy.rdata == NULL){
            free(copy.name);
            return -1;
        }

        memcpy(copy.rdata, record->rdata, record->rdlength);
    }

    zone->records[zone->record_count++] = copy;
    return 0;
}

//Adds parsed record to db
static int add_parsed_zone_record(
    dns_zone *zone,
    const parsed_zone_record *parsed,
    const char *origin,
    size_t line,
    char *error_message,
    size_t error_size
) {
    // Check whether owner belongs to this zone
    if (!zone_name_in_zone(zone, parsed->owner)) {
        snprintf(error_message, error_size, "Owner '%s' is outside the zone", parsed->owner);
        return 0;
    }

    // Skip registered but unsupported record types.
    if (!parsed->supported) {
        if (zone_add_owner(zone, parsed->owner) != 0) {
            snprintf(error_message, error_size, "Cannot add owner to zone");
            return 0;
        }

        fprintf(stderr, "Warning: unsupported DNS record type %u at line %zu. Record skipped.\n", parsed->type, line);
        return 1;
    }

    // SOA must be unique 
    if (parsed->type == DNS_TYPE_SOA) {
        if (zone->soa_line != 0) {
            snprintf(error_message, error_size, "Zone contains more than one SOA record");
            return 0;
        }

        if (strcasecmp(parsed->owner, origin) != 0) {
            snprintf(error_message, error_size, "SOA record owner must be the zone origin");
            return 0;
        }
    }

    // Build RDATA in DNS wire format
    uint8_t *rdata = NULL;
    uint16_t rdlength = 0;

    if (zone_build_rdata(parsed->type, parsed->rdata_tokens, parsed->rdata_count, origin, &rdata, &rdlength) != 0) {
        snprintf(error_message, error_size, "Invalid RDATA for record type %u", parsed->type);
        return 0;
    }

    // Create DNS resource record
    dns_rr record = {
        .name = parsed->owner,
        .type = parsed->type,
        .class = DNS_CLASS_IN,
        .ttl = parsed->ttl,
        .rdlength = rdlength,
        .rdata = rdata
    };

    // Add record to zone.
    if (zone_add_record(zone, &record) != 0) {
        free(rdata);
        snprintf(error_message, error_size, "Cannot add DNS record (memory allocation or RRset constraint)");
        return 0;
    }

    free(rdata);

    // Remember SOA position.
    if (parsed->type == DNS_TYPE_SOA) {
        zone->soa_index = zone->record_count - 1;
        zone->soa_line = line;
    }

    return 1;
}

static int process_zone_line(
    dns_zone *zone,
    char **tokens,
    size_t token_count,
    int owner_omitted,
    const char *previous_owner,
    const char *origin,
    uint32_t default_ttl,
    int has_default_ttl,
    size_t line,
    char *error_message,
    size_t error_size,
    char **processed_owner
) {
    parsed_zone_record parsed;
    *processed_owner = NULL;
    
    if (!parse_zone_record(
            tokens,
            token_count,
            owner_omitted,
            previous_owner,
            origin,
            default_ttl,
            has_default_ttl,
            &parsed,
            error_message,
            error_size
        )) {
        return 0;
    }

    // Preserve owner even if the record is unsupported.
    char *owner_copy = string_duplicate(parsed.owner);

    if (owner_copy == NULL) {
        free(parsed.owner);
        snprintf(error_message, error_size, "Memory allocation failed");
        return 0;
    }

    int result = add_parsed_zone_record(zone, &parsed, origin, line, error_message, error_size);

    free(parsed.owner);

    if (!result) {
        free(owner_copy);
        return 0;
    }

    *processed_owner = owner_copy;

    return 1;
}

//Helper function, 
static int infer_zone_origin(char **tokens, size_t token_count, char **origin) {
    if (token_count < 4) {
        return 0;
    }

    // First record must have an explicit absolute owner.
    size_t owner_len = strlen(tokens[0]);

    if (owner_len == 0 || tokens[0][owner_len - 1] != '.') {
        return 0;
    }

    size_t pos = 1;

    // Optional TTL.
    if (pos < token_count && is_ttl_token(tokens[pos])) {
        pos++;
    }

    // Optional class.
    if (pos < token_count && strcasecmp(tokens[pos], "IN") == 0) {
        pos++;
    }

    // First record must be SOA.
    uint16_t type;

    if (pos >= token_count || !parse_record_type(tokens[pos], &type) || type != DNS_TYPE_SOA) {
        return 0;
    }

    if (zone_normalize_name(tokens[0], NULL, origin) != 0) {
        return 0;
    }

    return 1;
}

//Goes through entire file and loads one line after the other
static int read_zone_line(FILE *file, char **buffer, size_t *capacity){
    size_t length = 0;
    int ch;

    while ((ch = fgetc(file)) != EOF) {

        if (length + 1 >= *capacity) {
            size_t new_capacity = (*capacity == 0) ? 256 : *capacity * 2;

            if (new_capacity < *capacity) {
                return -1;
            }

            char *new_buffer = realloc(*buffer, new_capacity);

            if (new_buffer == NULL) {
                return -1;
            }

            *buffer = new_buffer;
            *capacity = new_capacity;
        }

        (*buffer)[length++] = (char)ch;

        if (ch == '\n') {
            break;
        }
    }

    if (ch == EOF && ferror(file)) {
        return -1;
    }

    if (length == 0) {
        return 0;
    }

    (*buffer)[length] = '\0';

    return 1;
}

void zone_database_init(zone_database *db){
    if (db == NULL){
        return;
    }
    memset(db, 0, sizeof(*db));
}

static void free_dns_record(dns_rr *record){
    if (record == NULL){
        return;
    }

    free(record->name);
    free(record->rdata);
    memset(record, 0, sizeof(*record));
}

void zone_free(dns_zone *zone){
    if (zone == NULL){
        return;
    }

    free(zone->origin);

    for (size_t i = 0; i < zone->record_count; i++){
        free_dns_record(&zone->records[i]);
    }

    free(zone->records);

    for (size_t i = 0; i < zone->owner_count; i++){
        free(zone->owners[i]);
    }

    free(zone->owners);
    memset(zone, 0, sizeof(*zone));
}

void zone_database_free(zone_database *db){
    if (db == NULL){
        return;
    }

    for (size_t i = 0; i < db->zone_count; i++){
        zone_free(&db->zones[i]);
    }

    free(db->zones);
    memset(db, 0, sizeof(*db));
}

int zone_name_in_zone(const dns_zone *zone, const char *domain){
    if (zone == NULL || zone->origin == NULL || domain == NULL){
        return 0;
    }

    size_t domain_len = strlen(domain);
    size_t origin_len = strlen(zone->origin);

    if (origin_len == 1 && zone->origin[0] == '.'){
        return 1;
    }

    if (domain_len < origin_len){
        return 0;
    }

    if (strcasecmp(domain + domain_len - origin_len, zone->origin) != 0){
        return 0;
    }

    if (domain_len == origin_len){
        return 1;
    }

    return domain[domain_len - origin_len - 1] == '.';
}

const dns_zone *zone_database_find_best(const zone_database *db, const char *domain){
    if (db == NULL || domain == NULL){
        return NULL;
    }

    const dns_zone *best = NULL;
    size_t best_origin_len = 0;

    for (size_t i = 0; i < db->zone_count; i++){
        const dns_zone *zone = &db->zones[i];

        if (!zone_name_in_zone(zone, domain)){
            continue;
        }

        size_t origin_len = strlen(zone->origin);

        if (best == NULL || origin_len > best_origin_len){
            best = zone;
            best_origin_len = origin_len;
        }
    }

    return best;
}

int zone_normalize_name(const char *name, const char *origin, char **result){
    if (name == NULL || result == NULL){
        return -1;
    }

    *result = NULL;

    if (name[0] == '\0'){
        return -1;
    }

    char *normalized = NULL;

    // @ represents current origin
    if (strcmp(name, "@") == 0){
        if (origin == NULL){
            return -1;
        }
        normalized = string_duplicate(origin);
    }
    else{
        size_t name_len = strlen(name);
        int absolute = name[name_len - 1] == '.';
        if (absolute){
            normalized = string_duplicate(name);
        }
        else{
            // Relative name requires an origin
            if (origin == NULL){
                return -1;
            }

            size_t origin_len = strlen(origin);
            size_t total_len;

            if (strcmp(origin, ".") == 0){
                total_len = name_len + 2;
            }
            else{
                total_len = name_len + origin_len + 2;
            }

            normalized = malloc(total_len);
            if (normalized == NULL){
                return -1;
            }

            if (strcmp(origin, ".") == 0){
                snprintf(normalized, total_len, "%s.", name);
            }
            else{
                snprintf(normalized, total_len, "%s.%s", name, origin);
            }
        }
    }

    if (normalized == NULL){
        return -1;
    }

    for (size_t i = 0; normalized[i] != '\0'; i++){
        normalized[i] = (char)tolower((unsigned char)normalized[i]);
    }

    if (validate_domain_name(normalized) != 0){
        free(normalized);
        return -1;
    }

    *result = normalized;

    return 0;
}

static int set_zone_error(zone_error *error, const char *filename, size_t line, const char *message) {
    if (error != NULL) {
        error->filename = filename;
        error->line = line;

        snprintf(error->message, sizeof(error->message), "%s", message);
    }

    return 0;
}

int zone_database_add_file(zone_database *db, const char *filename, zone_error *error) {
    FILE *file = fopen(filename, "r");

    if (file == NULL) {
        return set_zone_error(error, filename, 0, "Cannot open zone file");
    }

    dns_zone zone = {0};

    char *line_buffer = NULL;
    size_t line_capacity = 0;
    size_t line_number = 0;

    char *previous_owner = NULL;

    int origin_seen = 0;
    int records_started = 0;
    int success = 1;

    uint32_t default_ttl = 0;
    int has_default_ttl = 0;

    char *tokens[MAX_ZONE_TOKENS];

    int read_result = 0;

    while (success && (read_result = read_zone_line(file, &line_buffer, &line_capacity)) == 1) {

        line_number++;

        size_t token_count = 0;
        int owner_omitted = 0;

        int tokenize_result = tokenize_zone_line(line_buffer, tokens, MAX_ZONE_TOKENS, &token_count, &owner_omitted);

        if (tokenize_result == 0) {
            continue;
        }

        if (tokenize_result < 0) {
            success = set_zone_error(error, filename, line_number, "Too many tokens");
            break;
        }

        // $ORIGIN directive
        if (strcasecmp(tokens[0], "$ORIGIN") == 0) {

            if (origin_seen || records_started || token_count != 2) {
                success = set_zone_error(error, filename, line_number, "Invalid or misplaced $ORIGIN directive");
                break;
            }

            if (zone_normalize_name(tokens[1], NULL, &zone.origin) != 0) {
                success = set_zone_error(error, filename, line_number, "Invalid $ORIGIN value");
                break;
            }

            origin_seen = 1;
            continue;
        }

        // $TTL directive
        if (strcasecmp(tokens[0], "$TTL") == 0) {

            uint64_t ttl;

            if (token_count != 2 || parse_unsigned(tokens[1], 2147483647ULL, &ttl) != 0) {

                success = set_zone_error(error, filename, line_number,"Invalid $TTL directive");
                break;
            }

            default_ttl = (uint32_t)ttl;
            has_default_ttl = 1;

            continue;
        }

        // Unknown directive
        if (tokens[0][0] == '$') {
            success = set_zone_error(error, filename, line_number, "Unknown zone file directive");
            break;
        }

        records_started = 1;

        // Infer origin if $ORIGIN was omitted.
        if (zone.origin == NULL) {

            if (owner_omitted || !infer_zone_origin(tokens, token_count, &zone.origin)) {
                success = set_zone_error(error, filename, line_number, "First record must be an SOA with an absolute owner");
                break;
            }
        }

        // Process DNS record.
        char error_message[ZONE_ERROR_MESSAGE_SIZE];
        char *current_owner = NULL;

        if (!process_zone_line(
            &zone,
            tokens,
            token_count,
            owner_omitted,
            previous_owner,
            zone.origin,
            default_ttl,
            has_default_ttl,
            line_number,
            error_message,
            sizeof(error_message),
            &current_owner
        )) {
            success = set_zone_error(error, filename, line_number, error_message);
            break;
        }

        // Update previous owner.
        free(previous_owner);
        previous_owner = current_owner;
    }

    // Check for file reading errors.
    if (success && read_result < 0) {
        success = set_zone_error(error, filename, line_number,"Error reading zone file");
    }

    // Validate SOA existence.
    if (success && zone.soa_line == 0) {
        success = set_zone_error(error, filename, line_number, "Zone must contain exactly one SOA record");
    }

    // Check for duplicate zone origin.
    if (success) {
        for (size_t i = 0; i < db->zone_count; i++) {

            if (strcasecmp(db->zones[i].origin, zone.origin) == 0) {
                success = set_zone_error(error, filename, 0,"Duplicate zone origin");
                break;
            }
        }
    }

    // Add zone to database.
    if (success) {
        if (grow_array((void **)&db->zones, &db->zone_capacity, sizeof(dns_zone)) != 0  ) {
            success = set_zone_error(error, filename, 0, "Memory allocation failed");
        } else {
            db->zones[db->zone_count++] = zone;
            memset(&zone, 0, sizeof(zone));
        }
    }

    // Cleanup
    fclose(file);
    free(line_buffer);
    zone_free(&zone);
    free(previous_owner);

    return success;
}

int zone_database_load_files(
    zone_database *db,
    const char *const *filenames,
    size_t file_count,
    zone_error *error
) {
    if (db == NULL || (file_count > 0 && filenames == NULL)) {
        set_zone_error(error, NULL, 0, "Invalid arguments");
        return -1;
    }

    // Remember how many zones were already loaded.
    size_t initial_zone_count = db->zone_count;

    for (size_t i = 0; i < file_count; i++) {

        if (filenames[i] == NULL) {
            set_zone_error(error, NULL, 0, "Invalid zone filename");

            // Rollback all zones loaded 
            for (size_t j = initial_zone_count; j < db->zone_count; j++) {
                zone_free(&db->zones[j]);
            }

            db->zone_count = initial_zone_count;
            return -1;
        }

        if (!zone_database_add_file(db, filenames[i], error)) {

            // Rollback all zones loaded 
            for (size_t j = initial_zone_count; j < db->zone_count; j++) {
                zone_free(&db->zones[j]);
            }

            db->zone_count = initial_zone_count;
            return -1;
        }
    }

    return 0;
}