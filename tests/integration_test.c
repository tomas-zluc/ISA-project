#include "../c/dns.h"
#include "../c/resolver.h"
#include "../c/zones.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>


/*
 * IMPORTANT NOTE: These automated tests alongside with integration.zone were made by chatgpt with the sole purpouse
 * of testing comunication between modules dns.c resolver.c and zones.c
*/ 
#define TEST_PACKET_CAPACITY 4096

static int tests_run = 0;
static int tests_failed = 0;

static void write_u16(uint8_t *buffer, size_t *offset, uint16_t value)
{
    buffer[(*offset)++] = (uint8_t)(value >> 8);
    buffer[(*offset)++] = (uint8_t)(value & 0xff);
}

static uint16_t read_u16(const uint8_t *buffer)
{
    return (uint16_t)(((uint16_t)buffer[0] << 8) | buffer[1]);
}

static int encode_name(uint8_t *buffer, size_t capacity, size_t *offset, const char *name)
{
    if (name == NULL || name[0] == '\0') {
        return -1;
    }

    if (strcmp(name, ".") == 0) {
        if (*offset >= capacity) return -1;
        buffer[(*offset)++] = 0;
        return 0;
    }

    const char *label = name;
    const char *dot = NULL;

    while (*label != '\0') {
        dot = strchr(label, '.');
        size_t length = dot == NULL ? strlen(label) : (size_t)(dot - label);

        if (length == 0 || length > 63 || *offset > capacity || length + 1 > capacity - *offset) {
            return -1;
        }

        buffer[(*offset)++] = (uint8_t)length;
        memcpy(buffer + *offset, label, length);
        *offset += length;

        if (dot == NULL) {
            label += length;
            break;
        }

        label = dot + 1;
    }

    if (*offset >= capacity) return -1;
    buffer[(*offset)++] = 0;
    return 0;
}

static int make_query(
    uint8_t *packet,
    size_t capacity,
    size_t *packet_length,
    const char *qname,
    uint16_t qtype,
    int with_opt
)
{
    if (packet == NULL || packet_length == NULL || capacity < DNS_HEADER_SIZE) {
        return -1;
    }

    memset(packet, 0, capacity);
    size_t offset = 0;

    write_u16(packet, &offset, 0x4a31);             /* ID */
    write_u16(packet, &offset, DNS_FLAG_RD);        /* RD */
    write_u16(packet, &offset, 1);                  /* QDCOUNT */
    write_u16(packet, &offset, 0);                  /* ANCOUNT */
    write_u16(packet, &offset, 0);                  /* NSCOUNT */
    write_u16(packet, &offset, with_opt ? 1 : 0);   /* ARCOUNT */

    if (encode_name(packet, capacity, &offset, qname) != 0 || offset > capacity || capacity - offset < 4) {
        return -1;
    }

    write_u16(packet, &offset, qtype);
    write_u16(packet, &offset, DNS_CLASS_IN);

    if (with_opt) {
        if (offset > capacity || capacity - offset < 11) return -1;
        packet[offset++] = 0;                       /* root owner */
        write_u16(packet, &offset, DNS_TYPE_OPT);
        write_u16(packet, &offset, 1232);            /* UDP payload size */
        packet[offset++] = 0;
        packet[offset++] = 0;
        packet[offset++] = 0;
        packet[offset++] = 0;                       /* extended RCODE + EDNS flags */
        write_u16(packet, &offset, 0);               /* RDLENGTH */
    }

    *packet_length = offset;
    return 0;
}

/* Skip a DNS name in a response. The response builder currently emits
 * uncompressed names, but this helper also accepts compression pointers. */
static int skip_name(const uint8_t *packet, size_t length, size_t *offset)
{
    size_t position = *offset;
    int jumped = 0;
    size_t return_position = 0;
    size_t steps = 0;

    while (position < length && steps++ < 128) {
        uint8_t label_length = packet[position];

        if ((label_length & 0xc0) == 0xc0) {
            if (position + 1 >= length) return -1;
            size_t pointer = ((size_t)(label_length & 0x3f) << 8) | packet[position + 1];
            if (pointer >= length) return -1;
            if (!jumped) return_position = position + 2;
            position = pointer;
            jumped = 1;
            continue;
        }

        if ((label_length & 0xc0) != 0 || label_length > 63) return -1;
        position++;

        if (label_length == 0) {
            *offset = jumped ? return_position : position;
            return 0;
        }

        if (position + label_length > length) return -1;
        position += label_length;
    }

    return -1;
}

static int response_record_types(
    const uint8_t *packet,
    size_t packet_length,
    uint16_t qdcount,
    uint16_t ancount,
    uint16_t nscount,
    uint16_t arcount,
    uint16_t *answer_types,
    size_t answer_types_capacity
)
{
    size_t offset = DNS_HEADER_SIZE;

    for (uint16_t i = 0; i < qdcount; i++) {
        if (skip_name(packet, packet_length, &offset) != 0 || offset + 4 > packet_length) return -1;
        offset += 4;
    }

    size_t total_records = (size_t)ancount + nscount + arcount;
    if (ancount > answer_types_capacity) return -1;

    for (size_t i = 0; i < total_records; i++) {
        if (skip_name(packet, packet_length, &offset) != 0 || offset + 10 > packet_length) return -1;

        uint16_t type = read_u16(packet + offset);
        uint16_t rdlength = read_u16(packet + offset + 8);
        offset += 10;

        if (offset + rdlength > packet_length) return -1;
        if (i < ancount) answer_types[i] = type;
        offset += rdlength;
    }

    return offset == packet_length ? 0 : -1;
}

static void check(int condition, const char *description)
{
    tests_run++;
    if (condition) {
        printf("[PASS] %s\n", description);
    } else {
        printf("[FAIL] %s\n", description);
        tests_failed++;
    }
}

static void run_local_case(
    const zone_database *db,
    const char *qname,
    uint16_t qtype,
    int with_opt,
    uint8_t expected_rcode,
    uint16_t expected_ancount,
    uint16_t expected_nscount,
    const uint16_t *expected_answer_types,
    const char *description
)
{
    uint8_t query[TEST_PACKET_CAPACITY];
    uint8_t response[TEST_PACKET_CAPACITY];
    size_t query_length = 0;
    size_t response_length = 0;
    dns_message message;
    resolver_result resolved;

    memset(&message, 0, sizeof(message));
    resolver_result_init(&resolved);

    int query_ok = make_query(query, sizeof(query), &query_length, qname, qtype, with_opt) == 0;
    check(query_ok, "build DNS query");
    if (!query_ok) return;

    dns_parse_result parsed = dns_parse_message(query, query_length, &message);
    check(parsed.status == DNS_PARSE_VALID, "parse DNS query");
    if (parsed.status != DNS_PARSE_VALID) {
        dns_free_message(&message);
        return;
    }

    check(message.opt_present == with_opt, "detect query OPT record");

    int resolve_ok = resolver_resolve(db, &message, &resolved) == 0;
    check(resolve_ok && resolved.status == RESOLVER_LOCAL, "resolve query locally");
    if (!resolve_ok || resolved.status != RESOLVER_LOCAL) {
        resolver_result_free(&resolved);
        dns_free_message(&message);
        return;
    }

    check(resolved.rcode == expected_rcode, "resolver returns expected RCODE");
    check(resolved.answer_count == expected_ancount, "resolver returns expected answer count");
    check(resolved.authority_count == expected_nscount, "resolver returns expected authority count");

    int build_ok = dns_build_response(
        response,
        sizeof(response),
        &response_length,
        query,
        query_length,
        &message,
        resolved.rcode,
        resolved.authoritative,
        resolved.answers,
        resolved.answer_count,
        resolved.authority,
        resolved.authority_count
    ) == 0;
    check(build_ok, "build DNS response");

    if (build_ok) {
        check(response_length <= sizeof(response), "response fits output buffer");
        check(read_u16(response) == 0x4a31, "response preserves transaction ID");

        uint16_t flags = read_u16(response + 2);
        check((flags & DNS_FLAG_QR) != 0, "response has QR flag");
        check((flags & DNS_FLAG_AA) != 0, "local response has AA flag");
        check((flags & DNS_FLAG_RA) != 0, "response has RA flag");
        check((flags & 0x000f) == expected_rcode, "response header has expected RCODE");
        check((flags & DNS_FLAG_RD) != 0, "response preserves RD flag");

        uint16_t qdcount = read_u16(response + 4);
        uint16_t ancount = read_u16(response + 6);
        uint16_t nscount = read_u16(response + 8);
        uint16_t arcount = read_u16(response + 10);

        check(qdcount == 1, "response contains one question");
        check(ancount == expected_ancount, "response header has expected ANCOUNT");
        check(nscount == expected_nscount, "response header has expected NSCOUNT");
        check(arcount == (with_opt ? 1 : 0), "response echoes OPT when requested");

        uint16_t actual_types[32] = {0};
        int records_ok = response_record_types(
            response, response_length, qdcount, ancount, nscount, arcount,
            actual_types, sizeof(actual_types) / sizeof(actual_types[0])
        ) == 0;
        check(records_ok, "response resource records are structurally valid");

        if (records_ok && expected_answer_types != NULL) {
            int types_match = 1;
            for (size_t i = 0; i < expected_ancount; i++) {
                if (actual_types[i] != expected_answer_types[i]) types_match = 0;
            }
            check(types_match, "response contains expected answer record types");
        }

        if (with_opt && arcount == 1) {
            /* OPT is the last RR; its CLASS field is the advertised UDP size. */
            size_t offset = DNS_HEADER_SIZE;
            if (skip_name(response, response_length, &offset) == 0 && offset + 4 <= response_length) {
                offset += 4;
                for (uint16_t i = 0; i < (uint16_t)(ancount + nscount); i++) {
                    if (skip_name(response, response_length, &offset) != 0 || offset + 10 > response_length) break;
                    uint16_t rdlength = read_u16(response + offset + 8);
                    offset += 10 + rdlength;
                }
                if (offset + 5 <= response_length) {
                    check(read_u16(response + offset + 1) == DNS_TYPE_OPT, "response OPT record has correct type");
                    check(read_u16(response + offset + 3) == 1232, "response advertises UDP payload size 1232");
                } else {
                    check(0, "response OPT record is present");
                    check(0, "response advertises UDP payload size 1232");
                }
            } else {
                check(0, "response OPT record is present");
                check(0, "response advertises UDP payload size 1232");
            }
        }
    }

    printf("      case: %s\n", description);
    resolver_result_free(&resolved);
    dns_free_message(&message);
}

static void run_forward_case(const zone_database *db)
{
    uint8_t query[TEST_PACKET_CAPACITY];
    size_t query_length = 0;
    dns_message message;
    resolver_result resolved;
    memset(&message, 0, sizeof(message));
    resolver_result_init(&resolved);

    int query_ok = make_query(query, sizeof(query), &query_length, "outside.invalid.", DNS_TYPE_A, 0) == 0;
    check(query_ok, "build forwarding query");
    if (query_ok) {
        dns_parse_result parsed = dns_parse_message(query, query_length, &message);
        check(parsed.status == DNS_PARSE_VALID, "parse forwarding query");
        if (parsed.status == DNS_PARSE_VALID) {
            int resolve_ok = resolver_resolve(db, &message, &resolved) == 0;
            check(resolve_ok && resolved.status == RESOLVER_FORWARD, "resolver marks out-of-zone query for forwarding");
        }
    }

    resolver_result_free(&resolved);
    dns_free_message(&message);
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <zone-file>\n", argv[0]);
        return 2;
    }

    zone_database db;
    zone_database_init(&db);

    zone_error error;
    if (!zone_database_add_file(&db, argv[1], &error)) {
        fprintf(stderr, "Could not load zone file %s:%zu: %s\n", error.filename, error.line, error.message);
        zone_database_free(&db);
        return 1;
    }

    const uint16_t a_types[] = {DNS_TYPE_A};
    const uint16_t aaaa_types[] = {DNS_TYPE_AAAA};
    const uint16_t cname_a_types[] = {DNS_TYPE_CNAME, DNS_TYPE_A};

    run_local_case(&db, "www.example.test.", DNS_TYPE_A, 0,
                   DNS_RCODE_NOERROR, 1, 0, a_types, "A answer");
    run_local_case(&db, "www.example.test.", DNS_TYPE_AAAA, 0,
                   DNS_RCODE_NOERROR, 1, 0, aaaa_types, "AAAA answer");
    run_local_case(&db, "www.example.test.", DNS_TYPE_MX, 0,
                   DNS_RCODE_NOERROR, 0, 1, NULL, "NODATA with SOA");
    run_local_case(&db, "missing.example.test.", DNS_TYPE_A, 0,
                   DNS_RCODE_NXDOMAIN, 0, 1, NULL, "NXDOMAIN with SOA");
    run_local_case(&db, "alias.example.test.", DNS_TYPE_A, 0,
                   DNS_RCODE_NOERROR, 2, 0, cname_a_types, "CNAME chain followed by A answer");
    run_local_case(&db, "www.example.test.", DNS_TYPE_A, 1,
                   DNS_RCODE_NOERROR, 1, 0, a_types, "A answer with EDNS OPT");
    run_forward_case(&db);

    zone_database_free(&db);

    printf("\nTests run: %d, failed: %d\n", tests_run, tests_failed);
    return tests_failed == 0 ? 0 : 1;
}
