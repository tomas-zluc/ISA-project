#ifndef DNS_H
#define DNS_H

#include <stdint.h>
#include <stddef.h>

// DNS header size (bytes)
#define DNS_HEADER_SIZE 12

// DNS classes
#define DNS_CLASS_IN 1

// DNS types
#define DNS_TYPE_A 1
#define DNS_FLAG_AA 0x0400
#define DNS_TYPE_NS 2
#define DNS_TYPE_CNAME 5
#define DNS_TYPE_SOA 6
#define DNS_TYPE_MX 15
#define DNS_TYPE_AAAA 28
#define DNS_TYPE_OPT 41
#define DNS_TYPE_AXFR 252
#define DNS_TYPE_IXFR 251
#define DNS_TYPE_ANY 255

// DNS opcodes
#define DNS_OPCODE_QUERY 0

// DNS response codes
#define DNS_RCODE_NOERROR 0
#define DNS_RCODE_FORMERR 1
#define DNS_RCODE_SERVFAIL 2
#define DNS_RCODE_NXDOMAIN 3
#define DNS_RCODE_NOTIMP 4
#define DNS_RCODE_REFUSED 5

// DNS flags
#define DNS_FLAG_QR 0x8000
#define DNS_FLAG_TC 0x0200
#define DNS_FLAG_RD 0x0100
#define DNS_FLAG_RA 0x0080
#define DNS_FLAG_AD 0x0020
#define DNS_FLAG_CD 0x0010

// DNS header struct
typedef struct {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
} dns_header;

// DNS question struct
typedef struct {
    char *qname;
    uint16_t qtype;
    uint16_t qclass;
    size_t wire_offset;
    size_t wire_length;
} dns_question;

// DNS message struct
typedef struct {
    dns_header header;
    dns_question question;
    int question_parsed;
    int opt_present;
    uint16_t udp_payload_size;
} dns_message;

typedef enum {
    DNS_PARSE_DROPPED,
    DNS_PARSE_INVALID,
    DNS_PARSE_VALID
} dns_parse_status;

//DNS parse status struct
typedef struct {
    dns_parse_status status;
    uint8_t rcode;
} dns_parse_result;

// DNS Resource Record struct
typedef struct {
    char *name;
    uint16_t type;
    uint16_t class;
    uint32_t ttl;
    uint16_t rdlength;
    uint8_t *rdata;
} dns_rr;

// Function for parsing DNS messages
dns_parse_result dns_parse_message(const uint8_t *packet, size_t packet_len, dns_message *message);

// Function to free allocated memory for dns messsae 
void dns_free_message(dns_message *message);

// Function for creating a dns response
int dns_build_response(
    uint8_t *response,
    size_t response_capacity,
    size_t *response_len,
    const uint8_t *query,
    size_t query_len,
    const dns_message *message,
    uint8_t rcode,
    int authoritative,
    const dns_rr *answers,
    size_t answer_count,
    const dns_rr *authority,
    size_t authority_count
);

int dns_truncate_response(
    uint8_t *response,
    size_t response_capacity,
    size_t *response_len,
    const dns_message *message,
    const uint8_t *query,
    size_t query_len
);

int write_resource_record(uint8_t *buffer, size_t capacity, size_t *offset, const dns_rr *record);

//Function which validates DoH server response
int dns_validate_upstream_response(const uint8_t *response, size_t response_len, const dns_message *message);

#endif