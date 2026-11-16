#include "test.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>

#define DNS_TEST_HOST "127.0.0.1"
#define DNS_TEST_DEFAULT_PORT 5300
#define DNS_TEST_BUFFER_SIZE 2048

typedef struct {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
    size_t length;
    uint8_t packet[DNS_TEST_BUFFER_SIZE];
} dns_test_response;


// Reads a 16-bit big-endian value.
static uint16_t read_uint16(const uint8_t *data) {
    return ((uint16_t)data[0] << 8) | data[1];
}


// Returns the configured test port.
static uint16_t get_test_port(void) {
    const char *value = getenv("DNS_TEST_PORT");

    if (value == NULL) {
        return DNS_TEST_DEFAULT_PORT;
    }

    char *end = NULL;
    unsigned long port = strtoul(value, &end, 10);

    if (end == value || *end != '\0' || port == 0 || port > 65535) {
        return DNS_TEST_DEFAULT_PORT;
    }

    return (uint16_t)port;
}


// Builds a simple DNS A query.
static int build_dns_query(
    uint8_t *buffer,
    size_t capacity,
    size_t *query_length,
    uint16_t id,
    const char *domain
) {
    if (buffer == NULL || query_length == NULL || domain == NULL) {
        return -1;
    }

    if (capacity < 17) {
        return -1;
    }

    memset(buffer, 0, capacity);

    // DNS header
    buffer[0] = (uint8_t)(id >> 8);
    buffer[1] = (uint8_t)id;

    buffer[2] = 0x01; // RD
    buffer[5] = 0x01; // QDCOUNT = 1

    size_t offset = 12;
    size_t position = 0;
    size_t domain_length = strlen(domain);

    if (domain_length == 0 || domain[domain_length - 1] != '.') {
        return -1;
    }

    while (position < domain_length) {
        size_t label_start = position;

        while (position < domain_length && domain[position] != '.') {
            position++;
        }

        size_t label_length = position - label_start;

        if (label_length == 0 || label_length > 63) {
            return -1;
        }

        if (offset + label_length + 1 > capacity) {
            return -1;
        }

        buffer[offset++] = (uint8_t)label_length;

        memcpy(buffer + offset, domain + label_start, label_length);
        offset += label_length;

        position++;
    }

    buffer[offset++] = 0;

    // QTYPE = A, QCLASS = IN
    buffer[offset++] = 0;
    buffer[offset++] = 1;

    buffer[offset++] = 0;
    buffer[offset++] = 1;

    *query_length = offset;

    return 0;
}


// Sends a DNS query over UDP and receives its response.
static int send_udp_query(
    const char *domain,
    uint16_t id,
    dns_test_response *response
) {
    uint8_t query[512];
    size_t query_length = 0;

    if (build_dns_query(
        query,
        sizeof(query),
        &query_length,
        id,
        domain
    ) != 0) {
        return -1;
    }

    int fd = socket(AF_INET, SOCK_DGRAM, 0);

    if (fd < 0) {
        perror("socket");
        return -1;
    }

    struct timeval timeout = {
        .tv_sec = 5,
        .tv_usec = 0
    };

    if (setsockopt(
        fd,
        SOL_SOCKET,
        SO_RCVTIMEO,
        &timeout,
        sizeof(timeout)
    ) != 0) {
        perror("setsockopt");
        close(fd);
        return -1;
    }

    struct sockaddr_in server_address;
    memset(&server_address, 0, sizeof(server_address));

    server_address.sin_family = AF_INET;
    server_address.sin_port = htons(get_test_port());

    if (inet_pton(
        AF_INET,
        DNS_TEST_HOST,
        &server_address.sin_addr
    ) != 1) {
        close(fd);
        return -1;
    }

    if (sendto(
        fd,
        query,
        query_length,
        0,
        (struct sockaddr *)&server_address,
        sizeof(server_address)
    ) != (ssize_t)query_length) {
        perror("sendto");
        close(fd);
        return -1;
    }

    ssize_t received = recvfrom(
        fd,
        response->packet,
        sizeof(response->packet),
        0,
        NULL,
        NULL
    );

    if (received < 0) {
        perror("recvfrom");
        close(fd);
        return -1;
    }

    close(fd);

    if (received < 12) {
        return -1;
    }

    response->length = (size_t)received;
    response->id = read_uint16(response->packet);
    response->flags = read_uint16(response->packet + 2);
    response->qdcount = read_uint16(response->packet + 4);
    response->ancount = read_uint16(response->packet + 6);
    response->nscount = read_uint16(response->packet + 8);
    response->arcount = read_uint16(response->packet + 10);

    return 0;
}


// Skips a DNS name in a response packet.
static int skip_dns_name(
    const uint8_t *packet,
    size_t packet_length,
    size_t *offset
) {
    while (*offset < packet_length) {
        uint8_t label_length = packet[*offset];

        if ((label_length & 0xC0) == 0xC0) {
            if (*offset + 2 > packet_length) {
                return -1;
            }

            *offset += 2;
            return 0;
        }

        if ((label_length & 0xC0) != 0) {
            return -1;
        }

        (*offset)++;

        if (label_length == 0) {
            return 0;
        }

        if (*offset + label_length > packet_length) {
            return -1;
        }

        *offset += label_length;
    }

    return -1;
}


// Checks whether the first answer contains the expected IPv4 address.
static int response_has_a_record(
    const dns_test_response *response,
    const char *expected_ip
) {
    if (response->ancount == 0) {
        return 0;
    }

    size_t offset = 12;

    // Skip question name and QTYPE/QCLASS.
    if (skip_dns_name(response->packet, response->length, &offset) != 0) {
        return 0;
    }

    if (offset + 4 > response->length) {
        return 0;
    }

    offset += 4;

    // Skip answer owner name.
    if (skip_dns_name(response->packet, response->length, &offset) != 0) {
        return 0;
    }

    if (offset + 10 > response->length) {
        return 0;
    }

    uint16_t type = read_uint16(response->packet + offset);
    uint16_t class = read_uint16(response->packet + offset + 2);
    uint16_t data_length = read_uint16(response->packet + offset + 8);

    offset += 10;

    if (type != 1 || class != 1 || data_length != 4) {
        return 0;
    }

    if (offset + data_length > response->length) {
        return 0;
    }

    struct in_addr expected_address;

    if (inet_pton(AF_INET, expected_ip, &expected_address) != 1) {
        return 0;
    }

    return memcmp(
        response->packet + offset,
        &expected_address,
        sizeof(expected_address)
    ) == 0;
}


// Checks whether a response has the expected DNS header values.
static int response_matches(
    const dns_test_response *response,
    uint16_t id,
    uint8_t rcode,
    int authoritative,
    uint16_t answer_count
) {
    if (response->id != id) {
        return 0;
    }

    // QR must be 1.
    if ((response->flags & 0x8000) == 0) {
        return 0;
    }

    // RCODE
    if ((response->flags & 0x000F) != rcode) {
        return 0;
    }

    // AA
    if (((response->flags & 0x0400) != 0) != authoritative) {
        return 0;
    }

    if (response->qdcount != 1) {
        return 0;
    }

    if (response->ancount != answer_count) {
        return 0;
    }

    return 1;
}


// Tests a query answered from a local DNS zone.
static int test_udp_local_zone(void) {
    dns_test_response response;

    if (send_udp_query("www.test.local.", 0x1234, &response) != 0) {
        return -1;
    }

    if (!response_matches(&response, 0x1234, 0, 1, 1)) {
        return -1;
    }

    if (!response_has_a_record(&response, "192.0.2.10")) {
        return -1;
    }

    return 0;
}


// Tests a blocked domain and its subdomain.
static int test_udp_blocklist(void) {
    dns_test_response response;

    if (send_udp_query(
        "sub.ads.example.test.",
        0x2345,
        &response
    ) != 0) {
        return -1;
    }

    if (!response_matches(&response, 0x2345, 3, 0, 0)) {
        return -1;
    }

    if (response.nscount != 0) {
        return -1;
    }

    return 0;
}


// Tests that local zones take priority over the blocklist.
static int test_udp_local_overrides_blocklist(void) {
    dns_test_response response;

    if (send_udp_query("www.test.local.", 0x3456, &response) != 0) {
        return -1;
    }

    if (!response_matches(&response, 0x3456, 0, 1, 1)) {
        return -1;
    }

    if (!response_has_a_record(&response, "192.0.2.10")) {
        return -1;
    }

    return 0;
}

// Tests forwarding a DNS query through DoH.
static int test_udp_forwarding(void) {
    dns_test_response response;

    if (send_udp_query("example.com.", 0x4567, &response) != 0) {
        return -1;
    }

    // DNS transaction ID must be preserved.
    if (response.id != 0x4567) {
        return -1;
    }

    // QR must be 1.
    if ((response.flags & 0x8000) == 0) {
        return -1;
    }

    // RCODE must be NOERROR.
    if ((response.flags & 0x000F) != 0) {
        return -1;
    }

    // Response must not be authoritative.
    if ((response.flags & 0x0400) != 0) {
        return -1;
    }

    // Exactly one question.
    if (response.qdcount != 1) {
        return -1;
    }

    // At least one answer.
    if (response.ancount == 0) {
        return -1;
    }

    // Response must not be truncated.
    if ((response.flags & 0x0200) != 0) {
        return -1;
    }

    return 0;
}


// Registers all UDP integration tests.
void register_udp_tests(void) {
    register_test("UDP local zone", test_udp_local_zone);
    register_test("UDP blocklist subdomain", test_udp_blocklist);
    register_test("UDP local zone overrides blocklist", test_udp_local_overrides_blocklist);
    register_test("UDP DoH forwarding", test_udp_forwarding);
}