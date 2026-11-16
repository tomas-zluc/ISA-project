#include "test.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define TCP_TEST_TIMEOUT_MS 5000
#define MAX_DNS_MESSAGE_SIZE 65535

typedef struct {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;

    uint8_t packet[MAX_DNS_MESSAGE_SIZE];
    size_t length;
} tcp_dns_response;


// Reads a 16-bit unsigned integer in network byte order.
static uint16_t read_uint16(const uint8_t *data) {
    return ((uint16_t)data[0] << 8) | data[1];
}


// Returns the port used by the running proxy.
static int get_test_port(void) {
    const char *value = getenv("DNS_TEST_PORT");

    if (value == NULL || value[0] == '\0') {
        return 5300;
    }

    return atoi(value);
}


// Sends all bytes, handling partial writes.
static int send_all(int socket_fd, const uint8_t *data, size_t length) {
    size_t sent = 0;

    while (sent < length) {
        ssize_t result = send(
            socket_fd,
            data + sent,
            length - sent,
            0
        );

        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }

            return -1;
        }

        if (result == 0) {
            return -1;
        }

        sent += (size_t)result;
    }

    return 0;
}


// Receives exactly the requested number of bytes.
static int receive_all(
    int socket_fd,
    uint8_t *buffer,
    size_t length
) {
    size_t received = 0;

    while (received < length) {
        struct pollfd descriptor;

        descriptor.fd = socket_fd;
        descriptor.events = POLLIN;
        descriptor.revents = 0;

        int poll_result = poll(
            &descriptor,
            1,
            TCP_TEST_TIMEOUT_MS
        );

        if (poll_result <= 0) {
            return -1;
        }

        ssize_t result = recv(
            socket_fd,
            buffer + received,
            length - received,
            0
        );

        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }

            return -1;
        }

        if (result == 0) {
            return -1;
        }

        received += (size_t)result;
    }

    return 0;
}


// Opens a TCP connection to the proxy.
static int connect_tcp(void) {
    int socket_fd = socket(AF_INET, SOCK_STREAM, 0);

    if (socket_fd < 0) {
        return -1;
    }

    struct sockaddr_in address;

    memset(&address, 0, sizeof(address));

    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)get_test_port());

    if (inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) != 1) {
        close(socket_fd);
        return -1;
    }

    if (connect(
        socket_fd,
        (struct sockaddr *)&address,
        sizeof(address)
    ) != 0) {
        close(socket_fd);
        return -1;
    }

    return socket_fd;
}


// Builds a simple DNS A/IN query.
static int build_dns_query(
    const char *domain,
    uint16_t id,
    uint8_t *packet,
    size_t *packet_length
) {
    if (domain == NULL || packet == NULL || packet_length == NULL) {
        return -1;
    }

    memset(packet, 0, MAX_DNS_MESSAGE_SIZE);

    packet[0] = (uint8_t)(id >> 8);
    packet[1] = (uint8_t)(id & 0xFF);

    // RD = 1
    packet[2] = 0x01;
    packet[3] = 0x00;

    // QDCOUNT = 1
    packet[5] = 0x01;

    size_t offset = 12;
    const char *label = domain;

    while (*label != '\0') {
        const char *dot = strchr(label, '.');

        size_t label_length;

        if (dot == NULL) {
            label_length = strlen(label);
        }
        else {
            label_length = (size_t)(dot - label);
        }

        if (label_length == 0 || label_length > 63) {
            return -1;
        }

        if (offset + label_length + 1 >= MAX_DNS_MESSAGE_SIZE) {
            return -1;
        }

        packet[offset++] = (uint8_t)label_length;

        memcpy(packet + offset, label, label_length);

        offset += label_length;

        if (dot == NULL) {
            break;
        }

        label = dot + 1;
    }

    packet[offset++] = 0;

    // QTYPE = A
    packet[offset++] = 0x00;
    packet[offset++] = 0x01;

    // QCLASS = IN
    packet[offset++] = 0x00;
    packet[offset++] = 0x01;

    *packet_length = offset;

    return 0;
}


// Sends a DNS message with the TCP two-byte length prefix.
static int send_dns_query(
    int socket_fd,
    const char *domain,
    uint16_t id
) {
    uint8_t packet[MAX_DNS_MESSAGE_SIZE];
    size_t packet_length = 0;

    if (build_dns_query(domain, id, packet, &packet_length) != 0) {
        return -1;
    }

    uint8_t frame[MAX_DNS_MESSAGE_SIZE + 2];

    frame[0] = (uint8_t)(packet_length >> 8);
    frame[1] = (uint8_t)(packet_length & 0xFF);

    memcpy(frame + 2, packet, packet_length);

    return send_all(socket_fd, frame, packet_length + 2);
}


// Sends a DNS query in deliberately fragmented pieces.
static int send_fragmented_dns_query(
    int socket_fd,
    const char *domain,
    uint16_t id
) {
    uint8_t packet[MAX_DNS_MESSAGE_SIZE];
    size_t packet_length = 0;

    if (build_dns_query(domain, id, packet, &packet_length) != 0) {
        return -1;
    }

    uint8_t frame[MAX_DNS_MESSAGE_SIZE + 2];

    frame[0] = (uint8_t)(packet_length >> 8);
    frame[1] = (uint8_t)(packet_length & 0xFF);

    memcpy(frame + 2, packet, packet_length);

    // Send the length prefix one byte at a time.
    if (send_all(socket_fd, frame, 1) != 0) {
        return -1;
    }

    usleep(20000);

    if (send_all(socket_fd, frame + 1, 1) != 0) {
        return -1;
    }

    usleep(20000);

    // Send the DNS message in small pieces.
    for (size_t i = 2; i < packet_length + 2; i += 3) {
        size_t remaining = packet_length + 2 - i;
        size_t chunk_length = remaining < 3 ? remaining : 3;

        if (send_all(socket_fd, frame + i, chunk_length) != 0) {
            return -1;
        }

        usleep(10000);
    }

    return 0;
}


// Receives one DNS message with its TCP length prefix.
static int receive_dns_response(
    int socket_fd,
    tcp_dns_response *response
) {
    if (response == NULL) {
        return -1;
    }

    uint8_t length_prefix[2];

    if (receive_all(socket_fd, length_prefix, 2) != 0) {
        return -1;
    }

    size_t message_length = read_uint16(length_prefix);

    if (message_length < 12 ||
        message_length > MAX_DNS_MESSAGE_SIZE) {
        return -1;
    }

    if (receive_all(
        socket_fd,
        response->packet,
        message_length
    ) != 0) {
        return -1;
    }

    response->length = message_length;

    response->id = read_uint16(response->packet);
    response->flags = read_uint16(response->packet + 2);

    response->qdcount = read_uint16(response->packet + 4);
    response->ancount = read_uint16(response->packet + 6);
    response->nscount = read_uint16(response->packet + 8);
    response->arcount = read_uint16(response->packet + 10);

    return 0;
}


// Skips a DNS name, including compressed names.
static int skip_dns_name(
    const uint8_t *packet,
    size_t packet_length,
    size_t *offset
) {
    while (*offset < packet_length) {
        uint8_t length = packet[*offset];

        // End of name.
        if (length == 0) {
            (*offset)++;
            return 0;
        }

        // Compression pointer.
        if ((length & 0xC0) == 0xC0) {
            if (*offset + 1 >= packet_length) {
                return -1;
            }

            *offset += 2;
            return 0;
        }

        // Invalid label length.
        if ((length & 0xC0) != 0 || length > 63) {
            return -1;
        }

        if (*offset + 1 + length > packet_length) {
            return -1;
        }

        *offset += 1 + length;
    }

    return -1;
}


// Checks whether the response contains the expected IPv4 address.
static int response_has_a_record(
    const tcp_dns_response *response,
    const char *expected_ip
) {
    if (response == NULL || expected_ip == NULL) {
        return 0;
    }

    struct in_addr expected_address;

    if (inet_pton(AF_INET, expected_ip, &expected_address) != 1) {
        return 0;
    }

    size_t offset = 12;

    // Skip questions.
    for (uint16_t i = 0; i < response->qdcount; i++) {
        if (skip_dns_name(
            response->packet,
            response->length,
            &offset
        ) != 0) {
            return 0;
        }

        if (offset + 4 > response->length) {
            return 0;
        }

        offset += 4;
    }

    // Inspect answer records.
    for (uint16_t i = 0; i < response->ancount; i++) {
        if (skip_dns_name(
            response->packet,
            response->length,
            &offset
        ) != 0) {
            return 0;
        }

        if (offset + 10 > response->length) {
            return 0;
        }

        uint16_t type = read_uint16(response->packet + offset);
        uint16_t class_value = read_uint16(response->packet + offset + 2);
        uint16_t data_length = read_uint16(response->packet + offset + 8);

        offset += 10;

        if (offset + data_length > response->length) {
            return 0;
        }

        if (type == 1 && class_value == 1 && data_length == 4) {
            if (memcmp(
                response->packet + offset,
                &expected_address,
                4
            ) == 0) {
                return 1;
            }
        }

        offset += data_length;
    }

    return 0;
}


// Checks the basic properties of a DNS response.
static int response_matches(
    const tcp_dns_response *response,
    uint16_t expected_id,
    uint8_t expected_rcode,
    int expected_authoritative,
    uint16_t expected_answer_count
) {
    if (response == NULL) {
        return 0;
    }

    // DNS ID.
    if (response->id != expected_id) {
        return 0;
    }

    // QR must be set.
    if ((response->flags & 0x8000) == 0) {
        return 0;
    }

    // RCODE.
    if ((response->flags & 0x000F) != expected_rcode) {
        return 0;
    }

    // AA.
    int authoritative = (response->flags & 0x0400) != 0;

    if (authoritative != expected_authoritative) {
        return 0;
    }

    // Question count.
    if (response->qdcount != 1) {
        return 0;
    }

    // Answer count.
    if (response->ancount != expected_answer_count) {
        return 0;
    }

    return 1;
}


// Sends one query and receives its response on an existing connection.
static int tcp_exchange(
    int socket_fd,
    const char *domain,
    uint16_t id,
    tcp_dns_response *response
) {
    if (send_dns_query(socket_fd, domain, id) != 0) {
        return -1;
    }

    return receive_dns_response(socket_fd, response);
}


// Tests an authoritative answer from the local zone.
static int test_tcp_local_zone(void) {
    int socket_fd = connect_tcp();

    if (socket_fd < 0) {
        return -1;
    }

    tcp_dns_response response;

    int result = tcp_exchange(
        socket_fd,
        "www.test.local.",
        0x1001,
        &response
    );

    close(socket_fd);

    if (result != 0) {
        return -1;
    }

    if (!response_matches(&response, 0x1001, 0, 1, 1)) {
        return -1;
    }

    if (!response_has_a_record(&response, "192.0.2.10")) {
        return -1;
    }

    return 0;
}


// Tests that a blocked domain receives NXDOMAIN.
static int test_tcp_blocklist(void) {
    int socket_fd = connect_tcp();

    if (socket_fd < 0) {
        return -1;
    }

    tcp_dns_response response;

    int result = tcp_exchange(
        socket_fd,
        "sub.ads.example.test.",
        0x1002,
        &response
    );

    close(socket_fd);

    if (result != 0) {
        return -1;
    }

    return response_matches(&response, 0x1002, 3, 0, 0) ? 0 : -1;
}


// Tests that the TCP framing works with fragmented input.
static int test_tcp_fragmented_query(void) {
    int socket_fd = connect_tcp();

    if (socket_fd < 0) {
        return -1;
    }

    if (send_fragmented_dns_query(
        socket_fd,
        "www.test.local.",
        0x1003
    ) != 0) {
        close(socket_fd);
        return -1;
    }

    tcp_dns_response response;

    int result = receive_dns_response(socket_fd, &response);

    close(socket_fd);

    if (result != 0) {
        return -1;
    }

    if (!response_matches(&response, 0x1003, 0, 1, 1)) {
        return -1;
    }

    return response_has_a_record(&response, "192.0.2.10") ? 0 : -1;
}


// Tests multiple consecutive queries over one TCP connection.
static int test_tcp_multiple_queries(void) {
    int socket_fd = connect_tcp();

    if (socket_fd < 0) {
        return -1;
    }

    tcp_dns_response response;

    // First query: local zone.
    if (tcp_exchange(
        socket_fd,
        "www.test.local.",
        0x2001,
        &response
    ) != 0) {
        close(socket_fd);
        return -1;
    }

    if (!response_matches(&response, 0x2001, 0, 1, 1)) {
        close(socket_fd);
        return -1;
    }

    // Second query: blocklist.
    if (tcp_exchange(
        socket_fd,
        "sub.ads.example.test.",
        0x2002,
        &response
    ) != 0) {
        close(socket_fd);
        return -1;
    }

    if (!response_matches(&response, 0x2002, 3, 0, 0)) {
        close(socket_fd);
        return -1;
    }

    // Third query: another local query.
    if (tcp_exchange(
        socket_fd,
        "ns.test.local.",
        0x2003,
        &response
    ) != 0) {
        close(socket_fd);
        return -1;
    }

    if (!response_matches(&response, 0x2003, 0, 1, 1)) {
        close(socket_fd);
        return -1;
    }

    close(socket_fd);

    return 0;
}


// Tests that multiple TCP clients can use the proxy independently.
static int test_tcp_multiple_clients(void) {
    int first_socket = connect_tcp();

    if (first_socket < 0) {
        return -1;
    }

    int second_socket = connect_tcp();

    if (second_socket < 0) {
        close(first_socket);
        return -1;
    }

    // Send a query from both clients before receiving either response.
    if (send_dns_query(
        first_socket,
        "www.test.local.",
        0x3001
    ) != 0) {
        close(first_socket);
        close(second_socket);
        return -1;
    }

    if (send_dns_query(
        second_socket,
        "ns.test.local.",
        0x3002
    ) != 0) {
        close(first_socket);
        close(second_socket);
        return -1;
    }

    tcp_dns_response first_response;
    tcp_dns_response second_response;

    int first_result = receive_dns_response(
        first_socket,
        &first_response
    );

    int second_result = receive_dns_response(
        second_socket,
        &second_response
    );

    close(first_socket);
    close(second_socket);

    if (first_result != 0 || second_result != 0) {
        return -1;
    }

    if (!response_matches(&first_response, 0x3001, 0, 1, 1)) {
        return -1;
    }

    if (!response_matches(&second_response, 0x3002, 0, 1, 1)) {
        return -1;
    }

    return 0;
}


// Tests forwarding a TCP query through DNS-over-HTTPS.
static int test_tcp_doh_forwarding(void) {
    int socket_fd = connect_tcp();

    if (socket_fd < 0) {
        return -1;
    }

    tcp_dns_response response;

    int result = tcp_exchange(
        socket_fd,
        "example.com.",
        0x4001,
        &response
    );

    close(socket_fd);

    if (result != 0) {
        return -1;
    }

    // The response must preserve the original DNS ID.
    if (response.id != 0x4001) {
        return -1;
    }

    // QR must be set.
    if ((response.flags & 0x8000) == 0) {
        return -1;
    }

    // RCODE must be NOERROR.
    if ((response.flags & 0x000F) != 0) {
        return -1;
    }

    // Forwarded responses must not be authoritative.
    if ((response.flags & 0x0400) != 0) {
        return -1;
    }

    // Exactly one question.
    if (response.qdcount != 1) {
        return -1;
    }

    // example.com should have at least one A answer.
    if (response.ancount == 0) {
        return -1;
    }

    return 0;
}


// Registers all TCP integration tests.
void register_tcp_tests(void) {
    register_test("TCP local zone", test_tcp_local_zone);
    register_test("TCP blocklist", test_tcp_blocklist);
    register_test("TCP fragmented query", test_tcp_fragmented_query);
    register_test("TCP multiple queries", test_tcp_multiple_queries);
    register_test("TCP multiple clients", test_tcp_multiple_clients);
    register_test("TCP DoH forwarding", test_tcp_doh_forwarding);
}