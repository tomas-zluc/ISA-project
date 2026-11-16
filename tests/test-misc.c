#include "test.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>

#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <poll.h>

#define DEFAULT_DNS_TEST_PORT 5300
#define TEST_TIMEOUT_MS 2000
#define NO_RESPONSE_TIMEOUT_MS 300

#define DNS_HEADER_SIZE 12
#define DNS_QUERY_SIZE 32
#define DNS_MAX_SIZE 65535

#define DNS_RCODE_NOERROR 0
#define DNS_RCODE_FORMERR 1
#define DNS_RCODE_SERVFAIL 2
#define DNS_RCODE_NXDOMAIN 3
#define DNS_RCODE_NOTIMP 4
#define DNS_RCODE_REFUSED 5

/*
 * The test runner expects 0 for success and non-zero for failure.
 * Internal helper functions in this file use 1 for success and 0 for failure.
 */
static int test_result(int success)
{
    return success ? 0 : 1;
}

static uint16_t get_test_port(void)
{
    const char *value = getenv("DNS_TEST_PORT");

    if (value == NULL || *value == '\0')
        return DEFAULT_DNS_TEST_PORT;

    long port = strtol(value, NULL, 10);

    if (port < 1 || port > 65535)
        return DEFAULT_DNS_TEST_PORT;

    return (uint16_t)port;
}

static int wait_for_socket(int fd, short events, int timeout_ms)
{
    struct pollfd pfd = {
        .fd = fd,
        .events = events,
        .revents = 0
    };

    int result;

    do {
        result = poll(&pfd, 1, timeout_ms);
    } while (result < 0 && errno == EINTR);

    if (result <= 0)
        return 0;

    return (pfd.revents & events) != 0;
}

static int create_udp_socket(void)
{
    return socket(AF_INET, SOCK_DGRAM, 0);
}

static struct sockaddr_in get_server_address(void)
{
    struct sockaddr_in address;

    memset(&address, 0, sizeof(address));

    address.sin_family = AF_INET;
    address.sin_port = htons(get_test_port());
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    return address;
}

static size_t build_query(
    uint8_t *buffer,
    uint16_t id,
    uint16_t qtype,
    uint16_t qclass
)
{
    memset(buffer, 0, DNS_QUERY_SIZE);

    buffer[0] = (uint8_t)(id >> 8);
    buffer[1] = (uint8_t)(id & 0xff);

    buffer[2] = 0x01; /* RD */
    buffer[5] = 0x01; /* QDCOUNT */

    size_t pos = DNS_HEADER_SIZE;

    /* www.test.local. */
    buffer[pos++] = 3;
    memcpy(buffer + pos, "www", 3);
    pos += 3;

    buffer[pos++] = 4;
    memcpy(buffer + pos, "test", 4);
    pos += 4;

    buffer[pos++] = 5;
    memcpy(buffer + pos, "local", 5);
    pos += 5;

    buffer[pos++] = 0;

    buffer[pos++] = (uint8_t)(qtype >> 8);
    buffer[pos++] = (uint8_t)(qtype & 0xff);

    buffer[pos++] = (uint8_t)(qclass >> 8);
    buffer[pos++] = (uint8_t)(qclass & 0xff);

    return pos;
}

static int send_udp_packet(
    int fd,
    const uint8_t *data,
    size_t length
)
{
    struct sockaddr_in address = get_server_address();

    ssize_t sent = sendto(
        fd,
        data,
        length,
        0,
        (struct sockaddr *)&address,
        sizeof(address)
    );

    return sent == (ssize_t)length;
}

static ssize_t receive_udp_packet(
    int fd,
    uint8_t *buffer,
    size_t buffer_size,
    int timeout_ms
)
{
    if (!wait_for_socket(fd, POLLIN, timeout_ms))
        return -1;

    ssize_t received = recv(fd, buffer, buffer_size, 0);

    return received;
}

static int check_response(
    const uint8_t *response,
    size_t response_len,
    uint16_t expected_id,
    uint8_t expected_rcode
)
{
    if (response_len < DNS_HEADER_SIZE)
        return 0;

    uint16_t id =
        ((uint16_t)response[0] << 8) | response[1];

    uint16_t flags =
        ((uint16_t)response[2] << 8) | response[3];

    uint8_t rcode = (uint8_t)(flags & 0x0f);

    int qr = (flags & 0x8000) != 0;

    return id == expected_id &&
           qr &&
           rcode == expected_rcode;
}

static int send_query_and_receive(
    int fd,
    const uint8_t *query,
    size_t query_len,
    uint8_t *response,
    size_t *response_len
)
{
    if (!send_udp_packet(fd, query, query_len))
        return 0;

    ssize_t received = receive_udp_packet(
        fd,
        response,
        DNS_MAX_SIZE,
        TEST_TIMEOUT_MS
    );

    if (received < DNS_HEADER_SIZE)
        return 0;

    *response_len = (size_t)received;

    return 1;
}

static int test_dropped_packet(
    const uint8_t *packet,
    size_t packet_len
)
{
    int fd = create_udp_socket();

    if (fd < 0)
        return 0;

    int success = send_udp_packet(fd, packet, packet_len);

    if (success) {
        uint8_t response[DNS_MAX_SIZE];

        ssize_t received = receive_udp_packet(
            fd,
            response,
            sizeof(response),
            NO_RESPONSE_TIMEOUT_MS
        );

        success = received < 0;
    }

    close(fd);

    return success;
}

static int test_invalid_query(
    const uint8_t *query,
    size_t query_len,
    uint16_t expected_id,
    uint8_t expected_rcode
)
{
    int fd = create_udp_socket();

    if (fd < 0)
        return 0;

    uint8_t response[DNS_MAX_SIZE];
    size_t response_len = 0;

    int success = send_query_and_receive(
        fd,
        query,
        query_len,
        response,
        &response_len
    );

    if (success) {
        success = check_response(
            response,
            response_len,
            expected_id,
            expected_rcode
        );
    }

    close(fd);

    return success;
}

/* ============================================================
 * 1. Zero-length UDP datagram
 * ============================================================ */

static int test_zero_length_udp_packet(void)
{
    return test_result(test_dropped_packet(NULL, 0));
}

/* ============================================================
 * 2. DNS packet shorter than 12 bytes
 * ============================================================ */

static int test_short_udp_packet(void)
{
    uint8_t packet[5] = {
        0x12, 0x34, 0x01, 0x00, 0x00
    };

    return test_result(test_dropped_packet(packet, sizeof(packet)));
}

/* ============================================================
 * 3. QR = 1 packets must be dropped
 * ============================================================ */

static int test_qr_packet_is_dropped(void)
{
    uint8_t query[DNS_QUERY_SIZE];

    build_query(query, 0x8101, 1, 1);

    query[2] |= 0x80;

    return test_result(test_dropped_packet(query, sizeof(query)));
}

/* ============================================================
 * 4. QDCOUNT = 0 -> FORMERR
 * ============================================================ */

static int test_zero_question_count(void)
{
    uint8_t query[DNS_HEADER_SIZE] = {0};

    query[0] = 0x81;
    query[1] = 0x01;

    query[2] = 0x01;
    query[5] = 0x00;

    return test_result(test_invalid_query(
        query,
        sizeof(query),
        0x8101,
        DNS_RCODE_FORMERR
    ));
}

/* ============================================================
 * 5. Unsupported OPCODE -> NOTIMP
 * ============================================================ */

static int test_unsupported_opcode(void)
{
    uint8_t query[DNS_QUERY_SIZE];

    build_query(query, 0x8102, 1, 1);

    /* OPCODE = 1 */
    query[2] |= 0x08;

    return test_result(test_invalid_query(
        query,
        sizeof(query),
        0x8102,
        DNS_RCODE_NOTIMP
    ));
}

/* ============================================================
 * 6. QDCOUNT = 2 -> FORMERR
 * ============================================================ */

static int test_multiple_questions(void)
{
    uint8_t query[DNS_QUERY_SIZE];

    build_query(query, 0x8103, 1, 1);

    query[4] = 0x00;
    query[5] = 0x02;

    return test_result(test_invalid_query(
        query,
        sizeof(query),
        0x8103,
        DNS_RCODE_FORMERR
    ));
}

/* ============================================================
 * 7. Label longer than 63 bytes -> FORMERR
 * ============================================================ */

static int test_label_too_long(void)
{
    uint8_t query[DNS_MAX_SIZE] = {0};

    query[0] = 0x81;
    query[1] = 0x04;

    query[2] = 0x01;
    query[5] = 0x01;

    size_t pos = DNS_HEADER_SIZE;

    query[pos++] = 64;

    memset(query + pos, 'a', 64);
    pos += 64;

    query[pos++] = 0;

    query[pos++] = 0;
    query[pos++] = 1;

    query[pos++] = 0;
    query[pos++] = 1;

    return test_result(test_invalid_query(
        query,
        pos,
        0x8104,
        DNS_RCODE_FORMERR
    ));
}

/* ============================================================
 * 8. QCLASS = CH -> NOTIMP
 * ============================================================ */

static int test_unsupported_qclass(void)
{
    uint8_t query[DNS_QUERY_SIZE];

    build_query(query, 0x8105, 1, 3);

    return test_result(test_invalid_query(
        query,
        sizeof(query),
        0x8105,
        DNS_RCODE_NOTIMP
    ));
}

/* ============================================================
 * 9. AXFR -> REFUSED
 * ============================================================ */

static int test_axfr_refused(void)
{
    uint8_t query[DNS_QUERY_SIZE];

    build_query(query, 0x8106, 252, 1);

    return test_result(test_invalid_query(
        query,
        sizeof(query),
        0x8106,
        DNS_RCODE_REFUSED
    ));
}

/* ============================================================
 * 10. EDNS OPT must be echoed
 * ============================================================ */

static int test_edns_opt_echo(void)
{
    uint8_t query[DNS_MAX_SIZE];

    size_t query_len = build_query(
        query,
        0x8107,
        1,
        1
    );

    /* ARCOUNT = 1 */
    query[10] = 0;
    query[11] = 1;

    /* OPT record */
    query[query_len++] = 0;       /* Root owner */
    query[query_len++] = 0;
    query[query_len++] = 41;      /* TYPE = OPT */
    query[query_len++] = 0x10;
    query[query_len++] = 0x00;    /* UDP payload = 4096 */

    query[query_len++] = 0;
    query[query_len++] = 0;
    query[query_len++] = 0;
    query[query_len++] = 0;       /* TTL */

    query[query_len++] = 0;
    query[query_len++] = 0;       /* RDLENGTH */

    int fd = create_udp_socket();

    if (fd < 0)
        return 0;

    uint8_t response[DNS_MAX_SIZE];
    size_t response_len = 0;

    int success = send_query_and_receive(
        fd,
        query,
        query_len,
        response,
        &response_len
    );

    if (success) {
        uint16_t arcount =
            ((uint16_t)response[10] << 8) | response[11];

        /*
         * The local response should contain exactly one
         * additional OPT record.
         */
        success =
            check_response(
                response,
                response_len,
                0x8107,
                DNS_RCODE_NOERROR
            ) &&
            arcount == 1 &&
            response_len >= 11 &&
            response[response_len - 11] == 0 &&
            response[response_len - 10] == 0 &&
            response[response_len - 9] == 41;

        if (success) {
            uint16_t payload_size =
                ((uint16_t)response[response_len - 8] << 8) |
                response[response_len - 7];

            success = payload_size >= 1232;
        }
    }

    close(fd);

    return test_result(success);
}

/* ============================================================
 * 11. Two clients using the same DNS ID
 * ============================================================ */

static int test_same_id_from_two_clients(void)
{
    int fd1 = create_udp_socket();
    int fd2 = create_udp_socket();

    if (fd1 < 0 || fd2 < 0) {
        if (fd1 >= 0)
            close(fd1);

        if (fd2 >= 0)
            close(fd2);

        return 0;
    }

    uint8_t query[DNS_QUERY_SIZE];

    build_query(query, 0x8120, 1, 1);

    int success =
        send_udp_packet(fd1, query, sizeof(query)) &&
        send_udp_packet(fd2, query, sizeof(query));

    uint8_t response1[DNS_MAX_SIZE];
    uint8_t response2[DNS_MAX_SIZE];

    ssize_t len1 = -1;
    ssize_t len2 = -1;

    if (success) {
        len1 = receive_udp_packet(
            fd1,
            response1,
            sizeof(response1),
            TEST_TIMEOUT_MS
        );

        len2 = receive_udp_packet(
            fd2,
            response2,
            sizeof(response2),
            TEST_TIMEOUT_MS
        );

        success =
            len1 >= DNS_HEADER_SIZE &&
            len2 >= DNS_HEADER_SIZE &&
            check_response(
                response1,
                (size_t)len1,
                0x8120,
                DNS_RCODE_NOERROR
            ) &&
            check_response(
                response2,
                (size_t)len2,
                0x8120,
                DNS_RCODE_NOERROR
            );
    }

    close(fd1);
    close(fd2);

    return test_result(success);
}

/* ============================================================
 * 12. HTTPS query for a name existing in a local zone
 * ============================================================ */

static int test_https_query_for_local_name(void)
{
    uint8_t query[DNS_QUERY_SIZE];

    build_query(query, 0x8121, 65, 1);

    int fd = create_udp_socket();

    if (fd < 0)
        return 0;

    uint8_t response[DNS_MAX_SIZE];
    size_t response_len = 0;

    int success = send_query_and_receive(
        fd,
        query,
        sizeof(query),
        response,
        &response_len
    );

    if (success) {
        uint16_t flags =
            ((uint16_t)response[2] << 8) | response[3];

        uint16_t answer_count =
            ((uint16_t)response[6] << 8) | response[7];

        success =
            check_response(
                response,
                response_len,
                0x8121,
                DNS_RCODE_NOERROR
            ) &&
            (flags & 0x0400) != 0 && /* AA */
            answer_count == 0;
    }

    close(fd);

    return test_result(success);
}

/* ============================================================
 * 13. ANY query for a local name
 * ============================================================ */

static int test_any_query_for_local_name(void)
{
    uint8_t query[DNS_QUERY_SIZE];

    build_query(query, 0x8122, 255, 1);

    int fd = create_udp_socket();

    if (fd < 0)
        return 0;

    uint8_t response[DNS_MAX_SIZE];
    size_t response_len = 0;

    int success = send_query_and_receive(
        fd,
        query,
        sizeof(query),
        response,
        &response_len
    );

    if (success) {
        uint16_t answer_count =
            ((uint16_t)response[6] << 8) | response[7];

        success =
            check_response(
                response,
                response_len,
                0x8122,
                DNS_RCODE_NOERROR
            ) &&
            answer_count >= 1;
    }

    close(fd);

    return test_result(success);
}

/* ============================================================
 * Registration
 * ============================================================ */

void register_misc_tests(void)
{
    register_test(
        "MISC zero-length UDP packet",
        test_zero_length_udp_packet
    );

    register_test(
        "MISC short UDP packet is dropped",
        test_short_udp_packet
    );

    register_test(
        "MISC QR packet is dropped",
        test_qr_packet_is_dropped
    );

    register_test(
        "MISC QDCOUNT zero returns FORMERR",
        test_zero_question_count
    );

    register_test(
        "MISC unsupported OPCODE returns NOTIMP",
        test_unsupported_opcode
    );

    register_test(
        "MISC multiple questions return FORMERR",
        test_multiple_questions
    );

    register_test(
        "MISC label longer than 63 bytes returns FORMERR",
        test_label_too_long
    );

    register_test(
        "MISC unsupported QCLASS returns NOTIMP",
        test_unsupported_qclass
    );

    register_test(
        "MISC AXFR returns REFUSED",
        test_axfr_refused
    );

    register_test(
        "MISC EDNS OPT is echoed",
        test_edns_opt_echo
    );

    register_test(
        "MISC same DNS ID from two clients",
        test_same_id_from_two_clients
    );

    register_test(
        "MISC HTTPS query for local name",
        test_https_query_for_local_name
    );

    register_test(
        "MISC ANY query for local name",
        test_any_query_for_local_name
    );
}