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
#define TEST_TIMEOUT_MS 3000

#define DNS_QUERY_SIZE 30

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

static void build_dns_query(uint8_t *query, uint16_t id)
{
    memset(query, 0, DNS_QUERY_SIZE);

    query[0] = (uint8_t)(id >> 8);
    query[1] = (uint8_t)(id & 0xff);

    query[2] = 0x01; /* RD */
    query[5] = 0x01; /* QDCOUNT */

    size_t pos = 12;

    /* www.test.local. */
    query[pos++] = 3;
    memcpy(query + pos, "www", 3);
    pos += 3;

    query[pos++] = 4;
    memcpy(query + pos, "test", 4);
    pos += 4;

    query[pos++] = 5;
    memcpy(query + pos, "local", 5);
    pos += 5;

    query[pos++] = 0;

    /* QTYPE = A */
    query[pos++] = 0;
    query[pos++] = 1;

    /* QCLASS = IN */
    query[pos++] = 0;
    query[pos++] = 1;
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

static int send_all(int fd, const uint8_t *data, size_t length)
{
    size_t sent = 0;

    while (sent < length)
    {
        ssize_t result = send(
            fd,
            data + sent,
            length - sent,
            0
        );

        if (result < 0)
        {
            if (errno == EINTR)
                continue;

            return 0;
        }

        if (result == 0)
            return 0;

        sent += (size_t)result;
    }

    return 1;
}

static int receive_all(int fd, uint8_t *data, size_t length)
{
    size_t received = 0;

    while (received < length)
    {
        if (!wait_for_socket(fd, POLLIN, TEST_TIMEOUT_MS))
            return 0;

        ssize_t result = recv(
            fd,
            data + received,
            length - received,
            0
        );

        if (result < 0)
        {
            if (errno == EINTR)
                continue;

            return 0;
        }

        if (result == 0)
            return 0;

        received += (size_t)result;
    }

    return 1;
}

static int connect_tcp(void)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    if (fd < 0)
        return -1;

    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));

    address.sin_family = AF_INET;
    address.sin_port = htons(get_test_port());
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) < 0)
    {
        close(fd);
        return -1;
    }

    return fd;
}

static int send_valid_tcp_query(int fd, uint16_t id)
{
    uint8_t query[DNS_QUERY_SIZE];
    uint8_t prefix[2];

    build_dns_query(query, id);

    prefix[0] = 0;
    prefix[1] = DNS_QUERY_SIZE;

    if (!send_all(fd, prefix, sizeof(prefix)))
        return 0;

    if (!send_all(fd, query, sizeof(query)))
        return 0;

    uint8_t response_prefix[2];

    if (!receive_all(fd, response_prefix, sizeof(response_prefix)))
        return 0;

    size_t response_length =
        ((size_t)response_prefix[0] << 8) |
        response_prefix[1];

    if (response_length < 12 || response_length > 65535)
        return 0;

    uint8_t *response = malloc(response_length);

    if (response == NULL)
        return 0;

    int success = receive_all(fd, response, response_length);

    if (success)
    {
        uint16_t response_id =
            ((uint16_t)response[0] << 8) | response[1];

        uint16_t flags =
            ((uint16_t)response[2] << 8) | response[3];

        uint8_t rcode = (uint8_t)(flags & 0x0f);

        success =
            response_id == id &&
            (flags & 0x8000) != 0 && /* QR */
            rcode == 0;
    }

    free(response);
    return success;
}

static void short_delay(void)
{
    struct timespec delay = {
        .tv_sec = 0,
        .tv_nsec = 150000000
    };

    nanosleep(&delay, NULL);
}

/*
 * A client sends only the first byte of the TCP length prefix.
 * A second client must still receive a valid response.
 */
static int test_incomplete_prefix_does_not_block_other_client(void)
{
    int slow_fd = connect_tcp();

    if (slow_fd < 0)
        return 0;

    uint8_t first_prefix_byte = 0;

    if (!send_all(slow_fd, &first_prefix_byte, 1))
    {
        close(slow_fd);
        return 0;
    }

    short_delay();

    int client_fd = connect_tcp();

    if (client_fd < 0)
    {
        close(slow_fd);
        return 0;
    }

    int success = send_valid_tcp_query(client_fd, 0x7101);

    close(client_fd);
    close(slow_fd);

    return success;
}

/*
 * A client sends a complete length prefix but only part of the DNS message.
 * A second client must still receive a valid response.
 */
static int test_incomplete_dns_message_does_not_block_other_client(void)
{
    int slow_fd = connect_tcp();

    if (slow_fd < 0)
        return 0;

    uint8_t query[DNS_QUERY_SIZE];
    uint8_t prefix[2] = {
        0,
        DNS_QUERY_SIZE
    };

    build_dns_query(query, 0x7102);

    if (!send_all(slow_fd, prefix, sizeof(prefix)) ||
        !send_all(slow_fd, query, 5))
    {
        close(slow_fd);
        return 0;
    }

    short_delay();

    int client_fd = connect_tcp();

    if (client_fd < 0)
    {
        close(slow_fd);
        return 0;
    }

    int success = send_valid_tcp_query(client_fd, 0x7103);

    close(client_fd);
    close(slow_fd);

    return success;
}

/*
 * A client disconnects after sending only one byte of the length prefix.
 * The server must continue processing new connections.
 */
static int test_disconnect_during_prefix(void)
{
    int fd = connect_tcp();

    if (fd < 0)
        return 0;

    uint8_t byte = 0;

    int success = send_all(fd, &byte, 1);

    close(fd);

    if (!success)
        return 0;

    short_delay();

    int client_fd = connect_tcp();

    if (client_fd < 0)
        return 0;

    success = send_valid_tcp_query(client_fd, 0x7104);

    close(client_fd);

    return success;
}

/*
 * A client disconnects after sending a complete length prefix
 * and only part of the DNS message.
 * The server must continue processing new connections.
 */
static int test_disconnect_during_dns_message(void)
{
    int fd = connect_tcp();

    if (fd < 0)
        return 0;

    uint8_t query[DNS_QUERY_SIZE];
    uint8_t prefix[2] = {
        0,
        DNS_QUERY_SIZE
    };

    build_dns_query(query, 0x7105);

    int success =
        send_all(fd, prefix, sizeof(prefix)) &&
        send_all(fd, query, 8);

    close(fd);

    if (!success)
        return 0;

    short_delay();

    int client_fd = connect_tcp();

    if (client_fd < 0)
        return 0;

    success = send_valid_tcp_query(client_fd, 0x7106);

    close(client_fd);

    return success;
}

void register_robustness_tests(void)
{
    register_test(
        "TCP incomplete prefix does not block other clients",
        test_incomplete_prefix_does_not_block_other_client
    );

    register_test(
        "TCP incomplete DNS message does not block other clients",
        test_incomplete_dns_message_does_not_block_other_client
    );

    register_test(
        "TCP disconnect during length prefix",
        test_disconnect_during_prefix
    );

    register_test(
        "TCP disconnect during DNS message",
        test_disconnect_during_dns_message
    );
}