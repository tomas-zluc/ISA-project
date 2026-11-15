#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <signal.h>
#include <poll.h>
#include <unistd.h>

#include "args.h"
#include "dns.h"
#include "doh.h"
#include "server.h"
#include "resolver.h"
#include "zones.h"
#include "blocklist.h"

#define MAX_DNS_MESSAGE_SIZE 65535
#define MAX_PENDING_REQUESTS 64
#define EVENT_LOOP_TIMEOUT_MS 10
#define MAX_TCP_CLIENTS 128

typedef struct tcp_client {
    int fd;

    // Two-byte DNS-over-TCP length prefix
    uint8_t length_buffer[2];
    size_t length_received;

    // DNS message
    uint8_t *message;
    size_t message_len;
    size_t message_received;

    // Pending TCP response
    uint8_t *response;
    size_t response_len;
    size_t response_sent;

    struct tcp_client *next;

    size_t pending_requests;
    int closed;
    int busy;
} tcp_client;

typedef struct app_state {
    udp_server *server;
    tcp_server *tcp;
    doh_client *doh;
    tcp_client *tcp_clients;
    zone_database zones;
    blocklist_database blocklist;
} app_state;

typedef struct pending_query {
    app_state *app;

    size_t socket_index;

    struct sockaddr_storage client_address;
    socklen_t client_address_len;

    tcp_client *tcp_client;

    uint8_t *query;
    size_t query_len;

    dns_message message;
} pending_query;

static volatile sig_atomic_t running = 1;

static void finish_tcp_request(tcp_client *client);

static int queue_tcp_dns_response(
    tcp_client *client,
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

// Handles SIGINT and SIGTERM
static void handle_signal(int signal_number){
    (void)signal_number;
    running = 0;
}

// Sends a DNS packet to the original client
static void send_udp_response(
    app_state *app,
    size_t socket_index,
    const struct sockaddr_storage *client_address,
    socklen_t client_address_len,
    const uint8_t *response,
    size_t response_len
)
{
    if (response == NULL || response_len == 0) {
        return;
    }

    udp_server_send(app->server, socket_index, response, response_len, client_address, client_address_len); 
}

// Builds and sends a DNS response
static void build_and_send_response(
    app_state *app,
    size_t socket_index,
    const struct sockaddr_storage *client_address,
    socklen_t client_address_len,
    const uint8_t *query,
    size_t query_len,
    const dns_message *message,
    uint8_t rcode,
    int authoritative,
    const dns_rr *answers,
    size_t answer_count,
    const dns_rr *authority,
    size_t authority_count
)
{
    uint8_t response[MAX_DNS_MESSAGE_SIZE];
    size_t response_len = 0;

    if (dns_build_response(
        response,
        sizeof(response),
        &response_len,
        query,
        query_len,
        message,
        rcode,
        authoritative,
        answers,
        answer_count,
        authority,
        authority_count
    ) != 0) {
        return;
    }

    int truncate_result = dns_truncate_response(
        response,
        sizeof(response),
        &response_len,
        message,
        query,
        query_len
    );

    if (truncate_result < 0) {
        return;
    }

    send_udp_response(app, socket_index, client_address, client_address_len, response, response_len);
}

// Releases a pending query
static void free_pending_query(pending_query *pending) {
    if (pending == NULL) {
        return;
    }

    free(pending->query);
    dns_free_message(&pending->message);

    if (pending->tcp_client != NULL) {
        finish_tcp_request(pending->tcp_client);
    }

    free(pending);
}

// Sends SERVFAIL for a pending query
static void send_servfail(pending_query *pending) {
    if (pending->tcp_client != NULL) {
        if (!pending->tcp_client->closed) {
            if (queue_tcp_dns_response(
                pending->tcp_client,
                pending->query,
                pending->query_len,
                &pending->message,
                DNS_RCODE_SERVFAIL,
                0,
                NULL,
                0,
                NULL,
                0
            ) != 0) {
                pending->tcp_client->busy = 0;
            }
        }

        return;
    }

    build_and_send_response(
        pending->app,
        pending->socket_index,
        &pending->client_address,
        pending->client_address_len,
        pending->query,
        pending->query_len,
        &pending->message,
        DNS_RCODE_SERVFAIL,
        0,
        NULL,
        0,
        NULL,
        0
    );
}

// Prepares a DNS-over-TCP response
static int queue_tcp_response(tcp_client *client, const uint8_t *response, size_t response_len) {
    if (response == NULL || response_len == 0 || response_len > MAX_DNS_MESSAGE_SIZE) {
        return -1;
    }

    uint8_t *buffer = malloc(response_len + 2);

    if (buffer == NULL) {
        return -1;
    }

    // Two-byte big-endian length prefix
    buffer[0] = (uint8_t)(response_len >> 8);
    buffer[1] = (uint8_t)(response_len & 0xFF);

    memcpy(buffer + 2, response, response_len);

    free(client->response);

    client->response = buffer;
    client->response_len = response_len + 2;
    client->response_sent = 0;

    return 0;
}


// Called when an asynchronous DoH request finishes
static void doh_response_received(void *userdata, int success, const uint8_t *response, size_t response_len) {
    pending_query *pending = userdata;

    if (pending == NULL) {
        return;
    }

    int valid = success && dns_validate_upstream_response(response, response_len, &pending->message);

    if (!valid) {
        send_servfail(pending);
        free_pending_query(pending);
        return;
    }

    // TCP response
    if (pending->tcp_client != NULL) {
        if (!pending->tcp_client->closed) {
            if (queue_tcp_response(pending->tcp_client, response, response_len) != 0) {
                pending->tcp_client->busy = 0;
            }
        }

        free_pending_query(pending);
        return;
    }

    // UDP response
    uint8_t response_buffer[MAX_DNS_MESSAGE_SIZE];

    memcpy(response_buffer, response, response_len);

    size_t final_response_len = response_len;

    int truncate_result = dns_truncate_response(
        response_buffer,
        sizeof(response_buffer),
        &final_response_len,
        &pending->message,
        pending->query,
        pending->query_len
    );

    if (truncate_result < 0) {
        send_servfail(pending);
    }
    else {
        send_udp_response(
            pending->app,
            pending->socket_index,
            &pending->client_address,
            pending->client_address_len,
            response_buffer,
            final_response_len
        );
    }

    free_pending_query(pending);
}


// Handles a DNS packet received over UDP
static void process_udp_query(
    app_state *app,
    size_t socket_index,
    const uint8_t *query,
    size_t query_len,
    const struct sockaddr_storage *client_address,
    socklen_t client_address_len
){
    dns_message message;

    dns_parse_result parse_result = dns_parse_message(query, query_len, &message);

    // Ignore packets that should not receive a response
    if (parse_result.status == DNS_PARSE_DROPPED) {
        dns_free_message(&message);
        return;
    }

    // Invalid DNS query
    if (parse_result.status == DNS_PARSE_INVALID) {
        build_and_send_response(
            app,
            socket_index,
            client_address,
            client_address_len,
            query,
            query_len,
            &message,
            parse_result.rcode,
            0,
            NULL,
            0,
            NULL,
            0
        );

        dns_free_message(&message);
        return;
    }

    // Resolve local zones and blocklist
    resolver_result result;

    if (resolver_resolve_with_blocklist(&app->zones, &app->blocklist, &message, &result) != 0) {
        build_and_send_response(
            app,
            socket_index,
            client_address,
            client_address_len,
            query,
            query_len,
            &message,
            DNS_RCODE_SERVFAIL,
            0,
            NULL,
            0,
            NULL,
            0
        );

        dns_free_message(&message);
        return;
    }

    // Local or blocked query
    if (result.status == RESOLVER_LOCAL || result.status == RESOLVER_BLOCKED) {
        build_and_send_response(
            app,
            socket_index,
            client_address,
            client_address_len,
            query,
            query_len,
            &message,
            result.rcode,
            result.authoritative,
            result.answers,
            result.answer_count,
            result.authority,
            result.authority_count
        );

        resolver_result_free(&result);
        dns_free_message(&message);
        return;
    }

    // Forward the query to the DoH server
    if (result.status != RESOLVER_FORWARD) {
        resolver_result_free(&result);
        dns_free_message(&message);
        return;
    }

    resolver_result_free(&result);

    // Do not exceed the maximum number of outstanding requests.
    if (doh_client_pending_count(app->doh) >= MAX_PENDING_REQUESTS) {
        build_and_send_response(
            app,
            socket_index,
            client_address,
            client_address_len,
            query,
            query_len,
            &message,
            DNS_RCODE_SERVFAIL,
            0,
            NULL,
            0,
            NULL,
            0
        );

        dns_free_message(&message);
        return;
    }

    pending_query *pending = calloc(1, sizeof(pending_query));

    if (pending == NULL) {
        build_and_send_response(
            app,
            socket_index,
            client_address,
            client_address_len,
            query,
            query_len,
            &message,
            DNS_RCODE_SERVFAIL,
            0,
            NULL,
            0,
            NULL,
            0
        );

        dns_free_message(&message);
        return;
    }

    pending->query = malloc(query_len);

    if (pending->query == NULL) {
        build_and_send_response(
            app,
            socket_index,
            client_address,
            client_address_len,
            query,
            query_len,
            &message,
            DNS_RCODE_SERVFAIL,
            0,
            NULL,
            0,
            NULL,
            0
        );

        free(pending);
        dns_free_message(&message);
        return;
    }

    memcpy(pending->query, query, query_len);

    pending->query_len = query_len;
    pending->app = app;
    pending->socket_index = socket_index;

    memcpy(&pending->client_address, client_address, sizeof(*client_address));

    pending->client_address_len = client_address_len;

    // Transfer ownership of the parsed DNS message
    pending->message = message;
    memset(&message, 0, sizeof(message));

    if (doh_client_submit(app->doh, pending->query, pending->query_len, doh_response_received, pending) != 0) {
        send_servfail(pending);
        free_pending_query(pending);
    }
}


// Receives and processes all currently available UDP packets
static void process_udp_socket(app_state *app, size_t socket_index){
    uint8_t buffer[MAX_DNS_MESSAGE_SIZE];

    while (running) {
        struct sockaddr_storage client_address;
        socklen_t client_address_len;

        ssize_t received = udp_server_receive(app->server, socket_index, buffer, sizeof(buffer), &client_address, &client_address_len);

        if (received < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }

            if (errno == EINTR) {
                continue;
            }

            break;
        }

        process_udp_query(app, socket_index, buffer, (size_t)received, &client_address, client_address_len);
    }
}

// Adds a new TCP client to the list
static void add_tcp_client(app_state *app, int client_fd) {
    tcp_client *client = calloc(1, sizeof(tcp_client));

    if (client == NULL) {
        close(client_fd);
        return;
    }

    client->fd = client_fd;
    client->next = app->tcp_clients;
    app->tcp_clients = client;
}

// Returns the number of currently connected TCP clients
static size_t count_tcp_clients(const app_state *app) {
    size_t count = 0;
    const tcp_client *client = app->tcp_clients;

    while (client != NULL) {
        count++;
        client = client->next;
    }

    return count;
}

// Accepts all currently pending TCP connections
static void process_tcp_listener(app_state *app, size_t socket_index) {
    while (running) {
        int client_fd = tcp_server_accept(app->tcp, socket_index);

        if (client_fd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }

            if (errno == EINTR) {
                continue;
            }

            fprintf(stderr, "WARNING: TCP accept failed: %s\n", strerror(errno));
            break;
        }

        if (count_tcp_clients(app) >= MAX_TCP_CLIENTS) {
            close(client_fd);
            continue;
        }

        add_tcp_client(app, client_fd);
    }
}

// Reads one DNS-over-TCP message from a client
static int read_tcp_message(tcp_client *client) {
    // Read the two-byte length prefix
    while (client->length_received < 2) {
        ssize_t received = recv(client->fd, client->length_buffer + client->length_received, 2 - client->length_received, 0);

        if (received == 0) {
            return -1;
        }

        if (received < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return 0;
            }

            if (errno == EINTR) {
                continue;
            }

            return -1;
        }

        client->length_received += (size_t)received;
    }

    // Allocate the DNS message buffer
    if (client->message == NULL) {
        client->message_len = ((size_t)client->length_buffer[0] << 8) | client->length_buffer[1];

        if (client->message_len == 0) {
            return -1;
        }

        client->message = malloc(client->message_len);

        if (client->message == NULL) {
            return -1;
        }
    }

    // Read the DNS message
    while (client->message_received < client->message_len) {
        ssize_t received = recv(client->fd, client->message + client->message_received, client->message_len - client->message_received, 0);

        if (received == 0) {
            return -1;
        }

        if (received < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return 0;
            }

            if (errno == EINTR) {
                continue;
            }

            return -1;
        }

        client->message_received += (size_t)received;
    }

    // A complete DNS message is now available
    return 1;
}

// Builds a DNS response and queues it for TCP delivery
static int queue_tcp_dns_response(
    tcp_client *client,
    const uint8_t *query,
    size_t query_len,
    const dns_message *message,
    uint8_t rcode,
    int authoritative,
    const dns_rr *answers,
    size_t answer_count,
    const dns_rr *authority,
    size_t authority_count
) {
    uint8_t response[MAX_DNS_MESSAGE_SIZE];
    size_t response_len = 0;

    if (dns_build_response(
        response,
        sizeof(response),
        &response_len,
        query,
        query_len,
        message,
        rcode,
        authoritative,
        answers,
        answer_count,
        authority,
        authority_count
    ) != 0) {
        return -1;
    }

    return queue_tcp_response(client, response, response_len);
}

// Handles a DNS packet received over TCP
static void process_tcp_query(
    app_state *app,
    tcp_client *client,
    const uint8_t *query,
    size_t query_len
) {
    dns_message message;

    dns_parse_result parse_result = dns_parse_message(query, query_len, &message);

    // Ignore packets that should not receive a response
    if (parse_result.status == DNS_PARSE_DROPPED) {
        dns_free_message(&message);
        return;
    }

    // Invalid DNS query
    if (parse_result.status == DNS_PARSE_INVALID) {
        queue_tcp_dns_response(
            client,
            query,
            query_len,
            &message,
            parse_result.rcode,
            0,
            NULL,
            0,
            NULL,
            0
        );

        client->busy = (client->response != NULL);

        dns_free_message(&message);
        return;
    }

    // Resolve local zones and blocklist
    resolver_result result;

    if (resolver_resolve_with_blocklist(&app->zones, &app->blocklist, &message, &result) != 0) {
        queue_tcp_dns_response(client, query, query_len, &message, DNS_RCODE_SERVFAIL, 0, NULL, 0, NULL, 0);

        client->busy = (client->response != NULL);
        dns_free_message(&message);
        return;
    }

    // Local or blocked query
    if (result.status == RESOLVER_LOCAL || result.status == RESOLVER_BLOCKED) {
        queue_tcp_dns_response(
            client,
            query,
            query_len,
            &message,
            result.rcode,
            result.authoritative,
            result.answers,
            result.answer_count,
            result.authority,
            result.authority_count
        );

        client->busy = (client->response != NULL);

        resolver_result_free(&result);
        dns_free_message(&message);
        return;
    }

    int should_forward = (result.status == RESOLVER_FORWARD);

    resolver_result_free(&result);

    // Unexpected resolver result
    if (!should_forward) {
        queue_tcp_dns_response(client, query, query_len, &message, DNS_RCODE_SERVFAIL, 0, NULL, 0, NULL, 0);

        client->busy = (client->response != NULL);

        dns_free_message(&message);
        return;
    }

    // Do not exceed the maximum number of outstanding requests 
    if (doh_client_pending_count(app->doh) >= MAX_PENDING_REQUESTS) {
        queue_tcp_dns_response(client, query, query_len, &message, DNS_RCODE_SERVFAIL, 0, NULL, 0, NULL, 0);

        client->busy = (client->response != NULL);
        dns_free_message(&message);
        return;
    }

    // Allocate a pending query
    pending_query *pending = calloc(1, sizeof(pending_query));

    if (pending == NULL) {
        queue_tcp_dns_response(client, query, query_len, &message, DNS_RCODE_SERVFAIL, 0, NULL, 0, NULL, 0);

        client->busy = (client->response != NULL);
        dns_free_message(&message);
        return;
    }

    pending->query = malloc(query_len);

    if (pending->query == NULL) {
        free(pending);

        queue_tcp_dns_response(client, query, query_len, &message, DNS_RCODE_SERVFAIL, 0, NULL, 0, NULL, 0);

        client->busy = (client->response != NULL);
        dns_free_message(&message);
        return;
    }

    memcpy(pending->query, query, query_len);

    pending->query_len = query_len;
    pending->app = app;
    pending->tcp_client = client;

    // Transfer ownership of the parsed DNS message
    pending->message = message;
    memset(&message, 0, sizeof(message));

    // Keep the TCP client alive until the DoH request finishes
    client->pending_requests++;
    client->busy = 1;

    if (doh_client_submit(app->doh, pending->query, pending->query_len, doh_response_received, pending) != 0) {
        send_servfail(pending);
        free_pending_query(pending);
    }
}

// Sends as much of the pending TCP response as possible
static int write_tcp_response(tcp_client *client) {
    while (client->response_sent < client->response_len) {
        ssize_t sent = send(client->fd, client->response + client->response_sent, client->response_len - client->response_sent, 0 );

        if (sent > 0) {
            client->response_sent += (size_t)sent;
            continue;
        }

        if (sent < 0 && errno == EINTR) {
            continue;
        }

        if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return 0;
        }

        return -1;
    }

    free(client->response);
    client->response = NULL;
    client->response_len = 0;
    client->response_sent = 0;

    return 1;
}

// Removes a TCP client from the list
static void remove_tcp_client(app_state *app, tcp_client *client) {
    tcp_client **current = &app->tcp_clients;

    while (*current != NULL) {
        if (*current == client) {
            *current = client->next;

            client->closed = 1;

            close(client->fd);
            client->fd = -1;

            free(client->message);
            client->message = NULL;

            free(client->response);
            client->response = NULL;

            if (client->pending_requests == 0) {
                free(client);
            }

            return;
        }

        current = &(*current)->next;
    }
}

static void finish_tcp_request(tcp_client *client) {
    if (client == NULL) {
        return;
    }

    if (client->pending_requests > 0) {
        client->pending_requests--;
    }

    if (client->closed && client->pending_requests == 0) {
        free(client);
    }
}

// Main UDP and TCP event loop
static void run_server(app_state *app) {
    size_t udp_count = udp_server_socket_count(app->server);
    size_t tcp_count = tcp_server_socket_count(app->tcp);

    struct pollfd poll_fds[4 + MAX_TCP_CLIENTS];
    tcp_client *client_map[MAX_TCP_CLIENTS];

    while (running) {
        size_t poll_count = 0;
        size_t client_count = 0;

        // Register UDP sockets
        for (size_t i = 0; i < udp_count; i++) {
            poll_fds[poll_count].fd = udp_server_get_fd(app->server, i);
            poll_fds[poll_count].events = POLLIN;
            poll_fds[poll_count].revents = 0;
            poll_count++;
        }

        // Register TCP listening sockets
        for (size_t i = 0; i < tcp_count; i++) {
            poll_fds[poll_count].fd = tcp_server_get_fd(app->tcp, i);
            poll_fds[poll_count].events = POLLIN;
            poll_fds[poll_count].revents = 0;
            poll_count++;
        }

        // Register connected TCP clients
        tcp_client *client = app->tcp_clients;

        while (client != NULL && client_count < MAX_TCP_CLIENTS) {
            poll_fds[poll_count].fd = client->fd;
            poll_fds[poll_count].events = 0;

            if (!client->busy && client->response == NULL) {
                poll_fds[poll_count].events |= POLLIN;
            }

            if (client->response != NULL) {
                poll_fds[poll_count].events |= POLLOUT;
            }
            poll_fds[poll_count].revents = 0;

            client_map[client_count] = client;

            poll_count++;
            client_count++;

            client = client->next;
        }

        int result = poll(poll_fds, (nfds_t )poll_count, EVENT_LOOP_TIMEOUT_MS);

        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }

            fprintf(stderr, "ERROR: poll() failed: %s\n", strerror(errno));
            break;
        }

        if (result > 0) {
            // Process UDP packets
            for (size_t i = 0; i < udp_count; i++) {
                if (poll_fds[i].revents & POLLIN) {
                    process_udp_socket(app, i);
                }
            }

            // Accept TCP connections
            for (size_t i = 0; i < tcp_count; i++) {
                size_t index = udp_count + i;

                if (poll_fds[index].revents & POLLIN) {
                    process_tcp_listener(app, i);
                }
            }

            // Process connected TCP clients
            size_t client_start = udp_count + tcp_count;

            for (size_t i = 0; i < client_count; i++) {
                short events = poll_fds[client_start + i].revents;

                // Remove clients with invalid sockets or connection errors
                if (events & (POLLERR | POLLHUP | POLLNVAL)) {
                    remove_tcp_client(app, client_map[i]);
                    continue;
                }

                if (events & POLLOUT) {
                    int write_result = write_tcp_response(client_map[i]);

                    if (write_result < 0) {
                        remove_tcp_client(app, client_map[i]);
                        continue;
                    }

                    if (write_result == 1) {
                        client_map[i]->busy = 0;
                    }
                }

                if (events & POLLIN) {
                    int read_result = read_tcp_message(client_map[i]);

                    if (read_result < 0) {
                        remove_tcp_client(app, client_map[i]);
                    }
                    else if (read_result == 1) {
                        process_tcp_query(app, client_map[i], client_map[i]->message, client_map[i]->message_len);

                        free(client_map[i]->message);
                        client_map[i]->message = NULL;
                        client_map[i]->message_len = 0;
                        client_map[i]->message_received = 0;
                        client_map[i]->length_received = 0;
                        memset(client_map[i]->length_buffer, 0, sizeof(client_map[i]->length_buffer));
                    }
                }
            }
        }

        // Progress asynchronous DoH requests
        if (doh_client_poll(app->doh, 0) != 0) {
            fprintf(stderr, "ERROR: DoH processing failed.\n");
            break;
        }
    }
}


int main(int argc, char **argv){
    args_struct args;

    if (parse_args(argc, argv, &args) != 0) {
        free_args(&args);
        return 1;
    }

    if (args.help) {
        print_help();
        free_args(&args);
        return 0;
    }

    int exit_code = 1;

    app_state app;
    memset(&app, 0, sizeof(app));

    zone_database_init(&app.zones);
    blocklist_database_init(&app.blocklist);

    // Load DNS zone files
    zone_error zone_load_error;

    if (zone_database_load_files(
        &app.zones,
        (const char *const *)args.zone_files,
        (size_t)args.zone_files_count,
        &zone_load_error
    ) != 0) {
        fprintf(
            stderr,
            "ERROR: Zone file %s, line %zu: %s\n",
            zone_load_error.filename != NULL ? zone_load_error.filename : "(unknown)",
            zone_load_error.line,
            zone_load_error.message
        );
    }
    else {
        // Load blocklist files
        blocklist_error blocklist_load_error;

        if (blocklist_database_load_files(
            &app.blocklist,
            (const char *const *)args.blocklist_files,
            (size_t)args.blocklist_files_count,
            &blocklist_load_error
        ) != 0) {
            fprintf(
                stderr,
                "ERROR: Blocklist file %s, line %zu: %s\n",
                blocklist_load_error.filename != NULL ? blocklist_load_error.filename : "(unknown)",
                blocklist_load_error.line,
                blocklist_load_error.message
            );
        }
        else {
            // Initialize the DoH client
            app.doh = doh_client_create(args.doh_url, args.timeout, args.insecure);

            if (app.doh == NULL) {
                fprintf(stderr, "ERROR: Failed to initialize DoH client.\n");
            }
            else {
                // Initialize UDP sockets
                app.server = udp_server_create(args.address, args.port);

                if (app.server == NULL) {
                    fprintf(stderr, "ERROR: Failed to create UDP server: %s\n", strerror(errno));
                }
                else {
                    // Initialize TCP listeners
                    app.tcp = tcp_server_create(args.address, args.port);

                    if (app.tcp == NULL) {
                        fprintf(stderr, "ERROR: Failed to create TCP server: %s\n", strerror(errno));
                    }
                    else {
                        fprintf(stderr, "Listening on UDP and TCP port %u\n", args.port);

                        signal(SIGINT, handle_signal);
                        signal(SIGTERM, handle_signal);
                        signal(SIGPIPE, SIG_IGN);

                        run_server(&app);
                        exit_code = 0;
                    }
                }
            }
        }
    }

    while (app.tcp_clients != NULL) {
    remove_tcp_client(&app, app.tcp_clients);
}

    // Cleanup
    doh_client_destroy(app.doh);
    tcp_server_destroy(app.tcp);
    udp_server_destroy(app.server);

    blocklist_database_free(&app.blocklist);
    zone_database_free(&app.zones);

    free_args(&args);

    return exit_code;
}