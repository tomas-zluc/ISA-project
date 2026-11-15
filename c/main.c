#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <signal.h>
#include <poll.h>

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

typedef struct app_state {
    udp_server *server;
    doh_client *doh;
    zone_database zones;
    blocklist_database blocklist;
} app_state;

typedef struct pending_query {
    app_state *app;

    size_t socket_index;

    struct sockaddr_storage client_address;
    socklen_t client_address_len;

    uint8_t *query;
    size_t query_len;

    dns_message message;
} pending_query;

static volatile sig_atomic_t running = 1;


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

    send_udp_response(
        app,
        socket_index,
        client_address,
        client_address_len,
        response,
        response_len
    );
}


// Sends SERVFAIL for a pending query
static void send_servfail(pending_query *pending){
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


// Releases a pending query
static void free_pending_query(pending_query *pending){
    if (pending == NULL) {
        return;
    }

    free(pending->query);
    dns_free_message(&pending->message);
    free(pending);
}


// Called when an asynchronous DoH request finishes.
static void doh_response_received(void *userdata, int success, const uint8_t *response, size_t response_len){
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

        ssize_t received = udp_server_receive(
            app->server,
            socket_index,
            buffer,
            sizeof(buffer),
            &client_address,
            &client_address_len
        );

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


// Main UDP event loop.
static void run_server(app_state *app){
    size_t socket_count = udp_server_socket_count(app->server);

    struct pollfd poll_fds[2];

    for (size_t i = 0; i < socket_count; i++) {
        poll_fds[i].fd = udp_server_get_fd(app->server, i);
        poll_fds[i].events = POLLIN;
        poll_fds[i].revents = 0;
    }

    while (running) {
        int result = poll(poll_fds, (nfds_t)socket_count, EVENT_LOOP_TIMEOUT_MS);

        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }

            fprintf(stderr, "ERROR: poll() failed: %s\n", strerror(errno));
            break;
        }

        if (result > 0) {
            for (size_t i = 0; i < socket_count; i++) {
                if (poll_fds[i].revents & POLLIN) {
                    process_udp_socket(app, i);
                }
            }
        }

        // Progress asynchronous DoH requests without blocking UDP handling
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
                    fprintf(stderr, "Listening on UDP port %u\n", args.port);

                    signal(SIGINT, handle_signal);
                    signal(SIGTERM, handle_signal);
                    run_server(&app);
                    exit_code = 0;
                }
            }
        }
    }

    // Cleanup
    doh_client_destroy(app.doh);
    udp_server_destroy(app.server);

    blocklist_database_free(&app.blocklist);
    zone_database_free(&app.zones);

    free_args(&args);

    return exit_code;
}