#ifndef SERVER_H
#define SERVER_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/socket.h>

typedef struct udp_server udp_server;

// Creates UDP sockets and binds them to the requested address and port
// If address is NULL, creates IPv4 and IPv6 sockets
udp_server *udp_server_create(const char *address, unsigned int port);

// Returns the number of UDP sockets
size_t udp_server_socket_count(const udp_server *server);

// Returns the file descriptor of a socket
int udp_server_get_fd(const udp_server *server, size_t index);

// Receives one UDP packet
// Returns received bytes or -1 on error
ssize_t udp_server_receive(
    udp_server *server,
    size_t socket_index,
    uint8_t *buffer,
    size_t buffer_size,
    struct sockaddr_storage *client_address,
    socklen_t *client_address_len
);

// Sends a UDP response using the socket that received the query
ssize_t udp_server_send(
    udp_server *server,
    size_t socket_index,
    const uint8_t *data,
    size_t data_len,
    const struct sockaddr_storage *client_address,
    socklen_t client_address_len
);

// Closes all sockets and frees the server
void udp_server_destroy(udp_server *server);


typedef struct tcp_server tcp_server;

// Creates TCP listening sockets on the requested address and port
// If address is NULL, creates IPv4 and IPv6 listeners
tcp_server *tcp_server_create(const char *address, unsigned int port);

// Returns the number of TCP listening sockets
size_t tcp_server_socket_count(const tcp_server *server);

// Returns the file descriptor of a listening socket
int tcp_server_get_fd(const tcp_server *server, size_t index);

// Accepts one incoming connection, returns a non-blocking client socket or -1 on error
int tcp_server_accept(tcp_server *server, size_t socket_index);

// Closes all listening sockets and frees the server
void tcp_server_destroy(tcp_server *server);

#endif