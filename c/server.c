#include "server.h"

#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#define MAX_UDP_SOCKETS 2
#define MAX_TCP_SOCKETS 2

struct udp_server {
    int sockets[MAX_UDP_SOCKETS];
    size_t socket_count;
};

struct tcp_server {
    int sockets[MAX_TCP_SOCKETS];
    size_t socket_count;
};

// Sets a socket to non-blocking mode
static int set_nonblocking(int fd){
    int flags = fcntl(fd, F_GETFL, 0);

    if (flags == -1){
        return -1;
    }

    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1){
        return -1;
    }

    return 0;
}


static int create_tcp_listener(const char *address, unsigned int port, int family) {
    int fd = socket(family, SOCK_STREAM, 0);

    if (fd == -1) {
        return -1;
    }

    int reuse = 1;

    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) == -1) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }

    if (set_nonblocking(fd) == -1) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }

    if (family == AF_INET) {
        struct sockaddr_in ipv4;
        memset(&ipv4, 0, sizeof(ipv4));

        ipv4.sin_family = AF_INET;
        ipv4.sin_port = htons((uint16_t)port);

        if (address == NULL) {
            ipv4.sin_addr.s_addr = htonl(INADDR_ANY);
        } else if (inet_pton(AF_INET, address, &ipv4.sin_addr) != 1) {
            close(fd);
            errno = EINVAL;
            return -1;
        }

        if (bind(fd, (struct sockaddr *)&ipv4, sizeof(ipv4)) == -1) {
            int saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -1;
        }
    }
    else if (family == AF_INET6) {
        int ipv6_only = 1;

        if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &ipv6_only, sizeof(ipv6_only)) == -1) {
            int saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -1;
        }

        struct sockaddr_in6 ipv6;
        memset(&ipv6, 0, sizeof(ipv6));

        ipv6.sin6_family = AF_INET6;
        ipv6.sin6_port = htons((uint16_t)port);

        if (address == NULL) {
            ipv6.sin6_addr = in6addr_any;
        } else if (inet_pton(AF_INET6, address, &ipv6.sin6_addr) != 1) {
            close(fd);
            errno = EINVAL;
            return -1;
        }

        if (bind(fd, (struct sockaddr *)&ipv6, sizeof(ipv6)) == -1) {
            int saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -1;
        }
    }
    else {
        close(fd);
        errno = EAFNOSUPPORT;
        return -1;
    }

    if (listen(fd, SOMAXCONN) == -1) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }

    return fd;
}

// Creates and binds an IPv4 UDP socket.
static int create_ipv4_socket(unsigned int port){
    int fd = socket(AF_INET, SOCK_DGRAM, 0);

    if (fd == -1){
        return -1;
    }

    if (set_nonblocking(fd) == -1) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }

    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));

    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)port);
    address.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) == -1) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }

    return fd;
}


// Creates and binds an IPv6 UDP socket.
static int create_ipv6_socket(unsigned int port){
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);

    if (fd == -1){
        return -1;
    }

    if (set_nonblocking(fd) == -1) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }

    // Use a separate IPv4 socket instead of a dual-stack socket
    int ipv6_only = 1;

    if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &ipv6_only, sizeof(ipv6_only)) == -1) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }

    struct sockaddr_in6 address;
    memset(&address, 0, sizeof(address));

    address.sin6_family = AF_INET6;
    address.sin6_port = htons((uint16_t)port);
    address.sin6_addr = in6addr_any;

    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) == -1) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }

    return fd;
}


// Creates a UDP socket for a specific IPv4 or IPv6 address.
static int create_address_socket(const char *address, unsigned int port, int family) {
    int fd = socket(family, SOCK_DGRAM, 0);

    if (fd == -1){
        return -1;
    }

    if (set_nonblocking(fd) == -1) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }

    if (family == AF_INET) {
        struct sockaddr_in ipv4_address;
        memset(&ipv4_address, 0, sizeof(ipv4_address));

        ipv4_address.sin_family = AF_INET;
        ipv4_address.sin_port = htons((uint16_t)port);

        if (inet_pton(AF_INET, address, &ipv4_address.sin_addr) != 1) {
            close(fd);
            errno = EINVAL;
            return -1;
        }

        if (bind(fd, (struct sockaddr *)&ipv4_address, sizeof(ipv4_address)) == -1) {
            int saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -1;
        }
    }
    else if (family == AF_INET6) {
        int ipv6_only = 1;

        if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &ipv6_only, sizeof(ipv6_only)) == -1) {
            int saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -1;
        }

        struct sockaddr_in6 ipv6_address;
        memset(&ipv6_address, 0, sizeof(ipv6_address));

        ipv6_address.sin6_family = AF_INET6;
        ipv6_address.sin6_port = htons((uint16_t)port);

        if (inet_pton(AF_INET6, address, &ipv6_address.sin6_addr) != 1) {
            close(fd);
            errno = EINVAL;
            return -1;
        }

        if (bind(fd, (struct sockaddr *)&ipv6_address, sizeof(ipv6_address)) == -1) {
            int saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -1;
        }
    }
    else {
        close(fd);
        errno = EAFNOSUPPORT;
        return -1;
    }

    return fd;
}


// Creates the UDP server
udp_server *udp_server_create(const char *address, unsigned int port ) {
    if (port < 1 || port > 65535) {
        errno = EINVAL;
        return NULL;
    }

    udp_server *server = calloc(1, sizeof(udp_server));

    if (server == NULL){
        return NULL;
    }

    server->sockets[0] = -1;
    server->sockets[1] = -1;

    // Bind both IPv4 and IPv6 when no address was specified.
    if (address == NULL) {
        server->sockets[0] = create_ipv4_socket(port);

        if (server->sockets[0] == -1) {
            udp_server_destroy(server);
            return NULL;
        }

        server->socket_count++;

        server->sockets[1] = create_ipv6_socket(port);

        if (server->sockets[1] == -1) {
            udp_server_destroy(server);
            return NULL;
        }

        server->socket_count++;

        return server;
    }

    // Try IPv4 first
    struct in_addr ipv4_address;

    if (inet_pton(AF_INET, address, &ipv4_address) == 1) {
        server->sockets[0] = create_address_socket(address, port, AF_INET); 
    }
    else {
        // Otherwise, try IPv6
        struct in6_addr ipv6_address;

        if (inet_pton(AF_INET6, address, &ipv6_address) == 1) {
            server->sockets[0] = create_address_socket(address, port, AF_INET6); 
        }
        else {
            errno = EINVAL;
        }
    }

    if (server->sockets[0] == -1) {
        udp_server_destroy(server);
        return NULL;
    }

    server->socket_count = 1;

    return server;
}


// Returns the number of sockets.
size_t udp_server_socket_count(const udp_server *server)
{
    if (server == NULL){
        return 0;
    }

    return server->socket_count;
}


// Returns a socket file descriptor.
int udp_server_get_fd(const udp_server *server, size_t index) {
    if (server == NULL || index >= server->socket_count){
        return -1;
    }

    return server->sockets[index];
}


// Receives a UDP packet
ssize_t udp_server_receive(
    udp_server *server,
    size_t socket_index,
    uint8_t *buffer,
    size_t buffer_size,
    struct sockaddr_storage *client_address,
    socklen_t *client_address_len
) {
    if (
        server == NULL ||
        socket_index >= server->socket_count ||
        buffer == NULL ||
        client_address == NULL ||
        client_address_len == NULL
    ) {
        errno = EINVAL;
        return -1;
    }

    *client_address_len = sizeof(*client_address);

    return recvfrom(server->sockets[socket_index], buffer, buffer_size, 0, (struct sockaddr *)client_address, client_address_len);
}


// Sends a UDP response to the original client
ssize_t udp_server_send(
    udp_server *server,
    size_t socket_index,
    const uint8_t *data,
    size_t data_len,
    const struct sockaddr_storage *client_address,
    socklen_t client_address_len
) {
    if (server == NULL || socket_index >= server->socket_count || data == NULL || client_address == NULL) {
        errno = EINVAL;
        return -1;
    }

    return sendto(server->sockets[socket_index], data, data_len, 0, (const struct sockaddr *)client_address, client_address_len);
}


// Closes all sockets and frees the server
void udp_server_destroy(udp_server *server){
    if (server == NULL){
        return;
    }

    for (size_t i = 0; i < MAX_UDP_SOCKETS; i++) {
        if (server->sockets[i] >= 0){
            close(server->sockets[i]);
        }
    }

    free(server);
}


tcp_server *tcp_server_create(const char *address, unsigned int port) {
    if (port < 1 || port > 65535) {
        errno = EINVAL;
        return NULL;
    }

    tcp_server *server = calloc(1, sizeof(tcp_server));

    if (server == NULL) {
        return NULL;
    }

    server->sockets[0] = -1;
    server->sockets[1] = -1;

    if (address == NULL) {
        server->sockets[0] = create_tcp_listener(NULL, port, AF_INET);

        if (server->sockets[0] == -1) {
            tcp_server_destroy(server);
            return NULL;
        }

        server->socket_count++;
        server->sockets[1] = create_tcp_listener(NULL, port, AF_INET6);

        if (server->sockets[1] == -1) {
            tcp_server_destroy(server);
            return NULL;
        }

        server->socket_count++;
        return server;
    }

    struct in_addr ipv4;
    struct in6_addr ipv6;

    if (inet_pton(AF_INET, address, &ipv4) == 1) {
        server->sockets[0] = create_tcp_listener(address, port, AF_INET);
    }
    else if (inet_pton(AF_INET6, address, &ipv6) == 1) {
        server->sockets[0] = create_tcp_listener(address, port, AF_INET6);
    }
    else {
        errno = EINVAL;
    }

    if (server->sockets[0] == -1) {
        tcp_server_destroy(server);
        return NULL;
    }

    server->socket_count = 1;
    return server;
}


size_t tcp_server_socket_count(const tcp_server *server) {
    if (server == NULL) {
        return 0;
    }

    return server->socket_count;
}


int tcp_server_get_fd(const tcp_server *server, size_t index) {
    if (server == NULL || index >= server->socket_count) {
        return -1;
    }

    return server->sockets[index];
}


int tcp_server_accept(tcp_server *server, size_t socket_index) {
    if (server == NULL || socket_index >= server->socket_count) {
        errno = EINVAL;
        return -1;
    }

    int client_fd = accept(server->sockets[socket_index], NULL, NULL);

    if (client_fd == -1) {
        return -1;
    }

    if (set_nonblocking(client_fd) == -1) {
        int saved_errno = errno;
        close(client_fd);
        errno = saved_errno;
        return -1;
    }

    return client_fd;
}


void tcp_server_destroy(tcp_server *server) {
    if (server == NULL) {
        return;
    }

    for (size_t i = 0; i < MAX_TCP_SOCKETS; i++) {
        if (server->sockets[i] >= 0) {
            close(server->sockets[i]);
        }
    }

    free(server);
}