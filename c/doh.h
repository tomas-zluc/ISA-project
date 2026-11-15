#ifndef DOH_H
#define DOH_H

#include <stddef.h>
#include <stdint.h>

typedef struct doh_client doh_client;

// Called when an upstream request finishes 1 - 2xx status
// response is valid only during the callback
typedef void (*doh_response_callback)(void *userdata, int success, const uint8_t *response, size_t response_len);

// Creates and initializes the DoH client
doh_client *doh_client_create(const char *url, unsigned int timeout, int insecure   );

// Submits a DNS query asynchronously
int doh_client_submit(doh_client *client, const uint8_t *query, size_t query_len, doh_response_callback callback, void *userdata);

// Processes completed requests and waits for network activity
int doh_client_poll(doh_client *client, int timeout_ms);

// Returns the number of outstanding requests
size_t doh_client_pending_count(const doh_client *client);

// Cleans up the client and all outstanding requests
void doh_client_destroy(doh_client *client);

#endif