#include "doh.h"

#include <curl/curl.h>

#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define MAX_DNS_MESSAGE_SIZE 65535

typedef struct doh_request {
    CURL *easy;
    struct curl_slist *headers;

    uint8_t *query;
    size_t query_len;

    uint8_t *response;
    size_t response_len;

    doh_response_callback callback;
    void *userdata;

    struct doh_request *next;
    uint8_t original_id[2];
} doh_request;

struct doh_client {
    CURLM *multi;

    char *url;

    unsigned int timeout_ms;
    int insecure;

    size_t pending_count;

    doh_request *requests;
};


// Appends received HTTP data to the response buffer
static size_t write_callback(char *data, size_t size, size_t nmemb, void *userdata) {
    doh_request *request = userdata;

    if (size != 0 && nmemb > SIZE_MAX / size){
        return 0;
    }

    size_t received = size * nmemb;

    if (received > MAX_DNS_MESSAGE_SIZE - request->response_len){
        return 0;
    }

    uint8_t *new_buffer = realloc(request->response, request->response_len + received);

    if (new_buffer == NULL){
        return 0;
    }

    request->response = new_buffer;

    memcpy(request->response + request->response_len, data, received);

    request->response_len += received;

    return received;
}


// Frees one request
static void free_request(doh_request *request){
    if (request == NULL){
        return;
    }

    if (request->easy != NULL){
        curl_easy_cleanup(request->easy);
    }

    if (request->headers != NULL){
        curl_slist_free_all(request->headers);
    }

    free(request->query);
    free(request->response);
    free(request);
}


// Removes a request from the client's linked list
static void remove_request(doh_client *client, doh_request *request){
    doh_request **current = &client->requests;

    while (*current != NULL){
        if (*current == request){
            *current = request->next;
            client->pending_count--;
            return;
        }

        current = &(*current)->next;
    }
}


// Creates the DoH client
doh_client *doh_client_create(const char *url, unsigned int timeout, int insecure) {
    if (url == NULL || timeout == 0){
        return NULL;
    }

    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK){
        return NULL;
    }

    doh_client *client = calloc(1, sizeof(doh_client));

    if (client == NULL) {
        curl_global_cleanup();
        return NULL;
    }

    client->url = strdup(url);

    if (client->url == NULL) {
        free(client);
        curl_global_cleanup();
        return NULL;
    }

    client->timeout_ms = timeout * 1000;
    client->insecure = insecure;

    client->multi = curl_multi_init();

    if (client->multi == NULL) {
        free(client->url);
        free(client);
        curl_global_cleanup();
        return NULL;
    }

    return client;
}


// Submits one DNS query to the upstream DoH server.
int doh_client_submit(
    doh_client *client,
    const uint8_t *query,
    size_t query_len,
    doh_response_callback callback,
    void *userdata
) {
    if (client == NULL || query == NULL || query_len < 2 || query_len > MAX_DNS_MESSAGE_SIZE || callback == NULL) {
        return -1;
    }

    doh_request *request = calloc(1, sizeof(doh_request));

    if (request == NULL){
        return -1;
    }

    request->query = malloc(query_len);

    if (request->query == NULL) {
        free_request(request);
        return -1;
    }

    memcpy(request->query, query, query_len);

    request->query_len = query_len;
    request->callback = callback;
    request->userdata = userdata;

    // Preserve original DNS ID.
    request->original_id[0] = query[0];
    request->original_id[1] = query[1];

    // RFC 8484: DNS message ID SHOULD be zero.
    request->query[0] = 0;
    request->query[1] = 0;

    request->easy = curl_easy_init();

    if (request->easy == NULL) {
        free_request(request);
        return -1;
    }

    request->headers = curl_slist_append(request->headers, "Content-Type: application/dns-message");

    if (request->headers == NULL) {
        free_request(request);
        return -1;
    }

    request->headers = curl_slist_append(request->headers, "Accept: application/dns-message" );

    if (request->headers == NULL) {
        free_request(request);
        return -1;
    }

    CURLcode result;

    result = curl_easy_setopt(request->easy, CURLOPT_URL, client->url);

    if (result != CURLE_OK) {
        free_request(request);
        return -1;
    }

    result = curl_easy_setopt(request->easy, CURLOPT_POST, 1L);

    if (result != CURLE_OK) {
        free_request(request);
        return -1;
    }

    result = curl_easy_setopt(request->easy, CURLOPT_POSTFIELDS, request->query);

    if (result != CURLE_OK) {
        free_request(request);
        return -1;
    }

    result = curl_easy_setopt(request->easy, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)query_len);

    if (result != CURLE_OK) {
        free_request(request);
        return -1;
    }

    result = curl_easy_setopt(request->easy, CURLOPT_HTTPHEADER, request->headers);

    if (result != CURLE_OK) {
        free_request(request);
        return -1;
    }

    result = curl_easy_setopt(request->easy, CURLOPT_WRITEFUNCTION, write_callback);

    if (result != CURLE_OK) {
        free_request(request);
        return -1;
    }

    result = curl_easy_setopt(request->easy, CURLOPT_WRITEDATA, request);

    if (result != CURLE_OK) {
        free_request(request);
        return -1;
    }

    result = curl_easy_setopt(request->easy, CURLOPT_TIMEOUT_MS, (long)client->timeout_ms);

    if (result != CURLE_OK) {
        free_request(request);
        return -1;
    }

    result = curl_easy_setopt(request->easy, CURLOPT_NOSIGNAL, 1L);

    if (result != CURLE_OK) {
        free_request(request);
        return -1;
    }

    // Do not follow HTTP redirects.
    result = curl_easy_setopt(request->easy, CURLOPT_FOLLOWLOCATION, 0L);

    if (result != CURLE_OK) {
        free_request(request);
        return -1;
    }

    // Require HTTP/1.1 compatibility.
    result = curl_easy_setopt(request->easy, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_1_1);

    if (result != CURLE_OK) {
        free_request(request);
        return -1;
    }

    // TLS verification.
    result = curl_easy_setopt(request->easy, CURLOPT_SSL_VERIFYPEER, client->insecure ? 0L : 1L);

    if (result != CURLE_OK) {
        free_request(request);
        return -1;
    }

    result = curl_easy_setopt(request->easy, CURLOPT_SSL_VERIFYHOST, client->insecure ? 0L : 2L);

    if (result != CURLE_OK) {
        free_request(request);
        return -1;
    }

    result = curl_easy_setopt(request->easy, CURLOPT_PRIVATE, request);

    if (result != CURLE_OK) {
        free_request(request);
        return -1;
    }

    // Add request to the multi handle.
    CURLMcode multi_result = curl_multi_add_handle(client->multi, request->easy);

    if (multi_result != CURLM_OK) {
        free_request(request);
        return -1;
    }

    request->next = client->requests;
    client->requests = request;

    client->pending_count++;

    return 0;
}


// Processes completed HTTP requests.
static int process_completed_requests(doh_client *client){
    int messages_left;
    CURLMsg *message;

    while ((message = curl_multi_info_read(client->multi, &messages_left)) != NULL){
        if (message->msg != CURLMSG_DONE){
            continue;
        }

        CURL *easy = message->easy_handle;
        doh_request *request = NULL;

        curl_easy_getinfo(easy, CURLINFO_PRIVATE, &request);

        if (request == NULL){
            continue;
        }

        long http_status = 0;

        curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &http_status);

        int success = message->data.result == CURLE_OK && http_status >= 200 && http_status < 300;

        // Restore the original client's DNS ID.
        if (success && request->response_len >= 2){
            request->response[0] = request->original_id[0];
            request->response[1] = request->original_id[1];
        }

        curl_multi_remove_handle(client->multi, easy);

        remove_request(client, request);

        // The response buffer is valid only during this callback
        request->callback(request->userdata, success, request->response, request->response_len);

        free_request(request);
    }

    return 0;
}


// Waits for network activity and processes completed requests
int doh_client_poll(doh_client *client, int timeout_ms){
    if (client == NULL || timeout_ms < 0){
        return -1;
    }

    int running_handles = 0;
    CURLMcode result;

    do {
        result = curl_multi_perform(
            client->multi,
            &running_handles
        );
    } while (result == CURLM_CALL_MULTI_PERFORM);

    if (result != CURLM_OK){
        return -1;
    }

    process_completed_requests(client);

    if (client->pending_count == 0){
        return 0;
    }

    int numfds = 0;

    result = curl_multi_poll(client->multi, NULL, 0, timeout_ms, &numfds);

    if (result != CURLM_OK){
        return -1;
    }

    do {
        result = curl_multi_perform(client->multi,&running_handles);
    } while (result == CURLM_CALL_MULTI_PERFORM);

    if (result != CURLM_OK){
        return -1;
    }

    process_completed_requests(client);

    return 0;
}


// Returns the number of outstanding requests
size_t doh_client_pending_count(const doh_client *client){
    if (client == NULL){
        return 0;
    }

    return client->pending_count;
}


// Destroys the DoH client.
void doh_client_destroy(doh_client *client){
    if (client == NULL){
        return;
    }

    doh_request *request = client->requests;

    while (request != NULL){
        doh_request *next = request->next;

        curl_multi_remove_handle(client->multi, request->easy);

        // Pending requests fail during shutdown.
        request->callback(request->userdata, 0, NULL, 0);
        free_request(request);
        request = next;
    }

    curl_multi_cleanup(client->multi);

    free(client->url);
    free(client);

    curl_global_cleanup();
}